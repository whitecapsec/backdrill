//! End-to-end: real restic repo, real backups, the real CLI.
//! Skips (passes trivially) when `restic` is not installed.

use std::path::Path;
use std::process::Command;

use assert_cmd::Command as Cli;
use predicates::str::contains;
use rand::RngCore;

const PW: &str = "correct horse battery staple";

/// When `BACKDRILL_REQUIRE_ENGINES` is set (CI), a missing restic fails the
/// test instead of skipping it silently.
fn have_restic() -> bool {
    let ok = Command::new("restic").arg("version").output().map(|o| o.status.success()).unwrap_or(false);
    if !ok && std::env::var_os("BACKDRILL_REQUIRE_ENGINES").is_some() {
        panic!("restic is required here (BACKDRILL_REQUIRE_ENGINES is set)");
    }
    ok
}

fn restic(repo: &Path, args: &[&str]) {
    let out =
        Command::new("restic").env("RESTIC_REPOSITORY", repo).env("RESTIC_PASSWORD", PW).args(args).output().unwrap();
    assert!(out.status.success(), "restic {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn ledger_entries(dir: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".dsse.json"))
        .collect()
}

fn bd() -> Cli {
    let mut c = Cli::cargo_bin("backdrill").unwrap();
    c.env("E2E_RESTIC_PASSWORD", PW);
    c
}

fn write_policy(dir: &Path, repo: &Path, data: &Path) -> std::path::PathBuf {
    let canary = data.join(".canary");
    let readme = data.join("README.txt");
    let policy = format!(
        r#"
[evidence]
dir = "{ev}"
signing_key = "{key}"
metrics_dir = "{metrics}"
scratch_dir = "{scratch}"

[[asset]]
name = "files"
controls = ["CIS:11.5", "ISO27001:A.8.13"]
[asset.slo]
rpo = "1h"
rto = "5m"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "{repo}"
password_env = "E2E_RESTIC_PASSWORD"
[asset.drill]
pick = ["latest", "random"]

[[asset.check]]
type = "canary"
path = "{canary}"
max_lag = "10m"
[[asset.check]]
type = "exists"
path = "{readme}"
[[asset.check]]
type = "size"
min_files = 5
[[asset.check]]
type = "entropy"
max_ratio = 0.2
[[asset.check]]
type = "command"
run = "grep -q hello \"$BACKDRILL_RESTORE_DIR{readme}\""
"#,
        ev = dir.join("evidence").display(),
        key = dir.join("runner.key").display(),
        metrics = dir.join("metrics").display(),
        scratch = dir.join("scratch").display(),
        repo = repo.display(),
        canary = canary.display(),
        readme = readme.display(),
    );
    let p = dir.join("backdrill.toml");
    std::fs::write(&p, policy).unwrap();
    p
}

#[test]
fn full_lifecycle() {
    if !have_restic() {
        eprintln!("skipping: restic not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("README.txt"), "hello from the source system\n".repeat(50)).unwrap();
    for i in 0..10 {
        std::fs::write(data.join(format!("doc{i}.txt")), format!("ledger line {i}\n").repeat(200)).unwrap();
    }

    restic(&repo, &["init"]);
    for _ in 0..3 {
        bd().arg("canary").arg(data.join(".canary")).assert().success();
        restic(&repo, &["backup", data.to_str().unwrap()]);
    }

    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    bd().args(["validate", "-c"]).arg(&cfg).assert().success();

    // 1. Healthy backups pass, and two distinct snapshots get drilled.
    bd().args(["run", "-c"]).arg(&cfg).assert().success().stdout(contains("PASS files")).stdout(contains("Random"));
    bd().args(["status", "-c"]).arg(&cfg).assert().success().stdout(contains("ok"));
    let prom = std::fs::read_to_string(tmp.path().join("metrics/backdrill_files.prom")).unwrap();
    assert!(prom.contains("backdrill_last_run_success{asset=\"files\"} 1"), "{prom}");
    assert!(prom.contains("backdrill_ledger_valid{asset=\"files\"} 1"), "{prom}");

    // 2. Ransomware: files get encrypted in place, the backup job dutifully
    //    runs and exits 0. The drill must catch it.
    for i in 0..10 {
        let mut junk = vec![0u8; 4096];
        rand::thread_rng().fill_bytes(&mut junk);
        std::fs::write(data.join(format!("doc{i}.txt")), junk).unwrap();
    }
    bd().arg("canary").arg(data.join(".canary")).assert().success();
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["run", "-c"]).arg(&cfg).assert().code(1).stdout(contains("possible encrypted content"));
    bd().args(["status", "-c"]).arg(&cfg).assert().code(1).stdout(contains("latest drill failed"));

    // 3. Evidence verifies, the report reflects it, and deleting a run is detected.
    let pubkey = tmp.path().join("runner.pub");
    bd().args(["verify", "--pubkey"])
        .arg(&pubkey)
        .arg("--ledger")
        .arg(tmp.path().join("evidence"))
        .assert()
        .success()
        .stdout(contains("2 run(s)"));
    // The latest drill failed, so the report renders but exits 1 (like `status`).
    bd().args(["report", "-c"]).arg(&cfg).assert().code(1).stdout(contains("files"));

    let mut runs = ledger_entries(&tmp.path().join("evidence/files"));
    runs.sort();
    bd().args(["verify", "--pubkey"]).arg(&pubkey).arg(&runs[1]).assert().success().stdout(contains("verdict=Fail"));
    std::fs::remove_file(&runs[0]).unwrap();
    bd().args(["verify", "--pubkey"])
        .arg(&pubkey)
        .arg("--ledger")
        .arg(tmp.path().join("evidence"))
        .assert()
        .code(1)
        .stdout(contains("chain broken"));

    // A mistyped ledger path must not read as verified.
    bd().args(["verify", "--pubkey"]).arg(&pubkey).arg("--ledger").arg(tmp.path().join("nope")).assert().code(2);
    std::fs::create_dir_all(tmp.path().join("empty")).unwrap();
    bd().args(["verify", "--pubkey"]).arg(&pubkey).arg("--ledger").arg(tmp.path().join("empty")).assert().code(1);

    // Scratch restores are cleaned up.
    assert_eq!(std::fs::read_dir(tmp.path().join("scratch")).unwrap().count(), 0);
}

#[test]
fn stale_dump_is_caught() {
    if !have_restic() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("README.txt"), "hello\n".repeat(100)).unwrap();
    for i in 0..5 {
        std::fs::write(data.join(format!("f{i}.txt")), "x\n".repeat(300)).unwrap();
    }
    // The dump step "failed" yesterday, so the canary is a day old, but the
    // backup job still ran and reported success.
    let yesterday = chrono::Utc::now() - chrono::Duration::hours(24);
    std::fs::write(data.join(".canary"), format!("{}\n", yesterday.to_rfc3339())).unwrap();
    restic(&repo, &["init"]);
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    bd().args(["run", "-c"]).arg(&cfg).assert().code(1).stdout(contains("captured stale data"));
}

/// Content verification: a file whose bytes changed without a write (same
/// size and mtime as the manifest recorded) between manifest and backup is
/// reported as corrupted; one rewritten normally is only "changed".
#[test]
fn manifest_catches_silent_corruption() {
    if !have_restic() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(data.join("db")).unwrap();
    std::fs::write(data.join("README.txt"), "hello\n".repeat(100)).unwrap();
    for i in 0..5 {
        std::fs::write(data.join(format!("db/t{i}.dat")), format!("row {i}\n").repeat(300)).unwrap();
    }
    restic(&repo, &["init"]);
    bd().arg("canary").arg(data.join(".canary")).assert().success();
    bd().arg("manifest").arg(&data).assert().success().stdout(contains("7 files"));
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    let policy = std::fs::read_to_string(&cfg).unwrap()
        + &format!("[[asset.check]]\ntype = \"manifest\"\npath = \"{}\"\n", data.join(".backdrill-manifest").display());
    std::fs::write(&cfg, policy).unwrap();
    bd().args(["run", "-c"]).arg(&cfg).assert().success().stdout(contains("PASS files"));

    // Flip one byte of t2.dat behind the file system's back (mtime restored),
    // and rewrite t3.dat normally; then back up again.
    let t2 = data.join("db/t2.dat");
    let mtime = std::fs::metadata(&t2).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(&t2).unwrap();
    bytes[10] ^= 0x20;
    std::fs::write(&t2, bytes).unwrap();
    std::fs::File::options().write(true).open(&t2).unwrap().set_modified(mtime).unwrap();
    std::fs::write(data.join("db/t3.dat"), "rewritten\n").unwrap();
    restic(&repo, &["backup", data.to_str().unwrap()]);
    let out = bd().args(["run", "--json", "-c"]).arg(&cfg).assert().code(1).get_output().stdout.clone();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("1 file(s) CORRUPTED") && out.contains("db/t2.dat"), "{out}");
    assert!(out.contains("1 changed after it") && out.contains("db/t3.dat"), "{out}");
}

#[test]
fn wrong_password_is_a_recorded_failure() {
    if !have_restic() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    restic(&repo, &["init"]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    // A drill that cannot even open the repo is a failed drill, with evidence.
    bd().env("E2E_RESTIC_PASSWORD", "wrong")
        .args(["run", "-c"])
        .arg(&cfg)
        .assert()
        .code(1)
        .stdout(contains("listing snapshots failed"));
    assert_eq!(ledger_entries(&tmp.path().join("evidence/files")).len(), 1);
}

#[test]
fn postgres_dump_through_restic() {
    let bin = Path::new("/usr/lib/postgresql/16/bin");
    let root = std::fs::read_to_string("/proc/self/status")
        .map(|s| s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(1) == Some("0")))
        .unwrap_or(false);
    let pg_user = Command::new("id").arg("postgres").output().map(|o| o.status.success()).unwrap_or(false);
    if !have_restic() || !bin.join("initdb").exists() || !root || !pg_user {
        eprintln!("skipping: needs restic, Postgres 16, root and a postgres user");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    let mut sql = String::from("CREATE TABLE orders (id int primary key, total numeric);\n");
    for i in 1..=1200 {
        sql.push_str(&format!("INSERT INTO orders VALUES ({i}, {i}.50);\n"));
    }
    std::fs::write(data.join("orders.sql"), sql).unwrap();
    restic(&repo, &["init"]);
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();

    let cfg_for = |expect: &str| {
        let p = tmp.path().join("pg.toml");
        std::fs::write(
            &p,
            format!(
                r#"
[evidence]
dir = "{d}/evidence"
signing_key = "{d}/runner.key"
scratch_dir = "{d}/scratch"
[[asset]]
name = "orders"
[asset.slo]
rpo = "1h"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "{repo}"
password_env = "E2E_RESTIC_PASSWORD"
[asset.drill]
pick = ["latest"]
[[asset.check]]
type = "postgres"
dump = "{dump}"
bin_dir = "{bin}"
run_as = "postgres"
timeout = "5m"
queries = [{{ sql = "select count(*) from orders", expect = "{expect}" }}]
"#,
                d = tmp.path().display(),
                repo = repo.display(),
                dump = data.join("orders.sql").display(),
                bin = bin.display(),
            ),
        )
        .unwrap();
        p
    };
    bd().args(["run", "-c"]).arg(cfg_for(">= 1000")).assert().success().stdout(contains("1/1 queries ok"));
    bd().args(["run", "-c"]).arg(cfg_for(">= 5000")).assert().code(1).stdout(contains("expected >= 5000"));
    assert_eq!(std::fs::read_dir(tmp.path().join("scratch")).unwrap().count(), 0);
}

#[test]
fn doctor_preflight() {
    if !have_restic() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("README.txt"), "hello\n".repeat(100)).unwrap();
    restic(&repo, &["init"]);
    restic(&repo, &["backup", data.to_str().unwrap()]);

    // Missing key: a hard failure, exit 1.
    let cfg = write_policy(tmp.path(), &repo, &data);
    bd().args(["doctor", "-c"]).arg(&cfg).assert().code(1).stdout(contains("[FAIL] global: signing key"));

    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    // A local repo we own is writable: a warning, not a failure...
    bd().args(["doctor", "-c"])
        .arg(&cfg)
        .assert()
        .success()
        .stdout(contains("can WRITE to the repository"))
        .stdout(contains("full restore needs about"))
        .stdout(contains("snapshot(s); newest"));
    // ...unless --strict.
    bd().args(["doctor", "--strict", "-c"]).arg(&cfg).assert().code(1);

    // Simulate read-only storage: a restic wrapper that refuses to write locks.
    let wrapper = tmp.path().join("ro-restic");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\ncase \" $* \" in *\" --no-lock \"*|*\" version \"*) exec restic \"$@\";; esac\n\
         echo 'Fatal: unable to create lock in backend: open locks/x: permission denied' >&2; exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let policy = std::fs::read_to_string(&cfg)
        .unwrap()
        .replace("type = \"restic\"\n", &format!("type = \"restic\"\nbinary = \"{}\"\n", wrapper.display()))
        .replace(
            "[[asset]]",
            &format!("[evidence.anchor]\ndir = \"{}\"\n\n[[asset]]", tmp.path().join("anchors").display()),
        );
    std::fs::write(&cfg, policy).unwrap();
    bd().args(["doctor", "--strict", "-c"]).arg(&cfg).assert().success().stdout(contains("credentials are read-only"));
    // And a real drill still works with read-only storage (thanks to --no-lock).
    bd().args(["run", "-c"]).arg(&cfg).assert().stdout(contains("restored"));
}

#[test]
fn anchors_catch_deleted_runs() {
    if !have_restic() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("README.txt"), "hello\n".repeat(100)).unwrap();
    for i in 0..5 {
        std::fs::write(data.join(format!("f{i}.txt")), "x\n".repeat(300)).unwrap();
    }
    bd().arg("canary").arg(data.join(".canary")).assert().success();
    restic(&repo, &["init"]);
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    let anchors = tmp.path().join("anchors");
    let p = std::fs::read_to_string(&cfg)
        .unwrap()
        .replace("[[asset]]", &format!("[evidence.anchor]\ndir = \"{}\"\n\n[[asset]]", anchors.display()));
    std::fs::write(&cfg, p).unwrap();

    bd().args(["run", "-c"]).arg(&cfg).assert().success().stdout(contains("anchored seq 1"));
    // A failing run (simulated: wrong password), also anchored.
    bd().env("E2E_RESTIC_PASSWORD", "wrong")
        .args(["run", "-c"])
        .arg(&cfg)
        .assert()
        .code(1)
        .stdout(contains("anchored seq 2"));
    bd().args(["status", "-c"]).arg(&cfg).assert().code(1).stdout(contains("latest drill failed"));

    // Someone deletes the failed run to make the dashboard green again.
    let pubkey = tmp.path().join("runner.pub");
    let ev = tmp.path().join("evidence");
    let mut runs = ledger_entries(&ev.join("files"));
    runs.sort();
    std::fs::remove_file(&runs[1]).unwrap();
    // The chain alone cannot see it...
    bd().args(["verify", "--pubkey"]).arg(&pubkey).arg("--ledger").arg(&ev).assert().success();
    // ...the anchors can, and so can status.
    bd().args(["verify", "--pubkey"])
        .arg(&pubkey)
        .arg("--ledger")
        .arg(&ev)
        .arg("--anchors")
        .arg(&anchors)
        .assert()
        .code(1)
        .stdout(contains("runs were deleted"));
    bd().args(["status", "-c"]).arg(&cfg).assert().code(1).stdout(contains("runs were deleted"));

    // Deleting the whole ledger is caught too.
    std::fs::remove_dir_all(ev.join("files")).unwrap();
    bd().args(["verify", "--pubkey"])
        .arg(&pubkey)
        .arg("--ledger")
        .arg(&ev)
        .arg("--anchors")
        .arg(&anchors)
        .assert()
        .code(1)
        .stdout(contains("FAIL files"));
}

/// A reader that goes away (`backdrill run | head -0`) must not crash the
/// run or cut it short: the ledger entry and its anchor are still written.
#[test]
fn closed_stdout_does_not_cut_a_run_short() {
    if !have_restic() {
        eprintln!("skipping: restic not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("README.txt"), "hello from the source system\n".repeat(50)).unwrap();
    for i in 0..10 {
        std::fs::write(data.join(format!("doc{i}.txt")), format!("ledger line {i}\n").repeat(200)).unwrap();
    }
    restic(&repo, &["init"]);
    bd().arg("canary").arg(data.join(".canary")).assert().success();
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    let anchors = tmp.path().join("anchors");
    let policy = std::fs::read_to_string(&cfg).unwrap().replacen(
        "[[asset]]",
        &format!("[evidence.anchor]\ndir = \"{}\"\n\n[[asset]]", anchors.display()),
        1,
    );
    std::fs::write(&cfg, policy).unwrap();

    let bin = assert_cmd::cargo::cargo_bin("backdrill");
    for args in ["run", "status", "report"] {
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!("\"$0\" {args} -c \"$1\" | head -c 0"))
            .arg(&bin)
            .arg(&cfg)
            .env("E2E_RESTIC_PASSWORD", PW)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{args}: {stderr}");
        assert!(!stderr.contains("Broken pipe"), "{args}: {stderr}");
    }
    assert_eq!(ledger_entries(&tmp.path().join("evidence/files")).len(), 1);
    assert!(anchors.join("files/00000001.json").exists(), "anchor published despite the closed pipe");
}

/// `[asset.drill.runner]`: restore and check through a command prefix (here
/// a scrubbed environment standing in for ssh or a fresh container). The
/// password travels in the request, the evidence names the runner host, and
/// a broken runner is a recorded failure.
#[test]
fn drill_on_a_separate_runner() {
    if !have_restic() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("README.txt"), "hello from the source system\n".repeat(50)).unwrap();
    for i in 0..6 {
        std::fs::write(data.join(format!("doc{i}.txt")), format!("ledger line {i}\n").repeat(200)).unwrap();
    }
    restic(&repo, &["init"]);
    bd().arg("canary").arg(data.join(".canary")).assert().success();
    bd().arg("manifest").arg(&data).assert().success();
    restic(&repo, &["backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(tmp.path().join("runner.key")).assert().success();
    let cfg = write_policy(tmp.path(), &repo, &data);
    let bin = assert_cmd::cargo::cargo_bin("backdrill");
    let runner_scratch = tmp.path().join("dr-scratch");
    let path = std::env::var("PATH").unwrap();
    let runner = format!(
        "[asset.drill.runner]\ncommand = [\"env\", \"-i\", \"PATH={path}\", \"HOSTNAME=dr-fresh-host\", \"{}\"]\n\
         scratch_dir = \"{}\"\ntimeout = \"5m\"\n\n[[asset.check]]\ntype = \"manifest\"\npath = \"{}\"\n",
        bin.display(),
        runner_scratch.display(),
        data.join(".backdrill-manifest").display()
    );
    let policy =
        std::fs::read_to_string(&cfg).unwrap().replace("pick = [\"latest\", \"random\"]\n", "pick = [\"latest\"]\n");
    std::fs::write(&cfg, policy + &runner).unwrap();

    bd().args(["validate", "-c"]).arg(&cfg).assert().success();
    bd().args(["run", "-c"])
        .arg(&cfg)
        .assert()
        .success()
        .stdout(contains("PASS files"))
        .stdout(contains("on dr-fresh-host"));
    assert!(runner_scratch.is_dir() && std::fs::read_dir(&runner_scratch).unwrap().next().is_none(), "scratch cleaned");
    bd().args(["verify", "--pubkey"])
        .arg(tmp.path().join("runner.pub"))
        .arg("--ledger")
        .arg(tmp.path().join("evidence"))
        .assert()
        .success();
    let out = bd().args(["run", "--json", "-c"]).arg(&cfg).assert().success().get_output().stdout.clone();
    let st: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let d = &st["predicate"]["drills"][0];
    assert_eq!(d["runner"]["host"], "dr-fresh-host", "{d}");
    assert_eq!(d["checks"].as_array().unwrap().len(), 6, "{d}");
    assert!(!String::from_utf8_lossy(&out).contains(PW), "the password must not reach the evidence");
    bd().args(["report", "-c"]).arg(&cfg).assert().stdout(contains("restored on dr-fresh-host"));

    // A runner that cannot be reached is a failed drill on record.
    let broken = std::fs::read_to_string(&cfg).unwrap().replace("command = [\"env\"", "command = [\"false\", \"env\"");
    std::fs::write(&cfg, broken).unwrap();
    bd().args(["run", "-c"]).arg(&cfg).assert().code(1).stdout(contains("FAIL files"));
    assert_eq!(ledger_entries(&tmp.path().join("evidence/files")).len(), 3);
}
