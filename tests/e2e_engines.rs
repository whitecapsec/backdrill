//! End-to-end for the Borg and Kopia backends: real repositories, real
//! engine binaries, the real CLI. Each test skips (passes trivially) when its
//! engine is not installed, like `e2e_restic.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::Command as Cli;
use predicates::str::contains;

const PW: &str = "correct horse battery staple";

/// Is `bin arg` runnable? When `BACKDRILL_REQUIRE_ENGINES` is set (CI), a
/// missing engine fails the test instead of skipping it silently.
fn have(bin: &str, arg: &str) -> bool {
    let ok = Command::new(bin).arg(arg).output().map(|o| o.status.success()).unwrap_or(false);
    if !ok && std::env::var_os("BACKDRILL_REQUIRE_ENGINES").is_some() {
        panic!("{bin} is required here (BACKDRILL_REQUIRE_ENGINES is set) but `{bin} {arg}` failed");
    }
    ok
}

fn run_ok(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{:?}: {}", cmd.get_program(), String::from_utf8_lossy(&out.stderr));
}

fn bd() -> Cli {
    let mut c = Cli::cargo_bin("backdrill").unwrap();
    c.env("E2E_ENGINE_PASSWORD", PW);
    c
}

fn sample_data(data: &Path) {
    std::fs::create_dir_all(data).unwrap();
    std::fs::write(data.join("README.txt"), "hello from the source system\n".repeat(50)).unwrap();
    for i in 0..10 {
        std::fs::write(data.join(format!("doc{i}.txt")), format!("ledger line {i}\n").repeat(200)).unwrap();
    }
}

/// A policy with one asset, using `source` as its `[asset.source]` body.
fn write_policy(dir: &Path, source: &str, data: &Path) -> PathBuf {
    let policy = format!(
        r#"
[evidence]
dir = "{ev}"
signing_key = "{key}"
metrics_dir = "{metrics}"
scratch_dir = "{scratch}"

[evidence.anchor]
dir = "{anchors}"

[[asset]]
name = "files"
controls = ["CIS:11.5"]
[asset.slo]
rpo = "1h"
rto = "5m"
test_interval = "7d"
[asset.source]
{source}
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
type = "manifest"
path = "{manifest}"
[[asset.check]]
type = "size"
min_files = 5
[[asset.check]]
type = "command"
run = "grep -q hello \"$BACKDRILL_RESTORE_DIR{readme}\""
"#,
        ev = dir.join("evidence").display(),
        key = dir.join("runner.key").display(),
        metrics = dir.join("metrics").display(),
        scratch = dir.join("scratch").display(),
        anchors = dir.join("anchors").display(),
        canary = data.join(".canary").display(),
        readme = data.join("README.txt").display(),
        manifest = data.join(".backdrill-manifest").display(),
    );
    let p = dir.join("backdrill.toml");
    std::fs::write(&p, policy).unwrap();
    p
}

/// Every ledger entry under `dir`, sorted oldest-first by name.
fn ledger_entries(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .into_iter()
        .map(|e| e.unwrap().into_path())
        .filter(|p| p.to_string_lossy().ends_with(".dsse.json"))
        .collect();
    v.sort();
    v
}

/// The decoded in-toto statements of every ledger entry, concatenated.
fn decoded_statements(dir: &Path) -> String {
    use base64::Engine;
    let mut all = String::new();
    for p in ledger_entries(dir) {
        let env: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let payload = env["payload"].as_str().unwrap();
        let bytes = base64::engine::general_purpose::STANDARD.decode(payload).unwrap();
        all.push_str(&String::from_utf8(bytes).unwrap());
    }
    all
}

fn keygen(path: &Path) {
    bd().args(["keygen", "--out"]).arg(path).assert().success();
}

/// Sample data plus a `keep/` subdirectory, for partial (`include`) drills.
fn sample_data_with_subdir(data: &Path) {
    sample_data(data);
    std::fs::create_dir_all(data.join("keep")).unwrap();
    for i in 0..3 {
        std::fs::write(data.join(format!("keep/k{i}.txt")), format!("kept {i}\n").repeat(20)).unwrap();
    }
}

/// A policy that restores only `data/keep` and checks that nothing else
/// was restored.
fn write_include_policy(dir: &Path, source: &str, data: &Path) -> PathBuf {
    let policy = format!(
        r#"
[evidence]
dir = "{ev}"
signing_key = "{key}"
scratch_dir = "{scratch}"

[[asset]]
name = "files"
[asset.slo]
rpo = "1h"
rto = "5m"
test_interval = "7d"
[asset.source]
{source}
[asset.drill]
pick = ["latest"]
include = ["{keep}"]

[[asset.check]]
type = "exists"
path = "{keep}/k0.txt"
[[asset.check]]
type = "size"
min_files = 3
[[asset.check]]
type = "command"
run = "test -s \"$BACKDRILL_RESTORE_DIR{keep}/k2.txt\" && test ! -e \"$BACKDRILL_RESTORE_DIR{readme}\""
"#,
        ev = dir.join("evidence").display(),
        key = dir.join("runner.key").display(),
        scratch = dir.join("scratch").display(),
        keep = data.join("keep").display(),
        readme = data.join("README.txt").display(),
    );
    let p = dir.join("include.toml");
    std::fs::write(&p, policy).unwrap();
    p
}

// ---------------------------------------------------------------- Borg

fn have_borg() -> bool {
    have("borg", "--version")
}

fn borg(args: &[&str]) {
    let mut c = Command::new("borg");
    c.env("BORG_PASSPHRASE", PW).env("TZ", "UTC").args(args);
    run_ok(&mut c);
}

#[test]
fn borg_lifecycle_and_read_only_probe() {
    if !have_borg() {
        eprintln!("skipping: borg not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    sample_data(&data);

    let mut c = Command::new("borg");
    c.env("BORG_PASSPHRASE", PW).args(["init", "--encryption=repokey-blake2"]).arg(&repo);
    run_ok(&mut c);
    for i in 1..=3 {
        bd().arg("canary").arg(data.join(".canary")).assert().success();
        bd().arg("manifest").arg(&data).assert().success().stdout(contains(" files, "));
        let name = format!("files-{i}");
        let target = format!("{}::{name}", repo.display());
        borg(&["create", &target, data.to_str().unwrap()]);
    }

    keygen(&tmp.path().join("runner.key"));
    let cfg = write_policy(
        tmp.path(),
        &format!("type = \"borg\"\nrepository = \"{}\"\npassword_env = \"E2E_ENGINE_PASSWORD\"", repo.display()),
        &data,
    );
    bd().args(["validate", "-c"]).arg(&cfg).assert().success();
    bd().args(["run", "-c"]).arg(&cfg).assert().success().stdout(contains("PASS files")).stdout(contains("Random"));
    bd().args(["status", "-c"]).arg(&cfg).assert().success();

    // The subject digest names the engine's ID scheme, never plain sha256.
    let st = decoded_statements(&tmp.path().join("evidence/files"));
    assert!(st.contains("\"borg-archive-id\":"), "{st}");
    assert!(!st.contains("\"sha256\":"), "borg IDs must not be recorded as sha256");

    // A writable repo we own: doctor warns. Read-only storage: a borg wrapper
    // that refuses lock files unless the runner passed --bypass-lock.
    bd().args(["doctor", "-c"]).arg(&cfg).assert().success().stdout(contains("can WRITE to the repository"));
    let wrapper = tmp.path().join("ro-borg");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\ncase \" $* \" in *\" --bypass-lock \"*|*\" --version \"*) exec borg \"$@\";; esac\n\
         echo 'Failed to create/acquire the lock: [Errno 13] Permission denied' >&2; exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let policy = std::fs::read_to_string(&cfg)
        .unwrap()
        .replace("type = \"borg\"\n", &format!("type = \"borg\"\nbinary = \"{}\"\n", wrapper.display()));
    std::fs::write(&cfg, policy).unwrap();
    bd().args(["doctor", "--strict", "-c"]).arg(&cfg).assert().success().stdout(contains("credentials are read-only"));
    bd().args(["run", "-c"]).arg(&cfg).assert().stdout(contains("restored"));
}

#[test]
fn borg_wrong_passphrase_is_a_recorded_failure() {
    if !have_borg() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    sample_data(&data);
    let mut c = Command::new("borg");
    c.env("BORG_PASSPHRASE", PW).args(["init", "--encryption=repokey-blake2"]).arg(&repo);
    run_ok(&mut c);
    borg(&["create", &format!("{}::files-1", repo.display()), data.to_str().unwrap()]);
    keygen(&tmp.path().join("runner.key"));

    let cfg = write_policy(
        tmp.path(),
        &format!("type = \"borg\"\nrepository = \"{}\"\npassword_env = \"E2E_ENGINE_PASSWORD\"", repo.display()),
        &data,
    );
    bd().env("E2E_ENGINE_PASSWORD", "wrong").args(["run", "-c"]).arg(&cfg).assert().code(1);
    // The failure itself is evidence: a signed FAIL, verifiable on its own.
    let entries = ledger_entries(&tmp.path().join("evidence/files"));
    assert_eq!(entries.len(), 1);
    bd().args(["verify", "--pubkey"])
        .arg(tmp.path().join("runner.pub"))
        .arg(&entries[0])
        .assert()
        .success()
        .stdout(contains("verdict=Fail"));
}

#[test]
fn borg_partial_include_restores_only_that_path() {
    if !have_borg() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    sample_data_with_subdir(&data);
    let mut c = Command::new("borg");
    c.env("BORG_PASSPHRASE", PW).args(["init", "--encryption=repokey-blake2"]).arg(&repo);
    run_ok(&mut c);
    borg(&["create", &format!("{}::files-1", repo.display()), data.to_str().unwrap()]);
    keygen(&tmp.path().join("runner.key"));

    let cfg = write_include_policy(
        tmp.path(),
        &format!("type = \"borg\"\nrepository = \"{}\"\npassword_env = \"E2E_ENGINE_PASSWORD\"", repo.display()),
        &data,
    );
    bd().args(["run", "-c"])
        .arg(&cfg)
        .assert()
        .success()
        .stdout(contains("PASS files"))
        .stdout(contains("restored 3 files"))
        .stdout(contains("(Partial)"));
}

// ---------------------------------------------------------------- Kopia

fn have_kopia() -> bool {
    have("kopia", "--version")
}

/// Kopia state that lives in the test directory, never in the user's home.
fn kopia_env(c: &mut Command, dir: &Path) {
    c.env("KOPIA_PASSWORD", PW)
        .env("KOPIA_CHECK_FOR_UPDATES", "false")
        .env("KOPIA_LOG_DIR", dir.join("kopia-logs"))
        .env("KOPIA_CACHE_DIRECTORY", dir.join("kopia-admin-cache"))
        .env("KOPIA_CONFIG_PATH", dir.join("admin.config"));
}

#[test]
fn kopia_lifecycle_with_readonly_connection() {
    if !have_kopia() {
        eprintln!("skipping: kopia not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (store, data) = (tmp.path().join("store"), tmp.path().join("data"));
    sample_data(&data);
    let dir = tmp.path();

    let mut c = Command::new("kopia");
    kopia_env(&mut c, dir);
    c.args(["repository", "create", "filesystem", "--path"]).arg(&store);
    run_ok(&mut c);
    for _ in 0..3 {
        bd().arg("canary").arg(data.join(".canary")).assert().success();
        bd().arg("manifest").arg(&data).assert().success().stdout(contains(" files, "));
        let mut c = Command::new("kopia");
        kopia_env(&mut c, dir);
        c.args(["snapshot", "create"]).arg(&data);
        run_ok(&mut c);
    }

    // The runner's own connection is read-only, made once by the operator.
    let ro_config = dir.join("ro.config");
    let mut c = Command::new("kopia");
    c.env("KOPIA_PASSWORD", PW)
        .env("KOPIA_CHECK_FOR_UPDATES", "false")
        .env("KOPIA_CONFIG_PATH", &ro_config)
        .env("KOPIA_CACHE_DIRECTORY", dir.join("ro-cache"))
        .args(["repository", "connect", "filesystem", "--readonly", "--path"])
        .arg(&store);
    run_ok(&mut c);

    keygen(&tmp.path().join("runner.key"));
    let cfg = write_policy(
        dir,
        &format!(
            "type = \"kopia\"\nconfig_file = \"{}\"\ncache_dir = \"{}\"\npassword_env = \"E2E_ENGINE_PASSWORD\"",
            ro_config.display(),
            dir.join("runner-cache").display()
        ),
        &data,
    );
    bd().args(["validate", "-c"]).arg(&cfg).assert().success();
    bd().args(["run", "-c"]).arg(&cfg).assert().success().stdout(contains("PASS files"));
    bd().args(["status", "-c"]).arg(&cfg).assert().success();

    let st = decoded_statements(&dir.join("evidence/files"));
    assert!(st.contains("\"kopia-manifest-id\":"), "{st}");
    assert!(!st.contains("\"sha256\":"), "kopia IDs must not be recorded as sha256");

    bd().args(["doctor", "--strict", "-c"]).arg(&cfg).assert().success().stdout(contains("connection is read-only"));
}

#[test]
fn kopia_wrong_password_is_a_recorded_failure() {
    if !have_kopia() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (store, data) = (tmp.path().join("store"), tmp.path().join("data"));
    sample_data(&data);
    let dir = tmp.path();
    let mut c = Command::new("kopia");
    kopia_env(&mut c, dir);
    c.args(["repository", "create", "filesystem", "--path"]).arg(&store);
    run_ok(&mut c);
    let mut c = Command::new("kopia");
    kopia_env(&mut c, dir);
    c.args(["snapshot", "create"]).arg(&data);
    run_ok(&mut c);

    let ro_config = dir.join("ro.config");
    let mut c = Command::new("kopia");
    c.env("KOPIA_PASSWORD", PW)
        .env("KOPIA_CONFIG_PATH", &ro_config)
        .env("KOPIA_CACHE_DIRECTORY", dir.join("ro-cache"))
        .args(["repository", "connect", "filesystem", "--readonly", "--path"])
        .arg(&store);
    run_ok(&mut c);
    keygen(&tmp.path().join("runner.key"));

    // The config holds the repository, but the password is wrong: every
    // snapshot read fails, and that failure is recorded.
    let cfg = write_policy(
        dir,
        &format!(
            "type = \"kopia\"\nconfig_file = \"{}\"\ncache_dir = \"{}\"\npassword_env = \"E2E_ENGINE_PASSWORD\"",
            ro_config.display(),
            dir.join("runner-cache").display()
        ),
        &data,
    );
    bd().env("E2E_ENGINE_PASSWORD", "wrong").args(["run", "-c"]).arg(&cfg).assert().code(1);
    let entries = ledger_entries(&dir.join("evidence/files"));
    assert_eq!(entries.len(), 1);
    bd().args(["verify", "--pubkey"])
        .arg(dir.join("runner.pub"))
        .arg(&entries[0])
        .assert()
        .success()
        .stdout(contains("verdict=Fail"));
}

#[test]
fn kopia_partial_include_restores_only_that_path() {
    if !have_kopia() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (store, data) = (tmp.path().join("store"), tmp.path().join("data"));
    sample_data_with_subdir(&data);
    let dir = tmp.path();
    let mut c = Command::new("kopia");
    kopia_env(&mut c, dir);
    c.args(["repository", "create", "filesystem", "--path"]).arg(&store);
    run_ok(&mut c);
    let mut c = Command::new("kopia");
    kopia_env(&mut c, dir);
    c.args(["snapshot", "create"]).arg(&data);
    run_ok(&mut c);

    let ro_config = dir.join("ro.config");
    let mut c = Command::new("kopia");
    c.env("KOPIA_PASSWORD", PW)
        .env("KOPIA_CHECK_FOR_UPDATES", "false")
        .env("KOPIA_CONFIG_PATH", &ro_config)
        .env("KOPIA_CACHE_DIRECTORY", dir.join("ro-cache"))
        .args(["repository", "connect", "filesystem", "--readonly", "--path"])
        .arg(&store);
    run_ok(&mut c);
    keygen(&dir.join("runner.key"));

    let cfg = write_include_policy(
        dir,
        &format!(
            "type = \"kopia\"\nconfig_file = \"{}\"\ncache_dir = \"{}\"\npassword_env = \"E2E_ENGINE_PASSWORD\"",
            ro_config.display(),
            dir.join("runner-cache").display()
        ),
        &data,
    );
    bd().args(["run", "-c"])
        .arg(&cfg)
        .assert()
        .success()
        .stdout(contains("PASS files"))
        .stdout(contains("restored 3 files"))
        .stdout(contains("(Partial)"));
}
