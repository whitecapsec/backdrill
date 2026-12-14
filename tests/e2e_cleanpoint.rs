//! End-to-end clean-point detection: real repositories for each engine, a
//! simulated ransomware attack, the real CLI. Each test skips when its
//! engine is not installed (fails instead under BACKDRILL_REQUIRE_ENGINES).

use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::Command as Cli;
use rand::RngCore;

const PW: &str = "correct horse battery staple";

fn have(bin: &str, arg: &str) -> bool {
    let ok = Command::new(bin).arg(arg).output().map(|o| o.status.success()).unwrap_or(false);
    if !ok && std::env::var_os("BACKDRILL_REQUIRE_ENGINES").is_some() {
        panic!("{bin} is required here (BACKDRILL_REQUIRE_ENGINES is set)");
    }
    ok
}

fn run_ok(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{:?}: {}", cmd.get_program(), String::from_utf8_lossy(&out.stderr));
}

fn text(i: usize, day: usize) -> String {
    format!("invoice {i}, revision {day}: the quick brown fox pays the lazy dog\n").repeat(40)
}

/// 24 text documents in 3 directories, one with glob characters in its path.
fn seed(data: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for d in ["a", "b", "w[1]"] {
        std::fs::create_dir_all(data.join(d)).unwrap();
        for i in 0..8 {
            let p =
                data.join(d).join(if d == "w[1]" && i == 0 { "f*?.txt".to_string() } else { format!("doc{i}.txt") });
            std::fs::write(&p, text(i, 0)).unwrap();
            files.push(p);
        }
    }
    files
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// What the attack does to the files.
#[derive(Clone, Copy)]
enum Attack {
    /// Encrypt to `<name>.locked`, delete the original, drop a note per dir.
    RenameWithNotes,
    /// Overwrite every file with random bytes under the same name.
    InPlace,
}

/// Four ordinary days, the attack, and one more (unchanged) backup.
/// Returns the policy path. `backup` takes one snapshot of `data`.
fn scenario(dir: &Path, source: &str, attack: Attack, mut backup: impl FnMut(&Path)) -> PathBuf {
    let data = dir.join("data");
    let files = seed(&data);
    for day in 1..=4 {
        for (i, f) in files.iter().enumerate().filter(|(i, _)| i % 8 == day) {
            std::fs::write(f, text(i, day)).unwrap();
        }
        backup(&data);
    }
    for f in &files {
        let len = std::fs::metadata(f).unwrap().len() as usize;
        match attack {
            Attack::RenameWithNotes => {
                let mut locked = f.clone().into_os_string();
                locked.push(".locked");
                std::fs::write(locked, random(len + 32)).unwrap();
                std::fs::remove_file(f).unwrap();
            }
            Attack::InPlace => std::fs::write(f, random(len)).unwrap(),
        }
    }
    if let Attack::RenameWithNotes = attack {
        for d in ["a", "b", "w[1]"] {
            std::fs::write(data.join(d).join("HOW_TO_DECRYPT.txt"), "pay us\n").unwrap();
        }
    }
    backup(&data);
    backup(&data);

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
test_interval = "7d"
[asset.source]
{source}
"#,
        ev = dir.join("evidence").display(),
        key = dir.join("runner.key").display(),
        scratch = dir.join("scratch").display(),
    );
    let p = dir.join("backdrill.toml");
    std::fs::write(&p, policy).unwrap();
    p
}

/// Run `backdrill cleanpoint --json` and check onset, clean point and taint.
fn expect_clean_point(cfg: &Path, attack: Attack) -> serde_json::Value {
    let out = Cli::cargo_bin("backdrill")
        .unwrap()
        .env("E2E_PW", PW)
        .args(["cleanpoint", "--json", "--asset", "files", "-c"])
        .arg(cfg)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "suspicious means exit 1\n{stdout}\n{stderr}");
    let r: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(r["examined"], 6, "{stdout}");
    let t = r["transitions"].as_array().unwrap();
    // Ordinary days: clean. The attack: suspicious. Afterwards: tainted.
    for (i, tr) in t.iter().enumerate() {
        assert_eq!(tr["suspicious"], i == 3, "transition {i}: {tr}");
        assert!(tr.get("sample_error").is_none(), "transition {i}: {tr}");
    }
    assert_eq!(r["onset"]["id"], t[3]["snapshot"]["id"]);
    assert_eq!(r["clean_point"]["id"], t[2]["snapshot"]["id"]);
    assert_eq!(r["tainted"].as_array().unwrap().len(), 2);
    let kinds: Vec<&str> = t[3]["signals"].as_array().unwrap().iter().map(|s| s["kind"].as_str().unwrap()).collect();
    match attack {
        Attack::RenameWithNotes => {
            assert!(kinds.contains(&"ransom_note"), "{kinds:?}");
            assert!(kinds.contains(&"mass_rename"), "{kinds:?}");
        }
        Attack::InPlace => {}
    }
    // Every attack rewrites content; the restored samples must show it.
    let high = t[3]["signals"].as_array().unwrap().iter().find(|s| s["kind"] == "turned_high_entropy");
    let high = high.unwrap_or_else(|| panic!("no entropy signal: {kinds:?}\n{stdout}"));
    assert!(high["sampled"].as_u64().unwrap() >= 3 && high["high"] == high["sampled"], "{high}");
    // Nothing restored is left behind.
    let scratch = cfg.parent().unwrap().join("scratch");
    assert_eq!(std::fs::read_dir(&scratch).unwrap().count(), 0, "scratch not cleaned");
    r
}

fn bd() -> Cli {
    let mut c = Cli::cargo_bin("backdrill").unwrap();
    c.env("E2E_PW", PW);
    c
}

/// Sign a clean-point report, verify it, catch tampering; then drill the
/// clean point with `run --snapshot`, which must not count for compliance.
fn sign_verify_and_drill(cfg: &Path, report: &serde_json::Value) {
    use predicates::str::contains;
    let dir = cfg.parent().unwrap();
    let key = dir.join("runner.key");
    bd().args(["keygen", "--out"]).arg(&key).assert().success();
    let signed = dir.join("cleanpoint.dsse.json");
    bd().args(["cleanpoint", "--asset", "files", "--samples", "3", "--sign"])
        .arg(&signed)
        .arg("-c")
        .arg(cfg)
        .assert()
        .code(1);
    let clean = report["clean_point"]["id"].as_str().unwrap();
    bd().args(["verify", "--pubkey"])
        .arg(key.with_extension("pub"))
        .arg(&signed)
        .assert()
        .success()
        .stdout(contains(format!("clean_point={}", &clean[..12])));
    // An existing file is never overwritten.
    bd().args(["cleanpoint", "--asset", "files", "--sign"]).arg(&signed).arg("-c").arg(cfg).assert().code(2);

    let mut env: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&signed).unwrap()).unwrap();
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let payload = String::from_utf8(b64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    env["payload"] = b64.encode(payload.replace(clean, &"0".repeat(64))).into();
    let forged = dir.join("forged.dsse.json");
    std::fs::write(&forged, env.to_string()).unwrap();
    bd().args(["verify", "--pubkey"]).arg(key.with_extension("pub")).arg(&forged).assert().code(1);

    bd().args(["run", "--asset", "files", "--snapshot"])
        .arg(&clean[..12])
        .arg("-c")
        .arg(cfg)
        .assert()
        .success()
        .stdout(contains("Pinned"))
        .stdout(contains(&clean[..12]));
    bd().args(["status", "-c"]).arg(cfg).assert().code(1).stdout(contains("no passing drill on record"));
    bd().args(["run", "--snapshot", "deadbeef", "-c"]).arg(cfg).assert().code(2);
    record_alert_and_report(cfg, clean);
}

/// Scheduled use: `--record suspicious` keeps signed reports with the
/// evidence, the alert command fires once per onset, metrics are written,
/// and `report` shows the incident with the clean point's drill.
fn record_alert_and_report(cfg: &Path, clean: &str) {
    use predicates::str::contains;
    let dir = cfg.parent().unwrap();
    let alerts = dir.join("alerts.log");
    let policy = std::fs::read_to_string(cfg).unwrap().replacen(
        "[[asset]]",
        &format!(
            "metrics_dir = \"{}\"\n\n[cleanpoint]\nalert_command = 'echo \"$BACKDRILL_ASSET $BACKDRILL_ONSET              $BACKDRILL_CLEAN_POINT $(wc -l < \"$BACKDRILL_REPORT_FILE\") $BACKDRILL_RECORD\" >> {}'\n\n[[asset]]",
            dir.join("metrics").display(),
            alerts.display()
        ),
        1,
    );
    // metrics_dir belongs to [evidence]: put it before the new table.
    let policy = policy.replacen("\n\n[cleanpoint]", "\n[cleanpoint]", 1);
    std::fs::write(cfg, &policy).unwrap();
    for _ in 0..2 {
        bd().args(["cleanpoint", "--samples", "3", "--record", "suspicious", "-c"]).arg(cfg).assert().code(1);
    }
    let log = std::fs::read_to_string(&alerts).unwrap();
    assert_eq!(log.lines().count(), 1, "one alert per onset, not per run: {log}");
    let fields: Vec<&str> = log.split_whitespace().collect();
    assert_eq!((fields[0], fields[2]), ("files", clean), "{log}");
    assert!(fields[3].parse::<u32>().unwrap() > 5, "report file passed: {log}");
    assert!(fields[4].contains("/files/cleanpoint/"), "record path passed: {log}");
    let records = std::fs::read_dir(dir.join("evidence/files/cleanpoint"))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".dsse.json"))
        .count();
    assert_eq!(records, 2);
    let prom = std::fs::read_to_string(dir.join("metrics/backdrill-cleanpoint-files.prom")).unwrap();
    assert!(prom.contains("backdrill_cleanpoint_suspicious{asset=\"files\"} 1"), "{prom}");
    assert!(prom.contains("backdrill_cleanpoint_success{asset=\"files\"} 1"), "{prom}");

    bd().args(["report", "-c"])
        .arg(cfg)
        .assert()
        .code(1)
        .stdout(contains("## Incidents and clean points"))
        .stdout(contains(format!("`{}` (", &clean[..8])))
        .stdout(contains("PASS (run #1"));
    // A forged record is reported, not hidden.
    std::fs::write(dir.join("evidence/files/cleanpoint/zz-forged.dsse.json"), "{}").unwrap();
    bd().args(["report", "-c"]).arg(cfg).assert().stdout(contains("FAILED verification"));
    // The ledger itself is unaffected by the records next to it.
    bd().args(["verify", "--pubkey"])
        .arg(dir.join("runner.pub"))
        .arg("--ledger")
        .arg(dir.join("evidence"))
        .assert()
        .success();
}

fn restic_scenario(attack: Attack) {
    if !have("restic", "version") {
        eprintln!("skipping: restic not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let restic = |args: &[&str]| {
        let mut c = Command::new("restic");
        c.env("RESTIC_REPOSITORY", &repo).env("RESTIC_PASSWORD", PW).args(args);
        run_ok(&mut c);
    };
    restic(&["init", "-q"]);
    let cfg = scenario(
        tmp.path(),
        &format!("type = \"restic\"\nrepository = \"{}\"\npassword_env = \"E2E_PW\"", repo.display()),
        attack,
        |data| restic(&["backup", "-q", data.to_str().unwrap()]),
    );
    let report = expect_clean_point(&cfg, attack);
    if let Attack::RenameWithNotes = attack {
        sign_verify_and_drill(&cfg, &report);
    }
}

#[test]
fn restic_rename_attack() {
    restic_scenario(Attack::RenameWithNotes);
}

#[test]
fn restic_in_place_attack() {
    restic_scenario(Attack::InPlace);
}

#[test]
fn borg_rename_attack() {
    if !have("borg", "--version") {
        eprintln!("skipping: borg not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let borg = |args: &[&str]| {
        let mut c = Command::new("borg");
        c.env("BORG_PASSPHRASE", PW).args(args);
        run_ok(&mut c);
    };
    borg(&["init", "--encryption=repokey-blake2", repo.to_str().unwrap()]);
    let mut n = 0;
    let cfg = scenario(
        tmp.path(),
        &format!("type = \"borg\"\nrepository = \"{}\"\npassword_env = \"E2E_PW\"", repo.display()),
        Attack::RenameWithNotes,
        |data| {
            n += 1;
            borg(&["create", &format!("{}::files-{n}", repo.display()), data.to_str().unwrap()]);
        },
    );
    expect_clean_point(&cfg, Attack::RenameWithNotes);
}

#[test]
fn kopia_in_place_attack() {
    if !have("kopia", "--version") {
        eprintln!("skipping: kopia not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let kopia = |args: &[&str]| {
        let mut c = Command::new("kopia");
        c.env("KOPIA_PASSWORD", PW)
            .env("KOPIA_CHECK_FOR_UPDATES", "false")
            .env("KOPIA_LOG_DIR", dir.join("kopia-logs"))
            .env("KOPIA_CACHE_DIRECTORY", dir.join("kopia-cache"))
            .env("KOPIA_CONFIG_PATH", dir.join("admin.config"))
            .args(args);
        run_ok(&mut c);
    };
    kopia(&["repository", "create", "filesystem", "--path", dir.join("store").to_str().unwrap()]);
    let cfg = scenario(
        dir,
        &format!(
            "type = \"kopia\"\nconfig_file = \"{}\"\ncache_dir = \"{}\"\npassword_env = \"E2E_PW\"",
            dir.join("admin.config").display(),
            dir.join("runner-cache").display()
        ),
        Attack::InPlace,
        |data| kopia(&["snapshot", "create", data.to_str().unwrap()]),
    );
    expect_clean_point(&cfg, Attack::InPlace);
}
