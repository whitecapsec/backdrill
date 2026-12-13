//! End-to-end Rekor anchoring through the real CLI, against a live Rekor v2
//! log. Skips unless one is configured:
//!
//!   BACKDRILL_REKOR_URL      e.g. http://localhost:3003
//!   BACKDRILL_REKOR_LOG_KEY  the log's checkpoint public key (PEM)
//!   BACKDRILL_REKOR_ORIGIN   the checkpoint origin, e.g. rekor-local
//!
//! `docker compose -f posix-compose.yml up` in a rekor-tiles checkout gives
//! exactly those (tests/testdata/pki/ed25519-pub-key.pem, `rekor-local`).

use std::path::Path;
use std::process::Command;

use assert_cmd::Command as Cli;
use predicates::str::contains;

fn live() -> Option<(String, String, String)> {
    let url = std::env::var("BACKDRILL_REKOR_URL").ok()?;
    Some((url, std::env::var("BACKDRILL_REKOR_LOG_KEY").ok()?, std::env::var("BACKDRILL_REKOR_ORIGIN").ok()?))
}

fn have_restic() -> bool {
    Command::new("restic").arg("version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn bd() -> Cli {
    let mut c = Cli::cargo_bin("backdrill").unwrap();
    c.env("RESTIC_PASSWORD", "pw");
    c
}

#[test]
fn rekor_receipts_through_the_cli() {
    let Some((url, log_key, origin)) = live() else {
        eprintln!("skipping: BACKDRILL_REKOR_URL / _LOG_KEY / _ORIGIN not set");
        return;
    };
    if !have_restic() {
        eprintln!("skipping: restic not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let data = d.join("data");
    std::fs::create_dir_all(&data).unwrap();
    for i in 0..5 {
        std::fs::write(data.join(format!("f{i}.txt")), format!("row {i}\n")).unwrap();
    }
    let repo = d.join("repo");
    let restic = |args: &[&str]| {
        let out = Command::new("restic").env("RESTIC_PASSWORD", "pw").args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    restic(&["init", "-q", "-r", repo.to_str().unwrap()]);
    restic(&["-q", "-r", repo.to_str().unwrap(), "backup", data.to_str().unwrap()]);
    bd().args(["keygen", "--out"]).arg(d.join("runner.key")).assert().success();

    let policy = format!(
        r#"
[evidence]
dir = "{ev}"
signing_key = "{key}"
[evidence.anchor.rekor]
url = "{url}"
log_public_key = "{log_key}"
origin = "{origin}"

[[asset]]
name = "files"
[asset.slo]
rpo = "1h"
rto = "5m"
test_interval = "1d"
[asset.source]
type = "restic"
repository = "{repo}"
password_env = "RESTIC_PASSWORD"
[asset.drill]
pick = ["latest"]
[[asset.check]]
type = "size"
min_files = 5
"#,
        ev = d.join("evidence").display(),
        key = d.join("runner.key").display(),
        repo = repo.display(),
    );
    let cfg = d.join("backdrill.toml");
    std::fs::write(&cfg, policy).unwrap();

    for _ in 0..2 {
        bd().args(["run", "-c"]).arg(&cfg).assert().success().stdout(contains("Rekor log index"));
    }
    let verify = |ledger: &Path| {
        let mut c = bd();
        c.args(["verify", "--pubkey"]).arg(d.join("runner.pub")).arg("--ledger").arg(ledger).args([
            "--rekor-key",
            &log_key,
            "--rekor-origin",
            &origin,
        ]);
        c.assert()
    };
    verify(&d.join("evidence")).success().stdout(contains("Rekor receipts through sequence 2"));
    bd().args(["status", "-c"]).arg(&cfg).assert().success();

    // Delete the newest run but not its receipt: caught.
    let newest = std::fs::read_dir(d.join("evidence/files"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".dsse.json"))
        .max()
        .unwrap();
    std::fs::remove_file(&newest).unwrap();
    verify(&d.join("evidence")).code(1).stdout(contains("runs were deleted"));
    bd().args(["status", "-c"]).arg(&cfg).assert().code(1);
}
