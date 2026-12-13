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
fn expect_clean_point(cfg: &Path, attack: Attack) {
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
    expect_clean_point(&cfg, attack);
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
