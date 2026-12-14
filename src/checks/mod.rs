//! Checks run against a restored snapshot. Each returns a pass/fail result
//! with a human-readable detail; infrastructure errors become failures too,
//! because "we could not prove it restores" is a failed drill.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend::Snapshot;
use crate::exec;
use crate::policy::{snapshot_rel, Check};

pub mod entropy;
pub mod manifest;
pub mod postgres;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckResult {
    #[serde(rename = "type")]
    pub kind: String,
    pub passed: bool,
    pub detail: String,
    pub duration_ms: u64,
}

/// Everything a check may look at.
pub struct Ctx<'a> {
    pub restore_root: &'a Path,
    pub snapshot: &'a Snapshot,
    pub asset: &'a str,
    pub scratch: &'a Path,
}

impl Ctx<'_> {
    /// Map a snapshot path to its restored location, refusing to cross any
    /// symlink inside the restored tree. Restored data is untrusted: a
    /// snapshot holding `var/backups -> /root` must not make a check read
    /// (or hash, or load into Postgres) a file on the drill host, and an
    /// absolute symlink must not let a check pass against the live copy.
    pub fn resolve(&self, snapshot_path: &str) -> Result<PathBuf> {
        let rel = snapshot_rel(snapshot_path)?;
        let mut p = self.restore_root.to_path_buf();
        for c in rel.components() {
            p.push(c);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!(
                        "{snapshot_path}: {} is a symlink in the restored data; refusing to follow it",
                        c.as_os_str().to_string_lossy()
                    )
                }
                Ok(_) => {}
                Err(_) => break, // missing: the caller reports it in context
            }
        }
        Ok(self.restore_root.join(rel))
    }

    /// Like [`Ctx::resolve`], and the target must be a regular file (not a
    /// FIFO or device that would hang or mislead a reader).
    pub fn resolve_file(&self, snapshot_path: &str) -> Result<PathBuf> {
        let p = self.resolve(snapshot_path)?;
        let m = std::fs::symlink_metadata(&p).with_context(|| format!("{snapshot_path} missing from restore"))?;
        if !m.file_type().is_file() {
            bail!("{snapshot_path} is not a regular file in the restore");
        }
        Ok(p)
    }
}

pub fn run(check: &Check, ctx: &Ctx) -> CheckResult {
    let start = Instant::now();
    let outcome = eval(check, ctx);
    let (passed, detail) = match outcome {
        Ok(d) => (true, d),
        Err(e) => (false, format!("{e:#}")),
    };
    CheckResult { kind: check.kind().to_string(), passed, detail, duration_ms: start.elapsed().as_millis() as u64 }
}

fn eval(check: &Check, ctx: &Ctx) -> Result<String> {
    match check {
        Check::Exists { path } => {
            let p = ctx.resolve(path)?;
            let m = std::fs::symlink_metadata(&p).with_context(|| format!("{path} missing from restore"))?;
            Ok(format!("{path} present ({} bytes)", m.len()))
        }
        Check::Sha256 { path, digest } => {
            let got = sha256_file(&ctx.resolve_file(path)?).with_context(|| format!("hashing {path}"))?;
            if !got.eq_ignore_ascii_case(digest) {
                bail!("{path} sha256 {got} != expected {digest}");
            }
            Ok(format!("{path} sha256 matches"))
        }
        Check::Size { min_files, min_bytes } => {
            let (files, bytes) = tree_size(ctx.restore_root)?;
            if let Some(m) = min_files {
                if files < *m {
                    bail!("restored {files} files, expected at least {m}");
                }
            }
            if let Some(m) = min_bytes {
                if bytes < *m {
                    bail!("restored {bytes} bytes, expected at least {m}");
                }
            }
            Ok(format!("{files} files, {bytes} bytes"))
        }
        Check::Canary { path, max_lag } => canary(ctx, path, *max_lag),
        Check::Manifest { path, max_missing } => manifest::check(ctx, path, *max_missing),
        Check::Entropy { max_ratio, threshold_bits, sample_files } => {
            let r = entropy::scan(ctx.restore_root, *threshold_bits, *sample_files)?;
            let detail = format!(
                "{}/{} sampled files above {threshold_bits} bits/byte (ratio {:.3}, max {max_ratio})",
                r.high,
                r.sampled,
                r.ratio()
            );
            if r.sampled > 0 && r.ratio() > *max_ratio {
                bail!("possible encrypted content: {detail}; examples: {}", r.examples.join(", "));
            }
            Ok(detail)
        }
        Check::Command { run, timeout } => {
            // Only a minimal environment: the policy's secrets (e.g. the restic
            // password variable) must not reach a command that reads
            // attacker-influenced restored data.
            let mut c = Command::new("sh");
            c.env_clear();
            for v in ["PATH", "HOME", "LANG", "LC_ALL", "TZ"] {
                if let Some(x) = std::env::var_os(v) {
                    c.env(v, x);
                }
            }
            c.env("TMPDIR", ctx.scratch)
                .arg("-c")
                .arg(run)
                .current_dir(ctx.restore_root)
                .env("BACKDRILL_RESTORE_DIR", ctx.restore_root)
                .env("BACKDRILL_SNAPSHOT_ID", &ctx.snapshot.id)
                .env("BACKDRILL_SNAPSHOT_TIME", ctx.snapshot.time.to_rfc3339())
                .env("BACKDRILL_ASSET", ctx.asset);
            let out = exec::run(&mut c, Some(timeout.unwrap_or(Duration::from_secs(600))))?;
            let msg = exec::tail(if out.status.success() { &out.stdout } else { &out.stderr }, 500);
            if !out.status.success() {
                bail!("command exited {}: {msg}", out.status);
            }
            Ok(if msg.is_empty() { "exit 0".into() } else { msg })
        }
        Check::Postgres(pg) => postgres::run(pg, ctx),
    }
}

/// Canary files hold an RFC 3339 timestamp on their first line, written by
/// `backdrill canary` right before the backup job. The gap between that
/// timestamp and the snapshot time is how stale the backed-up data was.
fn canary(ctx: &Ctx, path: &str, max_lag: Duration) -> Result<String> {
    let p = ctx.resolve_file(path)?;
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(std::fs::File::open(&p)?, 4096), &mut raw)
        .with_context(|| format!("reading canary {path}"))?;
    let line = raw.lines().next().unwrap_or("").trim();
    let written: DateTime<Utc> = DateTime::parse_from_rfc3339(line)
        .with_context(|| format!("canary {path} does not start with an RFC 3339 timestamp"))?
        .with_timezone(&Utc);
    let lag = ctx.snapshot.time.signed_duration_since(written);
    if lag < chrono::Duration::seconds(-300) {
        bail!("canary {path} written {} after the snapshot; clock skew or tampering", fmt_chrono(-lag));
    }
    let max = chrono::Duration::from_std(max_lag)?;
    if lag > max {
        bail!(
            "canary {path} is {} older than the snapshot (max {}): the backup captured stale data",
            fmt_chrono(lag),
            humantime::format_duration(max_lag)
        );
    }
    Ok(format!("canary lag {}", fmt_chrono(lag.max(chrono::Duration::zero()))))
}

fn fmt_chrono(d: chrono::Duration) -> String {
    humantime::format_duration(Duration::from_secs(d.num_seconds().max(0) as u64)).to_string()
}

pub fn sha256_file(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

fn tree_size(root: &Path) -> Result<(u64, u64)> {
    let (mut files, mut bytes) = (0, 0);
    for e in walkdir::WalkDir::new(root).follow_links(false) {
        let e = e?;
        if e.file_type().is_file() {
            files += 1;
            bytes += e.metadata()?.len();
        }
    }
    Ok((files, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn ctx_for<'a>(root: &'a Path, snap: &'a Snapshot) -> Ctx<'a> {
        Ctx { restore_root: root, snapshot: snap, asset: "t", scratch: root }
    }

    fn snap_at(t: DateTime<Utc>) -> Snapshot {
        Snapshot { id: "0".repeat(64), time: t, hostname: None, paths: vec![], tags: vec![] }
    }

    #[test]
    fn canary_detects_stale_data() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("data")).unwrap();
        std::fs::write(d.path().join("data/canary"), "2026-12-01T00:00:00Z\n").unwrap();
        let fresh = snap_at(Utc.with_ymd_and_hms(2026, 12, 1, 0, 5, 0).unwrap());
        let stale = snap_at(Utc.with_ymd_and_hms(2026, 12, 3, 0, 0, 0).unwrap());
        let chk = Check::Canary { path: "/data/canary".into(), max_lag: Duration::from_secs(3600) };
        assert!(run(&chk, &ctx_for(d.path(), &fresh)).passed);
        let r = run(&chk, &ctx_for(d.path(), &stale));
        assert!(!r.passed);
        assert!(r.detail.contains("stale"), "{}", r.detail);
    }

    #[test]
    fn sha_exists_size_command() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), "hello").unwrap();
        let s = snap_at(Utc::now());
        let c = ctx_for(d.path(), &s);
        let good = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(run(&Check::Sha256 { path: "/f".into(), digest: good.into() }, &c).passed);
        assert!(!run(&Check::Sha256 { path: "/f".into(), digest: "0".repeat(64) }, &c).passed);
        assert!(run(&Check::Exists { path: "f".into() }, &c).passed);
        assert!(!run(&Check::Exists { path: "nope".into() }, &c).passed);
        assert!(run(&Check::Size { min_files: Some(1), min_bytes: Some(5) }, &c).passed);
        assert!(!run(&Check::Size { min_files: Some(2), min_bytes: None }, &c).passed);
        let ok = Check::Command { run: "test \"$(cat f)\" = hello".into(), timeout: None };
        assert!(run(&ok, &c).passed);
        let bad = Check::Command { run: "echo nope >&2; exit 1".into(), timeout: None };
        let r = run(&bad, &c);
        assert!(!r.passed && r.detail.contains("nope"));
    }
}

#[cfg(test)]
mod symlink_tests {
    use super::*;

    #[test]
    fn symlinks_in_restore_are_not_followed() {
        let host = tempfile::tempdir().unwrap();
        std::fs::write(host.path().join("secret"), "TOPSECRET").unwrap();
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("var")).unwrap();
        std::os::unix::fs::symlink(host.path(), d.path().join("var/live")).unwrap();
        std::os::unix::fs::symlink(host.path().join("secret"), d.path().join("var/f")).unwrap();
        let s = Snapshot { id: "0".repeat(64), time: Utc::now(), hostname: None, paths: vec![], tags: vec![] };
        let c = Ctx { restore_root: d.path(), snapshot: &s, asset: "t", scratch: d.path() };
        for p in ["/var/live/secret", "/var/f"] {
            let r = run(&Check::Sha256 { path: p.into(), digest: "0".repeat(64) }, &c);
            assert!(!r.passed && r.detail.contains("symlink"), "{p}: {}", r.detail);
            assert!(!run(&Check::Exists { path: p.into() }, &c).passed, "{p}");
        }
    }

    #[test]
    fn command_check_gets_no_secrets() {
        std::env::set_var("BACKDRILL_TEST_SECRET_CMD", "hunter2");
        let d = tempfile::tempdir().unwrap();
        let s = Snapshot { id: "0".repeat(64), time: Utc::now(), hostname: None, paths: vec![], tags: vec![] };
        let c = Ctx { restore_root: d.path(), snapshot: &s, asset: "t", scratch: d.path() };
        let chk = Check::Command { run: "test -z \"$BACKDRILL_TEST_SECRET_CMD\"".into(), timeout: None };
        assert!(run(&chk, &c).passed);
    }
}
