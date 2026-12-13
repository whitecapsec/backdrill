//! restic backend: shells out to the `restic` binary with `--json`.
//!
//! Security model: the repository password is passed only through the
//! child's environment (never argv, never logged), and `--no-lock` is used
//! by default so the drill runner can hold read-only storage credentials.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use super::{classify_lock_failure, redact_location, Backend, FileMeta, RestoreStats, Snapshot, WriteProbe};
use crate::exec;
use crate::policy::ResticSource;

pub struct Restic {
    cfg: ResticSource,
}

#[derive(Deserialize)]
struct RawSnapshot {
    id: String,
    time: String,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

impl Restic {
    pub fn new(cfg: ResticSource) -> Self {
        Self { cfg }
    }

    fn binary(&self) -> PathBuf {
        self.cfg.binary.clone().unwrap_or_else(|| PathBuf::from("restic"))
    }

    fn command(&self) -> Result<Command> {
        self.command_with(self.cfg.no_lock)
    }

    fn command_with(&self, no_lock: bool) -> Result<Command> {
        let mut c = Command::new(self.binary());
        c.env("RESTIC_REPOSITORY", &self.cfg.repository).env_remove("RESTIC_REPOSITORY_FILE");
        // When the policy names a password source, it must be the only one:
        // ambient restic variables would otherwise take precedence silently.
        // With no source configured, restic's own environment is used as-is.
        let configured =
            self.cfg.password_env.is_some() || self.cfg.password_file.is_some() || self.cfg.password_command.is_some();
        if configured {
            for v in ["RESTIC_PASSWORD", "RESTIC_PASSWORD_FILE", "RESTIC_PASSWORD_COMMAND"] {
                c.env_remove(v);
            }
        }
        if let Some(var) = &self.cfg.password_env {
            let pw = std::env::var(var).with_context(|| format!("password_env {var} is not set"))?;
            c.env("RESTIC_PASSWORD", pw);
        } else if let Some(file) = &self.cfg.password_file {
            c.env("RESTIC_PASSWORD_FILE", file);
        } else if let Some(cmd) = &self.cfg.password_command {
            c.env("RESTIC_PASSWORD_COMMAND", cmd);
        }
        if no_lock {
            c.arg("--no-lock");
        }
        c.arg("--no-cache").arg("--quiet");
        Ok(c)
    }
}

#[derive(Deserialize)]
struct RestoreSize {
    total_size: u64,
}

#[derive(Deserialize)]
struct LsNode {
    #[serde(default)]
    struct_type: Option<String>,
    #[serde(default)]
    message_type: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    mtime: Option<String>,
}

/// Regular files from `restic ls --json` (one JSON object per line).
fn parse_ls(out: &[u8]) -> Result<Vec<FileMeta>> {
    let mut files = Vec::new();
    for line in out.split(|b| *b == b'\n').filter(|l| !l.iter().all(u8::is_ascii_whitespace)) {
        let n: LsNode = serde_json::from_slice(line).context("parsing `restic ls --json`")?;
        let node = n.struct_type.as_deref() == Some("node") || n.message_type.as_deref() == Some("node");
        if !node || n.kind.as_deref() != Some("file") {
            continue;
        }
        let path = n.path.context("restic ls: file node without a path")?;
        files.push(FileMeta { path, size: n.size.unwrap_or(0), mtime: n.mtime.unwrap_or_default(), content: None });
    }
    Ok(files)
}

/// Escape a literal path for restic's `--include` glob syntax.
fn glob_escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn parse_snapshots(json: &[u8]) -> Result<Vec<Snapshot>> {
    let raw: Vec<RawSnapshot> = serde_json::from_slice(json).context("parsing `restic snapshots --json`")?;
    raw.into_iter()
        .map(|r| {
            let time = chrono::DateTime::parse_from_rfc3339(&r.time)
                .with_context(|| format!("snapshot {} has bad time {:?}", r.id, r.time))?
                .with_timezone(&chrono::Utc);
            if r.id.len() != 64 || hex::decode(&r.id).is_err() {
                bail!("unexpected restic snapshot id {:?}", r.id);
            }
            Ok(Snapshot { id: r.id, time, hostname: r.hostname, paths: r.paths, tags: r.tags.unwrap_or_default() })
        })
        .collect()
}

impl Backend for Restic {
    fn kind(&self) -> &'static str {
        "restic"
    }

    fn location(&self) -> String {
        redact_location(&self.cfg.repository)
    }

    fn version(&self) -> Result<String> {
        let out = exec::run_ok(Command::new(self.binary()).arg("version"), Some(Duration::from_secs(30)))?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let mut c = self.command()?;
        c.args(["snapshots", "--json"]);
        if let Some(h) = &self.cfg.host {
            c.args(["--host", h]);
        }
        for t in &self.cfg.tags {
            c.args(["--tag", t]);
        }
        for p in &self.cfg.paths {
            c.args(["--path", p]);
        }
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(600)))?;
        parse_snapshots(&out.stdout)
    }

    fn restore(&self, snap: &Snapshot, target: &Path, include: &[String], timeout: Duration) -> Result<RestoreStats> {
        let mut c = self.command()?;
        c.arg("restore").arg(&snap.id).arg("--target").arg(target);
        for i in include {
            c.args(["--include", i]);
        }
        exec::run_ok(&mut c, Some(timeout))?;
        let mut stats = RestoreStats::default();
        for e in walkdir::WalkDir::new(target).follow_links(false) {
            let e = e?;
            if e.file_type().is_file() {
                stats.files += 1;
                stats.bytes += e.metadata()?.len();
            }
        }
        Ok(stats)
    }

    /// Run a read-only command *without* `--no-lock`: restic then creates
    /// and removes a lock file, which only works with write access. Nothing
    /// else in the repository changes.
    fn probe_write(&self) -> Result<WriteProbe> {
        let mut c = self.command_with(false)?;
        c.args(["snapshots", "--json", "--latest", "1"]);
        let out = exec::run(&mut c, Some(Duration::from_secs(300)))?;
        Ok(if out.status.success() {
            WriteProbe::Writable
        } else {
            classify_lock_failure(&String::from_utf8_lossy(&out.stderr))
        })
    }

    fn id_digest(&self) -> &'static str {
        // restic snapshot IDs are the SHA-256 of the snapshot object.
        "sha256"
    }

    fn list_files(&self, snap: &Snapshot) -> Result<Vec<FileMeta>> {
        let mut c = self.command()?;
        c.args(["ls", "--json"]).arg(&snap.id);
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(3600)))?;
        parse_ls(&out.stdout)
    }

    fn restore_files(
        &self,
        snap: &Snapshot,
        target: &Path,
        paths: &[String],
        timeout: Duration,
    ) -> Result<RestoreStats> {
        if paths.is_empty() {
            return Ok(RestoreStats::default());
        }
        let patterns: Vec<String> = paths.iter().map(|p| glob_escape(p)).collect();
        self.restore(snap, target, &patterns, timeout)
    }

    fn restore_size(&self, snap: &Snapshot) -> Result<Option<u64>> {
        let mut c = self.command()?;
        c.args(["stats", "--mode", "restore-size", "--json"]).arg(&snap.id);
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(1800)))?;
        let r: RestoreSize = serde_json::from_slice(&out.stdout).context("parsing `restic stats --json`")?;
        Ok(Some(r.total_size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ls_keeps_regular_files() {
        let out = br#"{"time":"2026-12-13T10:27:12Z","paths":["/d"],"id":"85","struct_type":"snapshot"}
{"name":"d","type":"dir","path":"/d","mtime":"2026-12-13T10:27:11Z","struct_type":"node"}
{"name":"a.txt","type":"file","path":"/d/a.txt","size":6,"mtime":"2026-12-13T10:27:09.949399523Z","struct_type":"node"}
{"name":"l","type":"symlink","path":"/d/l","mtime":"2026-12-13T10:27:09Z","struct_type":"node"}
{"name":"b","type":"file","path":"/d/b","size":0,"mtime":"2026-12-13T10:27:09Z","message_type":"node"}
"#;
        let f = parse_ls(out).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(
            f[0],
            FileMeta {
                path: "/d/a.txt".into(),
                size: 6,
                mtime: "2026-12-13T10:27:09.949399523Z".into(),
                content: None
            }
        );
        assert_eq!(f[1].path, "/d/b");
    }

    #[test]
    fn include_paths_are_escaped() {
        assert_eq!(glob_escape("/d/w[1]/f*?.txt"), r"/d/w\[1\]/f\*\?.txt");
        assert_eq!(glob_escape(r"/d/a\b"), r"/d/a\\b");
    }

    #[test]
    fn parses_restic_json() {
        let j = br#"[{"time":"2026-12-04T10:00:00.123456789+05:30","tree":"aa","paths":["/data"],
            "hostname":"db-1","username":"root","tags":["pg"],
            "id":"4bba301e4f8a7e8d35a4a1d1e4c35c1a2b9f1c4f2a0e0bb5e8a8f1e7a9c2d3e4","short_id":"4bba301e"},
            {"time":"2026-12-03T10:00:00Z","tree":"bb","paths":["/data"],
            "id":"5bba301e4f8a7e8d35a4a1d1e4c35c1a2b9f1c4f2a0e0bb5e8a8f1e7a9c2d3e4"}]"#;
        let s = parse_snapshots(j).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].time.to_rfc3339(), "2026-12-04T04:30:00.123456789+00:00");
        assert_eq!(s[0].tags, vec!["pg"]);
        assert!(s[1].tags.is_empty());
    }

    #[test]
    fn classifies_lock_failures() {
        let s3 = "Fatal: unable to create lock in backend: repository is already locked? \
                  AccessDenied: Access Denied, status code: 403";
        assert!(matches!(classify_lock_failure(s3), WriteProbe::ReadOnly(_)));
        let fs = "unable to create lock in backend: open /r/locks/x: read-only file system";
        assert!(matches!(classify_lock_failure(fs), WriteProbe::ReadOnly(_)));
        assert!(matches!(classify_lock_failure("Fatal: wrong password or no key found"), WriteProbe::Unknown(_)));
    }

    #[test]
    fn rejects_garbage_ids() {
        let j = br#"[{"time":"2026-12-03T10:00:00Z","id":"../../x"}]"#;
        assert!(parse_snapshots(j).is_err());
    }
}
