//! Borg backend: shells out to `borg` (1.x) with `--json` output.
//!
//! Borg addresses archives by name, not ID, so restores look the name up
//! from the ID first. Archive IDs are keyed HMACs in Borg, so an outside
//! verifier cannot recompute them; the digest is recorded under its own
//! name (`borg-archive-id`), never as `sha256`.
//!
//! Layout contract: archives store paths without the leading `/`, so an
//! extract run inside `target` yields `target/<absolute source path>`, the
//! same layout the restic backend produces.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{NaiveDateTime, TimeZone, Utc};
use serde::Deserialize;

use super::{
    check_hex_id, classify_lock_failure, read_secret, redact_location, Backend, FileMeta, RestoreStats, Snapshot,
    WriteProbe,
};
use crate::exec;
use crate::policy::BorgSource;

pub struct Borg {
    cfg: BorgSource,
}

#[derive(Deserialize)]
struct ListJson {
    archives: Vec<ArchiveEntry>,
}

#[derive(Deserialize)]
struct ArchiveEntry {
    id: String,
    name: String,
    /// Naive timestamp in UTC (the runner forces `TZ=UTC`).
    time: String,
}

#[derive(Deserialize)]
struct InfoJson {
    archives: Vec<InfoEntry>,
}

#[derive(Deserialize)]
struct InfoEntry {
    stats: InfoStats,
}

#[derive(Deserialize)]
struct InfoStats {
    original_size: u64,
}

impl Borg {
    pub fn new(cfg: BorgSource) -> Self {
        Self { cfg }
    }

    fn binary(&self) -> PathBuf {
        self.cfg.binary.clone().unwrap_or_else(|| PathBuf::from("borg"))
    }

    fn command(&self) -> Result<Command> {
        self.command_with_lock(!self.cfg.no_lock)
    }

    /// A borg command with the policy's passphrase source. `lock = false`
    /// adds `--bypass-lock`; the write probe needs `lock = true`.
    fn command_with_lock(&self, lock: bool) -> Result<Command> {
        let mut c = Command::new(self.binary());
        // Borg writes and reads naive local timestamps; pin the zone so the
        // parsed times are UTC wherever the runner happens to live.
        c.env("TZ", "UTC");
        // Global options go before the subcommand; callers append that.
        if !lock {
            c.arg("--bypass-lock");
        }
        let configured =
            self.cfg.password_env.is_some() || self.cfg.password_file.is_some() || self.cfg.password_command.is_some();
        if configured {
            for v in ["BORG_PASSPHRASE", "BORG_PASSCOMMAND", "BORG_PASSPHRASE_FD"] {
                c.env_remove(v);
            }
        }
        if let Some(pw) = read_secret(self.cfg.password_env.as_deref(), self.cfg.password_file.as_deref())? {
            c.env("BORG_PASSPHRASE", pw);
        } else if let Some(cmd) = &self.cfg.password_command {
            c.env("BORG_PASSCOMMAND", cmd);
        }
        Ok(c)
    }

    /// Every archive in the repository, with its name, ID and time.
    fn archives(&self, timeout: Duration) -> Result<Vec<ArchiveEntry>> {
        let mut c = self.command()?;
        c.args(["list", "--json"]).arg(&self.cfg.repository);
        let out = exec::run_ok(&mut c, Some(timeout))?;
        let list: ListJson = serde_json::from_slice(&out.stdout).context("parsing `borg list --json`")?;
        Ok(list.archives)
    }

    /// Archive ID to hostname, from a format string (JSON omits the host).
    fn hostnames(&self, timeout: Duration) -> Result<HashMap<String, String>> {
        let mut c = self.command()?;
        c.args(["list", "--format", "{id}\t{hostname}{NL}"]).arg(&self.cfg.repository);
        let out = exec::run_ok(&mut c, Some(timeout))?;
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .map(|(id, host)| (id.to_string(), host.to_string()))
            .collect())
    }

    fn name_of(&self, id: &str) -> Result<String> {
        self.archives(Duration::from_secs(600))?
            .into_iter()
            .find(|a| a.id == id)
            .map(|a| a.name)
            .ok_or_else(|| anyhow!("borg archive {id} is no longer in the repository"))
    }
}

/// Build snapshots from the two `borg list` outputs, keeping the ones whose
/// host matches (when a host is configured).
fn build_snapshots(
    archives: Vec<ArchiveEntry>,
    hosts: &HashMap<String, String>,
    host: Option<&str>,
) -> Result<Vec<Snapshot>> {
    let mut out = Vec::new();
    for a in archives {
        if !check_hex_id(&a.id, 64, 64) {
            bail!("unexpected borg archive id {:?}", a.id);
        }
        let hostname = hosts.get(&a.id).cloned();
        if host.is_some_and(|h| Some(h) != hostname.as_deref()) {
            continue;
        }
        let naive = NaiveDateTime::parse_from_str(&a.time, "%Y-%m-%dT%H:%M:%S%.f")
            .with_context(|| format!("archive {} has bad time {:?}", a.name, a.time))?;
        out.push(Snapshot {
            id: a.id,
            time: Utc.from_utc_datetime(&naive),
            hostname,
            paths: Vec::new(),
            tags: Vec::new(),
        });
    }
    Ok(out)
}

#[derive(Deserialize)]
struct ItemLine {
    #[serde(rename = "type")]
    kind: String,
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    mtime: String,
}

/// Regular files from `borg list --json-lines repo::archive`. Archive paths
/// have no leading `/`; it is put back so paths are absolute.
fn parse_items(out: &[u8]) -> Result<Vec<FileMeta>> {
    let mut files = Vec::new();
    for line in out.split(|b| *b == b'\n').filter(|l| !l.iter().all(u8::is_ascii_whitespace)) {
        let i: ItemLine = serde_json::from_slice(line).context("parsing `borg list --json-lines`")?;
        if i.kind == "-" {
            files.push(FileMeta { path: format!("/{}", i.path), size: i.size, mtime: i.mtime, content: None });
        }
    }
    Ok(files)
}

/// Archive-relative paths for an extract: absolute paths lose their `/`.
fn extract_args(include: &[String]) -> Result<Vec<String>> {
    include
        .iter()
        .map(|p| {
            let rel = p.trim_start_matches('/');
            if rel.is_empty() || rel.starts_with('-') || rel.split('/').any(|c| c == "..") {
                bail!("borg include {p:?} must be an absolute path inside the archive");
            }
            Ok(rel.to_string())
        })
        .collect()
}

impl Backend for Borg {
    fn kind(&self) -> &'static str {
        "borg"
    }

    fn location(&self) -> String {
        redact_location(&self.cfg.repository)
    }

    fn version(&self) -> Result<String> {
        let out = exec::run_ok(Command::new(self.binary()).arg("--version"), Some(Duration::from_secs(30)))?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let timeout = Duration::from_secs(600);
        let archives = self.archives(timeout)?;
        let hosts = self.hostnames(timeout)?;
        build_snapshots(archives, &hosts, self.cfg.host.as_deref())
    }

    fn restore(&self, snap: &Snapshot, target: &Path, include: &[String], timeout: Duration) -> Result<RestoreStats> {
        let deadline = Instant::now() + timeout;
        let name = self.name_of(&snap.id)?;
        std::fs::create_dir_all(target).with_context(|| format!("creating {}", target.display()))?;
        let mut c = self.command()?;
        c.arg("extract").arg(format!("{}::{}", self.cfg.repository, name));
        c.args(extract_args(include)?);
        c.current_dir(target);
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("borg restore timed out after {timeout:?}");
        }
        exec::run_ok(&mut c, Some(left))?;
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

    /// Without `--bypass-lock`, borg creates lock files in the repository;
    /// that only works with write access. Nothing else changes.
    fn probe_write(&self) -> Result<WriteProbe> {
        // This run must take the lock (no `--bypass-lock`), but it must use
        // the same passphrase source as every other borg call.
        let mut c = self.command_with_lock(true)?;
        c.args(["list", "--last", "1", "--short"]).arg(&self.cfg.repository);
        let out = exec::run(&mut c, Some(Duration::from_secs(300)))?;
        Ok(if out.status.success() {
            WriteProbe::Writable
        } else {
            classify_lock_failure(&String::from_utf8_lossy(&out.stderr))
        })
    }

    fn list_files(&self, snap: &Snapshot) -> Result<Vec<FileMeta>> {
        let name = self.name_of(&snap.id)?;
        let mut c = self.command()?;
        c.args(["list", "--json-lines"]).arg(format!("{}::{}", self.cfg.repository, name));
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(3600)))?;
        parse_items(&out.stdout)
    }

    fn restore_size(&self, snap: &Snapshot) -> Result<Option<u64>> {
        let name = self.name_of(&snap.id)?;
        let mut c = self.command()?;
        c.args(["info", "--json"]).arg(format!("{}::{}", self.cfg.repository, name));
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(1800)))?;
        let info: InfoJson = serde_json::from_slice(&out.stdout).context("parsing `borg info --json`")?;
        Ok(info.archives.first().map(|a| a.stats.original_size))
    }

    fn id_digest(&self) -> &'static str {
        "borg-archive-id"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "1c79178817c6e8180dbc4cf7776d84a70eab2557712edaad8589cbd97c233de1";

    #[test]
    fn builds_snapshots_and_filters_by_host() {
        let list: ListJson = serde_json::from_str(&format!(
            r#"{{"archives":[{{"archive":"db-1-1","barchive":"db-1-1","id":"{ID}","name":"db-1-1",
                "start":"2026-12-09T03:00:38.000000","time":"2026-12-09T03:00:38.000000"}}]}}"#
        ))
        .unwrap();
        let hosts = HashMap::from([(ID.to_string(), "db-1".to_string())]);
        let s = build_snapshots(list.archives, &hosts, Some("db-1")).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].time.to_rfc3339(), "2026-12-09T03:00:38+00:00");
        assert_eq!(s[0].hostname.as_deref(), Some("db-1"));
    }

    #[test]
    fn host_filter_drops_other_hosts() {
        let archives =
            vec![ArchiveEntry { id: ID.into(), name: "x".into(), time: "2026-12-09T03:00:38.000000".into() }];
        let hosts = HashMap::from([(ID.to_string(), "web-1".to_string())]);
        assert!(build_snapshots(archives, &hosts, Some("db-1")).unwrap().is_empty());
    }

    #[test]
    fn refuses_non_hex_archive_ids() {
        let archives =
            vec![ArchiveEntry { id: "--rsh=evil".into(), name: "x".into(), time: "2026-12-09T03:00:38".into() }];
        assert!(build_snapshots(archives, &HashMap::new(), None).is_err());
    }

    /// The write probe must use the policy's passphrase source too: inherited
    /// BORG_PASSPHRASE would otherwise win over a configured password_command.
    #[test]
    fn probe_command_clears_inherited_passphrases() {
        let cfg: BorgSource =
            toml::from_str("repository = \"/r\"\npassword_command = \"cat /etc/backdrill/borg-pass\"").unwrap();
        let b = Borg::new(cfg);
        for lock in [true, false] {
            let c = b.command_with_lock(lock).unwrap();
            let envs: HashMap<String, Option<String>> = c
                .get_envs()
                .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned())))
                .collect();
            assert_eq!(envs.get("BORG_PASSPHRASE"), Some(&None), "lock={lock}");
            assert_eq!(envs.get("BORG_PASSPHRASE_FD"), Some(&None), "lock={lock}");
            assert_eq!(envs.get("BORG_PASSCOMMAND"), Some(&Some("cat /etc/backdrill/borg-pass".into())));
            let bypass = c.get_args().any(|a| a == "--bypass-lock");
            assert_eq!(bypass, !lock, "lock={lock}");
        }
    }

    #[test]
    fn items_keep_regular_files_with_absolute_paths() {
        let out = br#"{"type": "d", "mode": "drwx------", "path": "src", "size": 0, "mtime": "2026-12-13T10:27:09.949399"}
{"type": "-", "mode": "-rw-------", "path": "src/sub/b c.txt", "healthy": true, "size": 6, "mtime": "2026-12-13T10:27:09.949399"}
{"type": "l", "mode": "lrwxrwxrwx", "path": "src/l", "size": 0, "mtime": "2026-12-13T10:27:09.949399"}
"#;
        let f = parse_items(out).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].path, "/src/sub/b c.txt");
        assert_eq!(f[0].size, 6);
    }

    #[test]
    fn include_paths_become_archive_relative() {
        assert_eq!(extract_args(&["/var/backups/orders".into()]).unwrap(), vec!["var/backups/orders"]);
        assert!(extract_args(&["/".into()]).is_err());
        assert!(extract_args(&["/var/../etc".into()]).is_err());
        assert!(extract_args(&["-rf".into()]).is_err());
    }
}
