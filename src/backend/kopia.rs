//! Kopia backend: shells out to the `kopia` binary with `--json` output.
//!
//! Kopia has no `--no-lock`; reads take no exclusive lock. Read-only storage
//! is enforced by connecting with `kopia repository connect --readonly`
//! before the drill, which this backend checks from the config file.
//!
//! Layout contract: a restore puts files at `target/<absolute source path>`,
//! the same layout the restic backend produces, so checks are engine-free.

use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use super::{check_hex_id, read_secret, Backend, FileMeta, RestoreStats, Snapshot, WriteProbe};
use crate::exec;
use crate::policy::KopiaSource;

pub struct Kopia {
    cfg: KopiaSource,
}

#[derive(Deserialize)]
struct RawSnapshot {
    id: String,
    #[serde(rename = "startTime")]
    start_time: String,
    source: RawSource,
    #[serde(default)]
    tags: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    stats: Option<RawStats>,
}

#[derive(Deserialize)]
struct RawSource {
    host: String,
    path: String,
}

#[derive(Deserialize)]
struct RawStats {
    #[serde(rename = "totalSize")]
    total_size: u64,
}

impl Kopia {
    pub fn new(cfg: KopiaSource) -> Self {
        Self { cfg }
    }

    fn binary(&self) -> PathBuf {
        self.cfg.binary.clone().unwrap_or_else(|| PathBuf::from("kopia"))
    }

    fn command(&self) -> Result<Command> {
        let mut c = Command::new(self.binary());
        c.env("KOPIA_CONFIG_PATH", &self.cfg.config_file);
        // Never let kopia phone home or write update metadata next to a
        // read-only config.
        c.env("KOPIA_CHECK_FOR_UPDATES", "false");
        if let Some(d) = &self.cfg.cache_dir {
            c.env("KOPIA_CACHE_DIRECTORY", d);
        }
        // Same rule as restic: a configured password source is the only one.
        if self.cfg.password_env.is_some() || self.cfg.password_file.is_some() {
            c.env_remove("KOPIA_PASSWORD");
        }
        if let Some(pw) = read_secret(self.cfg.password_env.as_deref(), self.cfg.password_file.as_deref())? {
            c.env("KOPIA_PASSWORD", pw);
        }
        Ok(c)
    }

    /// Every snapshot in the connected repository, unfiltered.
    fn list_raw(&self, timeout: Duration) -> Result<Vec<RawSnapshot>> {
        let mut c = self.command()?;
        c.args(["snapshot", "list", "--json", "--all"]);
        let out = exec::run_ok(&mut c, Some(timeout))?;
        serde_json::from_slice(&out.stdout).context("parsing `kopia snapshot list --json`")
    }

    /// The source path a snapshot holds, and the path a restore should
    /// start from for `include` entries.
    fn source_of(snap: &Snapshot) -> Result<&str> {
        snap.paths.first().map(String::as_str).ok_or_else(|| anyhow!("kopia snapshot {} has no source path", snap.id))
    }
}

/// Parse `kopia snapshot list --json`, keeping only snapshots that match
/// the policy filters. Tags are kopia's `tag:<name>` map keys.
fn parse_snapshots(json: &[u8], host: Option<&str>, tags: &[String], paths: &[String]) -> Result<Vec<Snapshot>> {
    let raw: Vec<RawSnapshot> = serde_json::from_slice(json).context("parsing `kopia snapshot list --json`")?;
    let mut out = Vec::new();
    for r in raw {
        if !check_hex_id(&r.id, 16, 128) {
            bail!("unexpected kopia snapshot id {:?}", r.id);
        }
        let time = chrono::DateTime::parse_from_rfc3339(&r.start_time)
            .with_context(|| format!("snapshot {} has bad time {:?}", r.id, r.start_time))?
            .with_timezone(&chrono::Utc);
        let snap_tags: Vec<String> = r.tags.keys().filter_map(|k| k.strip_prefix("tag:")).map(String::from).collect();
        if host.is_some_and(|h| h != r.source.host) {
            continue;
        }
        if !tags.is_empty() && !tags.iter().any(|t| snap_tags.contains(t)) {
            continue;
        }
        if !paths.is_empty() && !paths.contains(&r.source.path) {
            continue;
        }
        out.push(Snapshot {
            id: r.id,
            time,
            hostname: Some(r.source.host),
            paths: vec![r.source.path],
            tags: snap_tags,
        });
    }
    Ok(out)
}

/// Regular files from `kopia ls -l -r <snapshot>`, whose lines are
/// `MODE SIZE DATE TIME ZONE OBJECT-ID  NAME` with `NAME` relative to the
/// snapshot source. The object ID is content-addressed, so it becomes the
/// file's content identifier.
fn parse_ls(out: &[u8], source: &str) -> Result<Vec<FileMeta>> {
    let text = std::str::from_utf8(out).context("kopia ls printed non-UTF-8 output")?;
    let mut files = Vec::new();
    for line in text.lines().filter(|l| l.starts_with('-')) {
        let mut rest = line;
        let mut fields = Vec::with_capacity(6);
        for _ in 0..6 {
            let t = rest.trim_start();
            let end = t.find(char::is_whitespace).with_context(|| format!("unexpected kopia ls line {line:?}"))?;
            fields.push(&t[..end]);
            rest = &t[end..];
        }
        // Object IDs are padded to a column; the name follows the padding.
        let name = rest.trim_start_matches(' ');
        if name.is_empty() {
            bail!("unexpected kopia ls line {line:?}");
        }
        let size = fields[1].parse().with_context(|| format!("bad size in kopia ls line {line:?}"))?;
        files.push(FileMeta {
            path: format!("{}/{name}", source.trim_end_matches('/')),
            size,
            mtime: format!("{} {} {}", fields[2], fields[3], fields[4]),
            content: Some(fields[5].to_string()),
        });
    }
    Ok(files)
}

/// Kopia restore targets for one snapshot. Each is `(kopia object path,
/// location under the restore target)`.
fn restore_roots(snap: &Snapshot, include: &[String]) -> Result<Vec<(String, PathBuf)>> {
    let source = Path::new(Kopia::source_of(snap)?);
    let wanted: Vec<PathBuf> =
        if include.is_empty() { vec![source.to_path_buf()] } else { include.iter().map(PathBuf::from).collect() };
    wanted
        .into_iter()
        .map(|p| {
            let rel = p.strip_prefix(source).with_context(|| {
                format!("include {} is outside the snapshot source {}", p.display(), source.display())
            })?;
            let mut obj = snap.id.clone();
            for c in rel.components() {
                match c {
                    Component::Normal(s) => {
                        obj.push('/');
                        obj.push_str(s.to_str().context("non-UTF-8 path in include")?);
                    }
                    _ => bail!("include {} must be a plain absolute path", p.display()),
                }
            }
            let dest = p.strip_prefix("/").unwrap_or(&p).to_path_buf();
            Ok((obj, dest))
        })
        .collect()
}

impl Backend for Kopia {
    fn kind(&self) -> &'static str {
        "kopia"
    }

    fn location(&self) -> String {
        // The config file holds storage credentials and the repository's
        // location; only its name is safe to record.
        format!("config:{}", self.cfg.config_file.file_name().unwrap_or_default().to_string_lossy())
    }

    fn version(&self) -> Result<String> {
        let out = exec::run_ok(Command::new(self.binary()).arg("--version"), Some(Duration::from_secs(30)))?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let mut c = self.command()?;
        c.args(["snapshot", "list", "--json", "--all"]);
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(600)))?;
        parse_snapshots(&out.stdout, self.cfg.host.as_deref(), &self.cfg.tags, &self.cfg.paths)
    }

    fn list_files(&self, snap: &Snapshot) -> Result<Vec<FileMeta>> {
        let mut c = self.command()?;
        c.args(["ls", "-l", "-r"]).arg(&snap.id);
        let out = exec::run_ok(&mut c, Some(Duration::from_secs(3600)))?;
        parse_ls(&out.stdout, Kopia::source_of(snap)?)
    }

    fn restore(&self, snap: &Snapshot, target: &Path, include: &[String], timeout: Duration) -> Result<RestoreStats> {
        let deadline = Instant::now() + timeout;
        for (obj, dest) in restore_roots(snap, include)? {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("kopia restore timed out after {timeout:?}");
            }
            // Create only the parent: kopia creates a file or directory at
            // `dest` itself, and a directory made here would block a file.
            let dest = target.join(dest);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            }
            let mut c = self.command()?;
            c.arg("restore").arg(&obj).arg(&dest);
            exec::run_ok(&mut c, Some(left))?;
        }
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

    /// kopia cannot test storage credentials without writing. What it can
    /// report is whether the connection was made with `--readonly`.
    fn probe_write(&self) -> Result<WriteProbe> {
        let text = std::fs::read_to_string(&self.cfg.config_file)
            .with_context(|| format!("reading kopia config {}", self.cfg.config_file.display()))?;
        let cfg: serde_json::Value = serde_json::from_str(&text).context("parsing kopia config")?;
        Ok(if cfg.get("readonly").and_then(serde_json::Value::as_bool) == Some(true) {
            WriteProbe::ClientReadOnly("connected with --readonly".into())
        } else {
            WriteProbe::Unsupported
        })
    }

    fn restore_size(&self, snap: &Snapshot) -> Result<Option<u64>> {
        let raw = self.list_raw(Duration::from_secs(600))?;
        let found = raw.iter().find(|r| r.id == snap.id).and_then(|r| r.stats.as_ref());
        Ok(found.map(|s| s.total_size))
    }

    fn id_digest(&self) -> &'static str {
        "kopia-manifest-id"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ls_lines_become_files_with_content_ids() {
        let out = b"drwx------            6 2026-12-13 10:27:09 UTC keb3c1b1620138e78375eff6fe4d37177  sub/
-rw-------            6 2026-12-13 10:27:09 UTC 8beea0f977e63794773764d30558a74d   sub/b c.txt
-rw-------         1234 2026-12-13 10:27:09 UTC Ix70f954d4e5fac045993f92c0fcf985ea a.txt
";
        let f = parse_ls(out, "/srv/data/").unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].path, "/srv/data/sub/b c.txt");
        assert_eq!(f[0].content.as_deref(), Some("8beea0f977e63794773764d30558a74d"));
        assert_eq!(f[1].path, "/srv/data/a.txt");
        assert_eq!(f[1].size, 1234);
        assert_eq!(f[1].mtime, "2026-12-13 10:27:09 UTC");
        assert!(parse_ls(b"-rw------- 6 2026-12-13\n", "/s").is_err());
    }

    const LIST: &[u8] = br#"[
      {"id":"a064c7ad2691af14c82fa9b37f94c09f","source":{"host":"db-1","userName":"root","path":"/var/backups/orders"},
       "startTime":"2026-12-09T03:00:28.725589537Z","stats":{"totalSize":100006},
       "tags":{"tag:postgres":"","type:snapshot":""}},
      {"id":"b164c7ad2691af14c82fa9b37f94c09f","source":{"host":"web-1","userName":"root","path":"/srv/www"},
       "startTime":"2026-12-08T03:00:28Z","tags":{}}
    ]"#;

    #[test]
    fn parses_and_filters() {
        let all = parse_snapshots(LIST, None, &[], &[]).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].tags, vec!["postgres"]);
        assert_eq!(all[0].paths, vec!["/var/backups/orders"]);
        let db = parse_snapshots(LIST, Some("db-1"), &[], &[]).unwrap();
        assert_eq!(db.len(), 1);
        let tagged = parse_snapshots(LIST, None, &["postgres".into()], &[]).unwrap();
        assert_eq!(tagged.len(), 1);
        let by_path = parse_snapshots(LIST, None, &[], &["/srv/www".into()]).unwrap();
        assert_eq!(by_path[0].id, "b164c7ad2691af14c82fa9b37f94c09f");
    }

    #[test]
    fn refuses_option_like_ids() {
        let j = br#"[{"id":"--all","source":{"host":"h","path":"/p"},"startTime":"2026-12-09T03:00:28Z"}]"#;
        assert!(parse_snapshots(j, None, &[], &[]).is_err());
    }

    #[test]
    fn restore_layout_matches_restic() {
        let snap = parse_snapshots(LIST, None, &[], &[]).unwrap().remove(0);
        let full = restore_roots(&snap, &[]).unwrap();
        assert_eq!(full, vec![(snap.id.clone(), PathBuf::from("var/backups/orders"))]);
        let part = restore_roots(&snap, &["/var/backups/orders/sub".into()]).unwrap();
        assert_eq!(part, vec![(format!("{}/sub", snap.id), PathBuf::from("var/backups/orders/sub"))]);
        assert!(restore_roots(&snap, &["/etc".into()]).is_err());
        assert!(restore_roots(&snap, &["/var/backups/orders/../../etc".into()]).is_err());
    }
}
