//! Policy-as-code: the TOML file that declares each asset's recovery SLOs,
//! where its backups live, and what a successful restore must prove.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Serde helper for human durations such as `"30m"`, `"24h"`, `"7d"`.
pub mod hduration {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&humantime::format_duration(*d).to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let s = String::deserialize(d)?;
        humantime::parse_duration(&s).map_err(serde::de::Error::custom)
    }
    pub mod option {
        use super::*;
        pub fn serialize<S: Serializer>(d: &Option<Duration>, s: S) -> Result<S::Ok, S::Error> {
            match d {
                Some(d) => super::serialize(d, s),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
            let s: Option<String> = Option::deserialize(d)?;
            s.map(|s| humantime::parse_duration(&s).map_err(serde::de::Error::custom)).transpose()
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub evidence: EvidenceConfig,
    #[serde(rename = "asset", default)]
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    /// Directory holding the hash-chained, signed attestation ledger.
    pub dir: PathBuf,
    /// Ed25519 secret key file produced by `backdrill keygen`.
    pub signing_key: PathBuf,
    /// Optional Prometheus node_exporter textfile-collector directory.
    #[serde(default)]
    pub metrics_dir: Option<PathBuf>,
    /// Scratch area for restores. Defaults to the system temp dir.
    #[serde(default)]
    pub scratch_dir: Option<PathBuf>,
    /// Where to publish each new ledger head so truncation or rewrites of
    /// the ledger are detectable. Strongly recommended.
    #[serde(default)]
    pub anchor: Option<AnchorConfig>,
}

/// At most one of `dir` or `command`, plus an optional `rekor` log. At
/// least one of the three.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorConfig {
    /// A directory on write-once storage (or one the drill host can only
    /// append to). Also read back by `backdrill status`.
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// A shell command that uploads `$BACKDRILL_ANCHOR_FILE`, e.g. to an S3
    /// bucket with Object Lock. Gets BACKDRILL_ASSET, BACKDRILL_SEQUENCE and
    /// BACKDRILL_DIGEST too.
    #[serde(default)]
    pub command: Option<String>,
    #[serde(with = "hduration::option", default)]
    pub timeout: Option<Duration>,
    /// A Rekor v2 transparency log. Each ledger head's anchor is signed with
    /// the runner key and logged there; the returned receipt is kept next to
    /// the ledger entry and verified offline.
    #[serde(default)]
    pub rekor: Option<RekorConfig>,
}

/// A Rekor v2 (tile-based) transparency log. Only a SHA-512 digest of the
/// anchor, the runner's signature over it and the runner's public key are
/// sent: nothing about the asset is readable in the log.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RekorConfig {
    /// Base URL of the log's write API, e.g. `https://log2025-1.rekor.sigstore.dev`.
    /// Never defaulted: publishing to a public log is the operator's call.
    pub url: String,
    /// The log's checkpoint public key (PEM, Ed25519), used to verify the
    /// signed checkpoint in every receipt.
    pub log_public_key: PathBuf,
    /// Checkpoint origin line. Defaults to the URL's host name.
    #[serde(default)]
    pub origin: Option<String>,
    /// Per-request timeout. Rekor v2 answers only once a checkpoint holding
    /// the entry is published, so allow several seconds.
    #[serde(with = "hduration::option", default)]
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    #[serde(default)]
    pub owner: Option<String>,
    /// Control IDs this drill produces evidence for, e.g. `"CIS:11.5"`.
    #[serde(default)]
    pub controls: Vec<String>,
    pub slo: Slo,
    pub source: Source,
    #[serde(default)]
    pub drill: DrillConfig,
    #[serde(rename = "check", default)]
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Slo {
    /// Newest snapshot must be younger than this (recovery point objective).
    #[serde(with = "hduration")]
    pub rpo: Duration,
    /// Restore + checks must finish within this (recovery time objective).
    #[serde(with = "hduration::option", default)]
    pub rto: Option<Duration>,
    /// A passing drill must exist within this window (e.g. CIS 11.5: 90d).
    #[serde(with = "hduration")]
    pub test_interval: Duration,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    Restic(ResticSource),
    Kopia(KopiaSource),
    Borg(BorgSource),
}

/// Kopia repository. Connect once with `kopia repository connect ... --readonly`
/// and point `config_file` at the result; backdrill never connects by itself,
/// so the storage credentials it uses are the read-only ones from that step.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KopiaSource {
    pub config_file: PathBuf,
    /// Path to the kopia binary. Defaults to `kopia` on PATH.
    #[serde(default)]
    pub binary: Option<PathBuf>,
    /// Kopia cache directory. Kopia needs a writable cache even for reads.
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Only snapshots whose source host matches.
    #[serde(default)]
    pub host: Option<String>,
    /// Only snapshots carrying these tags (`kopia snapshot create --tags=…`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Only snapshots whose source path is one of these.
    #[serde(default)]
    pub paths: Vec<String>,
}

/// Borg repository, local or `ssh://`. Borg has no tags, so only `host` filters.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BorgSource {
    pub repository: String,
    /// Path to the borg binary. Defaults to `borg` on PATH.
    #[serde(default)]
    pub binary: Option<PathBuf>,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    #[serde(default)]
    pub password_command: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    /// Pass `--bypass-lock` so read-only storage credentials work. Same
    /// reasoning as `ResticSource::no_lock`.
    #[serde(default = "default_true")]
    pub no_lock: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResticSource {
    pub repository: String,
    /// Path to the restic binary. Defaults to `restic` on PATH.
    #[serde(default)]
    pub binary: Option<PathBuf>,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    #[serde(default)]
    pub password_command: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    /// Pass `--no-lock` so the runner works with read-only storage
    /// credentials. On by default: a restore drill must never be able to
    /// modify or delete the repository it is testing.
    #[serde(default = "default_true")]
    pub no_lock: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pick {
    /// The newest snapshot: proves the current RPO is real.
    Latest,
    /// A uniformly random older snapshot: proves retention still restores.
    Random,
    /// The oldest snapshot: proves the far end of retention.
    Oldest,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrillConfig {
    #[serde(default = "default_pick")]
    pub pick: Vec<Pick>,
    /// Restore only these snapshot paths (sampled restore). Empty = full.
    #[serde(default)]
    pub include: Vec<String>,
}

impl Default for DrillConfig {
    fn default() -> Self {
        Self { pick: default_pick(), include: vec![] }
    }
}

fn default_pick() -> Vec<Pick> {
    vec![Pick::Latest, Pick::Random]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    /// File must exist in the restored tree.
    Exists { path: String },
    /// File content must match a SHA-256 digest (hex).
    Sha256 { path: String, digest: String },
    /// Restored tree must hold at least this much (catches truncated backups).
    Size {
        #[serde(default)]
        min_files: Option<u64>,
        #[serde(default)]
        min_bytes: Option<u64>,
    },
    /// Canary file written by `backdrill canary` just before the backup.
    /// Its timestamp must be within `max_lag` of the snapshot time; this
    /// catches backups that ran but captured stale data (e.g. a failed dump).
    Canary {
        path: String,
        #[serde(with = "hduration")]
        max_lag: Duration,
    },
    /// Ransomware heuristic: share of restored files that look encrypted.
    Entropy {
        #[serde(default = "default_entropy_ratio")]
        max_ratio: f64,
        #[serde(default = "default_entropy_bits")]
        threshold_bits: f64,
        #[serde(default = "default_entropy_sample")]
        sample_files: usize,
    },
    /// Arbitrary command; exit 0 = pass. Gets BACKDRILL_RESTORE_DIR etc.
    Command {
        run: String,
        #[serde(with = "hduration::option", default)]
        timeout: Option<Duration>,
    },
    /// Load a pg_dump file into a throwaway Postgres and run SQL assertions.
    Postgres(PostgresCheck),
}

fn default_entropy_ratio() -> f64 {
    0.2
}
fn default_entropy_bits() -> f64 {
    7.5
}
fn default_entropy_sample() -> usize {
    500
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresCheck {
    /// Snapshot path of the dump (plain SQL or `pg_dump -Fc` custom format).
    pub dump: String,
    /// Directory with initdb/pg_ctl/psql/pg_restore. Defaults to PATH.
    #[serde(default)]
    pub bin_dir: Option<PathBuf>,
    /// Required: OS user the throwaway cluster runs as (backdrill must run as
    /// root to switch to it). The dump's SQL runs as a database superuser and
    /// can execute OS commands as this user, so use a dedicated unprivileged
    /// account, never one that owns secrets or a production cluster.
    #[serde(default)]
    pub run_as: Option<String>,
    #[serde(with = "hduration::option", default)]
    pub timeout: Option<Duration>,
    #[serde(default)]
    pub queries: Vec<SqlAssertion>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SqlAssertion {
    pub sql: String,
    /// `">= 1000"`, `"= 0"`, `"< 5"`, `"!= 0"`, or a literal string to match.
    pub expect: String,
}

impl Check {
    pub fn kind(&self) -> &'static str {
        match self {
            Check::Exists { .. } => "exists",
            Check::Sha256 { .. } => "sha256",
            Check::Size { .. } => "size",
            Check::Canary { .. } => "canary",
            Check::Entropy { .. } => "entropy",
            Check::Command { .. } => "command",
            Check::Postgres(_) => "postgres",
        }
    }
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| format!("reading policy {}", path.display()))?;
        let policy: Policy = toml::from_str(&raw).with_context(|| format!("parsing policy {}", path.display()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(a) = &self.evidence.anchor {
            if a.dir.is_some() && a.command.is_some() {
                bail!("evidence.anchor: set at most one of `dir` or `command`");
            }
            if a.dir.is_none() && a.command.is_none() && a.rekor.is_none() {
                bail!("evidence.anchor: set `dir`, `command` or `rekor`");
            }
            if let Some(r) = &a.rekor {
                crate::rekor::validate_url(&r.url).context("evidence.anchor.rekor.url")?;
            }
        }
        let mut names = HashSet::new();
        for a in &self.assets {
            if !is_safe_name(&a.name) {
                bail!("asset name {:?} must match [A-Za-z0-9._-]+", a.name);
            }
            if !names.insert(a.name.as_str()) {
                bail!("duplicate asset name {:?}", a.name);
            }
            if a.drill.pick.is_empty() {
                bail!("asset {}: drill.pick must not be empty", a.name);
            }
            let sources: Vec<(&str, bool)> = match &a.source {
                Source::Restic(r) => vec![
                    ("password_env", r.password_env.is_some()),
                    ("password_file", r.password_file.is_some()),
                    ("password_command", r.password_command.is_some()),
                ],
                Source::Borg(b) => vec![
                    ("password_env", b.password_env.is_some()),
                    ("password_file", b.password_file.is_some()),
                    ("password_command", b.password_command.is_some()),
                ],
                Source::Kopia(k) => {
                    vec![("password_env", k.password_env.is_some()), ("password_file", k.password_file.is_some())]
                }
            };
            if sources.iter().filter(|(_, set)| *set).count() > 1 {
                let names: Vec<&str> = sources.iter().map(|(n, _)| *n).collect();
                bail!("asset {}: set at most one of {}", a.name, names.join("/"));
            }
            for c in &a.checks {
                let paths: Vec<&str> = match c {
                    Check::Exists { path } | Check::Sha256 { path, .. } | Check::Canary { path, .. } => vec![path],
                    Check::Postgres(p) => vec![&p.dump],
                    _ => vec![],
                };
                for p in paths {
                    snapshot_rel(p).with_context(|| format!("asset {}: check {}", a.name, c.kind()))?;
                }
                if let Check::Postgres(pg) = c {
                    if let Some(u) = &pg.run_as {
                        if u.is_empty() || u == "root" || u.starts_with('-') {
                            bail!("asset {}: postgres run_as {u:?} must be a dedicated unprivileged user", a.name);
                        }
                    }
                }
                if let Check::Sha256 { digest, .. } = c {
                    if digest.len() != 64 || hex::decode(digest).is_err() {
                        bail!("asset {}: sha256 digest must be 64 hex chars", a.name);
                    }
                }
                if let Check::Entropy { max_ratio, .. } = c {
                    if !(0.0..=1.0).contains(max_ratio) {
                        bail!("asset {}: entropy max_ratio must be within 0..=1", a.name);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.iter().find(|a| a.name == name)
    }
}

pub fn is_safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && s != "."
        && s != ".."
}

/// Convert an absolute snapshot path (`/var/backup/db.dump`) into a path
/// relative to the restore root, refusing anything that could escape it.
pub fn snapshot_rel(p: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in Path::new(p).components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(s) => out.push(s),
            Component::ParentDir | Component::Prefix(_) => bail!("path {p:?} must not contain '..' or a drive prefix"),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("path {p:?} is empty");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../examples/policy.toml");

    #[test]
    fn example_policy_parses() {
        let p: Policy = toml::from_str(EXAMPLE).unwrap();
        p.validate().unwrap();
        assert!(!p.assets.is_empty());
    }

    #[test]
    fn rejects_traversal() {
        assert!(snapshot_rel("/../etc/passwd").is_err());
        assert!(snapshot_rel("a/../../b").is_err());
        assert_eq!(snapshot_rel("/var/backup/x").unwrap(), PathBuf::from("var/backup/x"));
    }

    fn with_anchor(anchor_toml: &str) -> Result<()> {
        let base = "[evidence]\ndir = \"/ev\"\nsigning_key = \"/k\"\n\n[evidence.anchor]\n";
        let p: Policy = toml::from_str(&format!("{base}{anchor_toml}\n"))?;
        p.validate()
    }

    #[test]
    fn anchor_combinations() {
        let rekor = "[evidence.anchor.rekor]\nurl = \"https://log.example\"\nlog_public_key = \"/k.pem\"";
        with_anchor(&format!("{rekor}\n")).expect("rekor alone");
        assert!(with_anchor(&format!("dir = \"/a\"\n{rekor}")).is_ok(), "dir plus rekor");
        assert!(with_anchor("dir = \"/a\"\ncommand = \"true\"").is_err(), "dir and command");
        assert!(with_anchor("timeout = \"1m\"").is_err(), "nothing to anchor to");
        let bad = "[evidence.anchor.rekor]\nurl = \"https://u:p@log.example\"\nlog_public_key = \"/k.pem\"";
        assert!(with_anchor(bad).is_err(), "credentials in the URL");
    }

    #[test]
    fn rejects_bad_names() {
        assert!(!is_safe_name("../x"));
        assert!(!is_safe_name(""));
        assert!(is_safe_name("orders-db_1.prod"));
    }
}
