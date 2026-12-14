//! The restore-drill predicate (what one run proved) and the per-asset
//! hash-chained ledger of signed runs.
//!
//! Chain: every run records the SHA-256 of the previous envelope file and a
//! sequence number. Deleting or editing a past run (e.g. hiding a failure)
//! breaks the chain. Truncating the newest runs is only detectable if the
//! head digest is anchored somewhere the runner cannot rewrite (metrics,
//! a ticket, a transparency log), which is why `ledger head` exists.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::attest::{self, Envelope, Statement};
use crate::backend::Snapshot;
use crate::checks::CheckResult;
use crate::policy::{is_safe_name, Pick};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrillPredicate {
    pub asset: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub controls: Vec<String>,
    pub run_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub runner: Runner,
    pub backend: BackendInfo,
    pub slo: SloInfo,
    pub selection: Selection,
    pub rpo: RpoResult,
    pub drills: Vec<Drill>,
    pub verdict: Verdict,
    pub failures: Vec<String>,
    pub chain: Chain,
}

impl DrillPredicate {
    /// A run of one operator-chosen snapshot (`run --snapshot`). It is in the
    /// chain like any run, but says nothing about the current backups, so it
    /// does not count towards compliance either way.
    pub fn pinned(&self) -> bool {
        self.drills.iter().any(|d| d.pick == Pick::Pinned)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Runner {
    pub tool: String,
    pub version: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendInfo {
    pub kind: String,
    pub version: String,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SloInfo {
    pub rpo_seconds: u64,
    #[serde(default)]
    pub rto_seconds: Option<u64>,
    pub test_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Selection {
    /// Seed for the random pick; re-running selection with it reproduces
    /// the choice, so nobody can quietly cherry-pick a known-good snapshot.
    pub seed: u64,
    pub candidates: usize,
    /// Candidate snapshot IDs in selection order (time, then ID), so the
    /// random pick can be re-derived from the evidence alone, even after
    /// the repository is pruned.
    #[serde(default)]
    pub candidate_ids: Vec<String>,
    /// SHA-256 over the sorted candidate snapshot IDs, newline-separated.
    pub candidates_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpoResult {
    #[serde(default)]
    pub latest_snapshot_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub age_seconds: Option<i64>,
    pub met: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Drill {
    pub pick: Pick,
    pub snapshot: Snapshot,
    /// `full` restores may claim an RTO; `partial` (sampled) ones may not.
    pub scope: Scope,
    #[serde(default)]
    pub include: Vec<String>,
    pub restore: RestoreResult,
    pub checks: Vec<CheckResult>,
    /// Restore + checks, wall clock.
    pub total_ms: u64,
    /// `None` when no RTO is set or the restore was partial.
    #[serde(default)]
    pub rto_met: Option<bool>,
    pub passed: bool,
    /// Where restore and checks ran, when not on the signing host
    /// (`[asset.drill.runner]`): the remote backdrill's version and host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<Runner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Full,
    Partial,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub ok: bool,
    pub duration_ms: u64,
    pub files: u64,
    pub bytes: u64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chain {
    pub sequence: u64,
    /// `sha256:<hex>` of the previous envelope file, or null for the first.
    pub previous: Option<String>,
}

pub type DrillStatement = Statement<DrillPredicate>;

/// One verified ledger entry.
#[derive(Debug, Clone)]
pub struct Entry {
    pub path: PathBuf,
    pub digest: String,
    pub statement: DrillStatement,
}

pub struct Ledger {
    root: PathBuf,
}

/// Proof that the caller holds an asset's ledger lock; released on drop.
pub struct AssetLock {
    asset: String,
    _file: std::fs::File,
}

impl Ledger {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn asset_dir(&self, asset: &str) -> Result<PathBuf> {
        if !is_safe_name(asset) {
            bail!("unsafe asset name {asset:?}");
        }
        Ok(self.root.join(asset))
    }

    pub fn assets(&self) -> Result<Vec<String>> {
        let mut v = Vec::new();
        if !self.root.exists() {
            return Ok(v);
        }
        for e in std::fs::read_dir(&self.root)? {
            let e = e?;
            if e.file_type()?.is_dir() {
                if let Some(n) = e.file_name().to_str() {
                    if is_safe_name(n) {
                        v.push(n.to_string());
                    }
                }
            }
        }
        v.sort();
        Ok(v)
    }

    /// Top-level names that are not plain, safely named asset directories
    /// (symlinks, files, odd names). `verify` reports them instead of
    /// silently skipping them.
    pub fn unexpected_entries(&self) -> Result<Vec<String>> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(&self.root)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !(e.file_type()?.is_dir() && is_safe_name(&name)) {
                v.push(name);
            }
        }
        v.sort();
        Ok(v)
    }

    fn files(&self, asset: &str) -> Result<Vec<PathBuf>> {
        let dir = self.asset_dir(asset)?;
        if !dir.exists() {
            return Ok(vec![]);
        }
        let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().ends_with(".dsse.json"))
            .collect();
        v.sort();
        Ok(v)
    }

    /// Take the per-asset lock. Held for a whole drill so two overlapping
    /// runs (a slow drill plus the next cron tick) cannot both claim the
    /// same chain position and fork the ledger. Fails fast if held.
    pub fn lock(&self, asset: &str) -> Result<AssetLock> {
        let dir = self.asset_dir(asset)?;
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(".lock"))
            .with_context(|| format!("opening lock in {}", dir.display()))?;
        // Retry briefly: a child process forked by another thread can hold a
        // copy of a just-released lock's descriptor until it execs. A real
        // competing drill holds the lock for minutes, not milliseconds.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(AssetLock { asset: asset.to_string(), _file: f }),
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    bail!("another backdrill run holds the lock for asset {asset:?}")
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(e).context("locking ledger"),
            }
        }
    }

    /// The chain link the next run must carry. Read without trusting the
    /// signature (the runner holds the key anyway); `verify` checks it later.
    pub fn next_link(&self, lock: &AssetLock) -> Result<Chain> {
        let files = self.files(&lock.asset)?;
        let Some(last) = files.last() else {
            return Ok(Chain { sequence: 1, previous: None });
        };
        let bytes = std::fs::read(last)?;
        let env: Envelope = serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", last.display()))?;
        let payload = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &env.payload)?;
        let st: DrillStatement = serde_json::from_slice(&payload)?;
        Ok(Chain { sequence: st.predicate.chain.sequence + 1, previous: Some(attest::digest_bytes(&bytes)) })
    }

    /// Sign and append atomically: write a hidden temp file, fsync, then
    /// hard-link it into place (fails rather than overwrites), so a crash or
    /// full disk never leaves a truncated head that wedges later runs.
    pub fn append(&self, lock: &AssetLock, st: &DrillStatement, sk: &SigningKey) -> Result<PathBuf> {
        use std::io::Write;
        if st.predicate.asset != lock.asset {
            bail!("lock is for {:?}, statement for {:?}", lock.asset, st.predicate.asset);
        }
        let dir = self.asset_dir(&lock.asset)?;
        let env = attest::sign(&serde_json::to_vec(st)?, sk);
        let name = format!("{:08}-{}.dsse.json", st.predicate.chain.sequence, st.predicate.run_id);
        let (path, tmp) = (dir.join(&name), dir.join(format!(".tmp-{name}")));
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&env)?)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);
        let linked = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        linked.with_context(|| format!("writing ledger entry {}", path.display()))?;
        if let Ok(d) = std::fs::File::open(&dir) {
            let _ = d.sync_all();
        }
        Ok(path)
    }

    /// Verify every signature and chain link for an asset, oldest first.
    pub fn verify(&self, asset: &str, trusted: &[VerifyingKey]) -> Result<Vec<Entry>> {
        let mut out: Vec<Entry> = Vec::new();
        for path in self.files(asset)? {
            let bytes = std::fs::read(&path)?;
            let env: Envelope =
                serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
            let payload = attest::verify(&env, trusted).with_context(|| format!("{}", path.display()))?;
            let st: DrillStatement = serde_json::from_slice(&payload)
                .with_context(|| format!("{}: not a restore-drill statement", path.display()))?;
            check_statement(&st).with_context(|| format!("{}", path.display()))?;
            if st.predicate.asset != asset {
                bail!("{}: statement is for asset {:?}, filed under {asset:?}", path.display(), st.predicate.asset);
            }
            let (want_seq, want_prev) = match out.last() {
                None => (1, None),
                Some(prev) => (prev.statement.predicate.chain.sequence + 1, Some(prev.digest.clone())),
            };
            let c = &st.predicate.chain;
            if c.sequence != want_seq || c.previous != want_prev {
                bail!(
                    "{}: chain broken (sequence {} previous {:?}; expected {} {:?}). A run was removed, edited or reordered",
                    path.display(),
                    c.sequence,
                    c.previous,
                    want_seq,
                    want_prev
                );
            }
            out.push(Entry { path, digest: attest::digest_bytes(&bytes), statement: st });
        }
        Ok(out)
    }
}

pub fn check_statement(st: &DrillStatement) -> Result<()> {
    if st.type_ != attest::STATEMENT_TYPE {
        bail!("unexpected statement _type {:?}", st.type_);
    }
    if st.predicate_type != attest::PREDICATE_TYPE {
        bail!("unexpected predicateType {:?}", st.predicate_type);
    }
    if st.subject.is_empty() {
        bail!("statement has no subject");
    }
    Ok(())
}

pub fn read_envelope(path: &Path) -> Result<Envelope> {
    serde_json::from_slice(&std::fs::read(path)?).with_context(|| format!("parsing {}", path.display()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    pub fn statement(asset: &str, chain: Chain, verdict: Verdict, at: DateTime<Utc>) -> DrillStatement {
        let mut digest = BTreeMap::new();
        digest.insert("sha256".into(), "0".repeat(64));
        Statement {
            type_: attest::STATEMENT_TYPE.into(),
            subject: vec![attest::Subject { name: "restic:/r#0".into(), digest }],
            predicate_type: attest::PREDICATE_TYPE.into(),
            predicate: DrillPredicate {
                asset: asset.into(),
                owner: None,
                controls: vec!["CIS:11.5".into()],
                run_id: format!("run{}", chain.sequence),
                started_at: at,
                finished_at: at,
                runner: Runner { tool: "backdrill".into(), version: "0".into(), host: "h".into() },
                backend: BackendInfo { kind: "restic".into(), version: "x".into(), location: "/r".into() },
                slo: SloInfo { rpo_seconds: 86400, rto_seconds: Some(600), test_interval_seconds: 604800 },
                selection: Selection { seed: 1, candidates: 1, candidate_ids: vec![], candidates_digest: "x".into() },
                rpo: RpoResult { latest_snapshot_time: Some(at), age_seconds: Some(1), met: true },
                drills: vec![],
                verdict,
                failures: vec![],
                chain,
            },
        }
    }

    #[test]
    fn chain_detects_deleted_run() {
        let d = tempfile::tempdir().unwrap();
        let l = Ledger::new(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let mut paths = vec![];
        for _ in 0..3 {
            let lock = l.lock("db").unwrap();
            let link = l.next_link(&lock).unwrap();
            paths.push(l.append(&lock, &statement("db", link, Verdict::Pass, Utc::now()), &sk).unwrap());
        }
        assert_eq!(l.verify("db", &[sk.verifying_key()]).unwrap().len(), 3);
        std::fs::remove_file(&paths[1]).unwrap();
        let e = l.verify("db", &[sk.verifying_key()]).unwrap_err();
        assert!(format!("{e:#}").contains("chain broken"), "{e:#}");
    }

    #[test]
    fn overlapping_runs_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let l = Ledger::new(d.path());
        let held = l.lock("db").unwrap();
        assert!(format!("{:#}", l.lock("db").err().unwrap()).contains("holds the lock"));
        drop(held);
        assert!(l.lock("db").is_ok());
    }

    #[test]
    fn rejects_foreign_key() {
        let d = tempfile::tempdir().unwrap();
        let l = Ledger::new(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let other = SigningKey::generate(&mut rand::rngs::OsRng);
        let lock = l.lock("db").unwrap();
        l.append(&lock, &statement("db", l.next_link(&lock).unwrap(), Verdict::Pass, Utc::now()), &sk).unwrap();
        assert!(l.verify("db", &[other.verifying_key()]).is_err());
    }
}
