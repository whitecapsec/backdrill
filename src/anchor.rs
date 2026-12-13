//! Anchoring: after each drill, publish the ledger head (asset, sequence,
//! digest) to storage the drill host cannot rewrite, e.g. a write-once
//! (WORM) mount or an S3 bucket with Object Lock.
//!
//! Why: the hash chain catches a removed or edited *past* run, but someone
//! who controls the drill host (and so the signing key) could delete the
//! newest failed runs, or rebuild the whole chain. An anchor written to
//! write-once storage pins every head as it happened. `verify --anchors`
//! then fails if the ledger ends before the newest anchor (truncation) or
//! if an anchored sequence number now holds a different entry (rewrite).
//!
//! Anchors are not signed: their trust comes from the storage refusing
//! rewrites. A third party able to *add* files there could cause false
//! alarms, never hide a failure.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::evidence::{DrillStatement, Entry, Verdict};
use crate::exec;
use crate::policy::{is_safe_name, AnchorConfig};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    pub asset: String,
    pub sequence: u64,
    /// `sha256:<hex>` of the ledger entry file at `sequence`.
    pub digest: String,
    pub finished_at: DateTime<Utc>,
    pub verdict: Verdict,
    pub keyid: String,
}

impl Anchor {
    pub fn for_entry(st: &DrillStatement, digest: &str, keyid: &str) -> Self {
        let p = &st.predicate;
        Anchor {
            asset: p.asset.clone(),
            sequence: p.chain.sequence,
            digest: digest.to_string(),
            finished_at: p.finished_at,
            verdict: p.verdict,
            keyid: keyid.to_string(),
        }
    }

    /// Relative path of this anchor inside an anchor store.
    pub fn rel_path(&self) -> PathBuf {
        PathBuf::from(&self.asset).join(format!("{:08}.json", self.sequence))
    }
}

/// Publish an anchor. Returns a short description of where it went.
pub fn publish(cfg: &AnchorConfig, anchor: &Anchor, scratch: &Path) -> Result<String> {
    if !is_safe_name(&anchor.asset) {
        bail!("unsafe asset name {:?}", anchor.asset);
    }
    let mut body = serde_json::to_vec_pretty(anchor)?;
    body.push(b'\n');
    if let Some(dir) = &cfg.dir {
        let path = dir.join(anchor.rel_path());
        std::fs::create_dir_all(path.parent().expect("has parent"))?;
        // create_new: an anchor is never overwritten, even on plain storage.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("writing anchor {}", path.display()))?;
        std::io::Write::write_all(&mut f, &body)?;
        f.sync_all()?;
        return Ok(path.display().to_string());
    }
    if let Some(cmd) = &cfg.command {
        let tmp = tempfile::Builder::new().prefix("backdrill-anchor-").suffix(".json").tempfile_in(scratch)?;
        std::fs::write(tmp.path(), &body)?;
        // The operator's own command (e.g. `aws s3 cp`), so it keeps the
        // environment it needs for its credentials.
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg(cmd)
            .env("BACKDRILL_ANCHOR_FILE", tmp.path())
            .env("BACKDRILL_ASSET", &anchor.asset)
            .env("BACKDRILL_SEQUENCE", format!("{:08}", anchor.sequence))
            .env("BACKDRILL_DIGEST", &anchor.digest);
        let timeout = cfg.timeout.unwrap_or(Duration::from_secs(120));
        exec::run_ok(&mut c, Some(timeout)).context("anchor command")?;
        return Ok("anchor command".into());
    }
    bail!("anchor config has neither dir nor command")
}

/// Load every anchor for `asset` from a local anchor store (a WORM mount,
/// or a copy synced down from it).
pub fn load(store: &Path, asset: &str) -> Result<Vec<Anchor>> {
    if !is_safe_name(asset) {
        bail!("unsafe asset name {asset:?}");
    }
    let dir = store.join(asset);
    let mut v = Vec::new();
    if !dir.exists() {
        return Ok(v);
    }
    for e in std::fs::read_dir(&dir)? {
        let p = e?.path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let a: Anchor =
            serde_json::from_slice(&std::fs::read(&p)?).with_context(|| format!("parsing anchor {}", p.display()))?;
        if a.asset != asset {
            bail!("anchor {} is for asset {:?}", p.display(), a.asset);
        }
        v.push(a);
    }
    v.sort_by_key(|a| a.sequence);
    Ok(v)
}

/// Check verified ledger entries against anchors. Returns the highest
/// anchored sequence (0 if none).
pub fn check(entries: &[Entry], anchors: &[Anchor]) -> Result<u64> {
    let head = entries.last().map_or(0, |e| e.statement.predicate.chain.sequence);
    for a in anchors {
        if a.sequence > head {
            bail!(
                "ledger ends at sequence {head} but an anchor records sequence {} ({:?}, {}): \
                 runs were deleted from the ledger",
                a.sequence,
                a.verdict,
                a.finished_at.format("%Y-%m-%d %H:%M UTC")
            );
        }
        let e = entries
            .iter()
            .find(|e| e.statement.predicate.chain.sequence == a.sequence)
            .with_context(|| format!("no ledger entry for anchored sequence {}", a.sequence))?;
        if e.digest != a.digest {
            bail!(
                "ledger entry {} differs from its anchor ({} vs {}): the ledger was rewritten",
                a.sequence,
                e.digest,
                a.digest
            );
        }
    }
    Ok(anchors.last().map_or(0, |a| a.sequence))
}

/// What checking a ledger against Rekor receipts established.
#[derive(Debug, Clone, PartialEq)]
pub struct RekorChecked {
    /// Highest sequence with a verified receipt (0 if none).
    pub through: u64,
    /// Log index of that receipt.
    pub log_index: Option<u64>,
    pub receipts: usize,
    /// Ledger entries without a receipt (logging failed, or the run predates
    /// Rekor anchoring). Not a failure: a missing receipt for a run that is
    /// still in the ledger hides nothing.
    pub unreceipted: usize,
    /// Receipts with a verified RFC 3161 timestamp (0 unless a TSA chain is
    /// trusted).
    pub timestamped: usize,
    /// Trusted time of the newest timestamped receipt.
    pub latest_time: Option<chrono::DateTime<chrono::Utc>>,
}

/// Check verified ledger entries against their Rekor receipts: every receipt
/// must verify, and must match the ledger entry at its sequence.
pub fn check_rekor(
    ledger_dir: &Path,
    entries: &[Entry],
    asset: &str,
    runner_keys: &[ed25519_dalek::VerifyingKey],
    log: &crate::rekor::LogKey,
) -> Result<RekorChecked> {
    let verified = crate::rekor::verified_anchors(ledger_dir, asset, runner_keys, log)?;
    let anchors: Vec<Anchor> = verified.iter().map(|v| v.anchor.clone()).collect();
    let through = check(entries, &anchors).context("Rekor receipts")?;
    Ok(RekorChecked {
        through,
        log_index: verified.last().map(|v| v.log_index),
        receipts: verified.len(),
        unreceipted: entries.len().saturating_sub(verified.len()),
        timestamped: verified.iter().filter(|v| v.time.is_some()).count(),
        latest_time: verified.iter().filter_map(|v| v.time).max(),
    })
}

/// Results of checking every anchor the policy configures.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Checked {
    /// Highest sequence anchored in the `dir` store, when one is configured.
    pub dir: Option<u64>,
    pub rekor: Option<RekorChecked>,
}

/// Check a ledger against every anchor in the policy that can be read back
/// (a `dir` store and Rekor receipts; a `command` anchor cannot).
pub fn check_configured(
    cfg: Option<&AnchorConfig>,
    ledger_dir: &Path,
    asset: &str,
    entries: &[Entry],
    runner_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<Checked> {
    let mut out = Checked::default();
    let Some(cfg) = cfg else { return Ok(out) };
    if let Some(dir) = &cfg.dir {
        out.dir = Some(check(entries, &load(dir, asset)?)?);
    }
    if let Some(r) = &cfg.rekor {
        let log = crate::rekor::LogKey::load(r)?;
        out.rekor = Some(check_rekor(ledger_dir, entries, asset, runner_keys, &log)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{tests::statement, Ledger};
    use ed25519_dalek::SigningKey;

    fn ledger_with(n: usize) -> (tempfile::TempDir, Ledger, SigningKey) {
        let d = tempfile::tempdir().unwrap();
        let l = Ledger::new(d.path().join("ev"));
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        for _ in 0..n {
            let lock = l.lock("db").unwrap();
            let link = l.next_link(&lock).unwrap();
            l.append(&lock, &statement("db", link, Verdict::Fail, Utc::now()), &sk).unwrap();
        }
        (d, l, sk)
    }

    fn anchor_all(l: &Ledger, sk: &SigningKey, store: &Path) {
        let cfg = AnchorConfig { dir: Some(store.to_path_buf()), command: None, timeout: None, rekor: None };
        for e in l.verify("db", &[sk.verifying_key()]).unwrap() {
            publish(&cfg, &Anchor::for_entry(&e.statement, &e.digest, "k"), store).unwrap();
        }
    }

    #[test]
    fn detects_truncation_and_rewrite() {
        let (d, l, sk) = ledger_with(3);
        let store = d.path().join("anchors");
        anchor_all(&l, &sk, &store);
        let vk = sk.verifying_key();
        assert_eq!(check(&l.verify("db", &[vk]).unwrap(), &load(&store, "db").unwrap()).unwrap(), 3);

        // Delete the newest (failed) run: the chain alone still verifies...
        let mut files: Vec<_> = std::fs::read_dir(d.path().join("ev/db"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(".dsse.json"))
            .collect();
        files.sort();
        std::fs::remove_file(files.last().unwrap()).unwrap();
        let entries = l.verify("db", &[vk]).unwrap();
        assert_eq!(entries.len(), 2);
        // ...but the anchors catch it.
        let e = check(&entries, &load(&store, "db").unwrap()).unwrap_err().to_string();
        assert!(e.contains("runs were deleted"), "{e}");

        // Rebuild a different seq 3 with the stolen key: digest mismatch.
        let lock = l.lock("db").unwrap();
        let link = l.next_link(&lock).unwrap();
        assert_eq!(link.sequence, 3);
        l.append(&lock, &statement("db", link, Verdict::Pass, Utc::now()), &sk).unwrap();
        let e = check(&l.verify("db", &[vk]).unwrap(), &load(&store, "db").unwrap()).unwrap_err().to_string();
        assert!(e.contains("rewritten"), "{e}");
    }

    #[test]
    fn anchors_are_never_overwritten_and_command_mode_works() {
        let (d, l, sk) = ledger_with(1);
        let store = d.path().join("anchors");
        anchor_all(&l, &sk, &store);
        let cfg = AnchorConfig { dir: Some(store.clone()), command: None, timeout: None, rekor: None };
        let e = &l.verify("db", &[sk.verifying_key()]).unwrap()[0];
        assert!(publish(&cfg, &Anchor::for_entry(&e.statement, "sha256:other", "k"), &store).is_err());

        let out = d.path().join("cmd-out");
        let cfg = AnchorConfig {
            dir: None,
            command: Some(format!(
                "mkdir -p {o}/$BACKDRILL_ASSET && cp \"$BACKDRILL_ANCHOR_FILE\" {o}/$BACKDRILL_ASSET/$BACKDRILL_SEQUENCE.json",
                o = out.display()
            )),
            timeout: None,
            rekor: None,
        };
        publish(&cfg, &Anchor::for_entry(&e.statement, &e.digest, "k"), d.path()).unwrap();
        assert_eq!(load(&out, "db").unwrap().len(), 1);
    }
}
