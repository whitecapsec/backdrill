//! One drill run for one asset: list snapshots, check RPO, pick snapshots,
//! restore each into a private scratch dir, run checks, time it, and append
//! signed evidence. Infrastructure errors are recorded as failed drills, not
//! swallowed: "we could not prove it" is the finding.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::attest::{self, Statement, Subject};
use crate::backend::{self, Backend, Snapshot};
use crate::checks::{self, Ctx};
use crate::evidence::*;
use crate::policy::{Asset, Pick, Policy};
use crate::select;

pub struct Outcome {
    pub statement: DrillStatement,
    pub path: PathBuf,
    /// `sha256:<hex>` of the ledger entry file just written.
    pub digest: String,
    /// `None`: no anchor configured. `Some(Err)`: publishing failed.
    pub anchor: Option<std::result::Result<String, String>>,
    /// Rekor log index of this run's receipt, when it was logged.
    pub rekor_log_index: Option<u64>,
}

/// Run one asset's drill. `pinned` restores exactly that snapshot (full ID
/// or a unique prefix of at least 8 characters) instead of the policy picks.
pub fn run_asset(policy: &Policy, asset: &Asset, sk: &SigningKey, pinned: Option<&str>) -> Result<Outcome> {
    let backend = backend::from_source(&asset.source);
    run_with_backend(policy, asset, sk, backend.as_ref(), pinned)
}

/// The snapshot `id` names: an exact ID, or a unique prefix of 8+ chars.
fn find_pinned<'a>(snapshots: &'a [Snapshot], id: &str) -> std::result::Result<&'a Snapshot, String> {
    if let Some(s) = snapshots.iter().find(|s| s.id == id) {
        return Ok(s);
    }
    if id.len() < 8 {
        return Err(format!("pinned snapshot {id:?} not found (give the full ID or at least 8 characters)"));
    }
    let hits: Vec<&Snapshot> = snapshots.iter().filter(|s| s.id.starts_with(id)).collect();
    match hits[..] {
        [s] => Ok(s),
        [] => Err(format!("pinned snapshot {id:?} not found among the asset's snapshots")),
        _ => Err(format!("pinned snapshot prefix {id:?} matches {} snapshots", hits.len())),
    }
}

/// Snapshots dated further than this into the future fail the RPO check.
const CLOCK_SKEW: i64 = 300;
/// Restore timeout when no RTO bounds it (or the restore is partial).
const DEFAULT_RESTORE_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

pub fn run_with_backend(
    policy: &Policy,
    asset: &Asset,
    sk: &SigningKey,
    backend: &dyn Backend,
    pinned: Option<&str>,
) -> Result<Outcome> {
    // Hold the asset lock for the whole run: overlapping runs would fork the
    // chain, and the seed below depends on the chain head.
    let ledger = Ledger::new(&policy.evidence.dir);
    let lock = ledger.lock(&asset.name)?;
    let chain = ledger.next_link(&lock).context("reading ledger head")?;

    let started_at = Utc::now();
    let run_id = format!("{:016x}", rand::rngs::OsRng.next_u64());
    let mut failures: Vec<String> = Vec::new();

    let version = backend.version().unwrap_or_else(|e| {
        failures.push(format!("backend unavailable: {e:#}"));
        "unknown".into()
    });

    let snapshots: Vec<Snapshot> = if failures.is_empty() {
        backend.snapshots().unwrap_or_else(|e| {
            failures.push(format!("listing snapshots failed: {e:#}"));
            vec![]
        })
    } else {
        vec![]
    };
    if failures.is_empty() && snapshots.is_empty() {
        failures.push("no snapshots match the source filters".into());
    }

    // RPO is judged on the newest snapshot, regardless of which ones we drill.
    // A snapshot dated in the future (clock skew, or `restic backup --time`)
    // would otherwise count as "fresh" forever.
    let latest = snapshots.iter().map(|s| s.time).max();
    let age = latest.map(|t| (started_at - t).num_seconds());
    let future = age.is_some_and(|a| a < -CLOCK_SKEW);
    let rpo_met = !future && age.is_some_and(|a| a <= asset.slo.rpo.as_secs() as i64);
    if future {
        failures.push(format!(
            "newest snapshot is dated {} in the future (clock skew or forged time); RPO cannot be judged",
            fmt_secs(-age.unwrap_or(0))
        ));
    } else if let Some(a) = age.filter(|_| !rpo_met) {
        failures.push(format!(
            "RPO missed: newest snapshot is {} old (RPO {})",
            fmt_secs(a),
            humantime::format_duration(asset.slo.rpo)
        ));
    }

    // The random pick is seeded from the chain head and the candidate set,
    // not chosen by the runner: an auditor can re-derive it from the
    // evidence, and re-running until a known-good snapshot comes up is
    // impossible without leaving the failed runs in the chain.
    let candidate_ids = select::order(&snapshots).into_iter().map(|s| s.id.clone()).collect::<Vec<_>>();
    let candidates_digest = attest::digest_bytes(candidate_ids.join("\n").as_bytes());
    let seed = derive_seed(&asset.name, chain.previous.as_deref(), &candidates_digest);
    let picked = match pinned {
        None => select::pick(&snapshots, &asset.drill.pick, seed),
        Some(id) => match find_pinned(&snapshots, id) {
            Ok(s) => vec![select::Picked { pick: Pick::Pinned, snapshot: s.clone() }],
            Err(e) => {
                // Not found is a failed run on record, not a silent no-op.
                // (With no snapshots at all, that failure is already there.)
                if !snapshots.is_empty() {
                    failures.push(e);
                }
                vec![]
            }
        },
    };

    let scratch_base = policy.evidence.scratch_dir.clone().unwrap_or_else(std::env::temp_dir);
    std::fs::create_dir_all(&scratch_base).ok();

    let mut drills = Vec::new();
    for p in picked {
        let d = match &asset.drill.runner {
            Some(r) => crate::remote::drill(asset, r, &p),
            None => drill_one(asset, backend, &p, &scratch_base),
        };
        if !d.passed {
            let why: Vec<String> = std::iter::once(d.restore.error.clone())
                .flatten()
                .chain(d.checks.iter().filter(|c| !c.passed).map(|c| format!("{}: {}", c.kind, c.detail)))
                .chain((d.rto_met == Some(false)).then(|| format!("RTO missed: took {} ms", d.total_ms)))
                .collect();
            failures.push(format!("snapshot {} ({:?}) failed: {}", &d.snapshot.id[..8], d.pick, why.join("; ")));
        }
        drills.push(d);
    }

    let selection = Selection { seed, candidates: snapshots.len(), candidate_ids, candidates_digest };

    let location = backend.location();
    let mut subject: Vec<Subject> = drills
        .iter()
        .map(|d| Subject {
            name: format!("{}:{}#{}", backend.kind(), location, d.snapshot.id),
            digest: BTreeMap::from([(backend.id_digest().to_string(), d.snapshot.id.clone())]),
        })
        .collect();
    if subject.is_empty() {
        subject.push(Subject {
            name: format!("backdrill-asset:{}", asset.name),
            digest: BTreeMap::from([("sha256".to_string(), hex::encode(Sha256::digest(asset.name.as_bytes())))]),
        });
    }

    let verdict = if failures.is_empty() && !drills.is_empty() { Verdict::Pass } else { Verdict::Fail };
    let statement = Statement {
        type_: attest::STATEMENT_TYPE.into(),
        subject,
        predicate_type: attest::PREDICATE_TYPE.into(),
        predicate: DrillPredicate {
            asset: asset.name.clone(),
            owner: asset.owner.clone(),
            controls: asset.controls.clone(),
            run_id,
            started_at,
            finished_at: Utc::now(),
            runner: Runner { tool: "backdrill".into(), version: env!("CARGO_PKG_VERSION").into(), host: hostname() },
            backend: BackendInfo { kind: backend.kind().into(), version, location },
            slo: SloInfo {
                rpo_seconds: asset.slo.rpo.as_secs(),
                rto_seconds: asset.slo.rto.map(|d| d.as_secs()),
                test_interval_seconds: asset.slo.test_interval.as_secs(),
            },
            selection,
            rpo: RpoResult { latest_snapshot_time: latest, age_seconds: age, met: rpo_met },
            drills,
            verdict,
            failures,
            chain,
        },
    };
    let path = ledger.append(&lock, &statement, sk)?;
    let digest = attest::digest_bytes(&std::fs::read(&path)?);
    // Anchor while still holding the lock, so anchors land in chain order.
    let mut rekor_log_index: Option<u64> = None;
    let anchor = policy.evidence.anchor.as_ref().map(|cfg| -> std::result::Result<String, String> {
        let a = crate::anchor::Anchor::for_entry(&statement, &digest, &attest::keyid(&sk.verifying_key()));
        let mut published = Vec::new();
        if cfg.dir.is_some() || cfg.command.is_some() {
            published.push(crate::anchor::publish(cfg, &a, &scratch_base).map_err(|e| format!("{e:#}"))?);
        }
        if let Some(rcfg) = &cfg.rekor {
            let log = crate::rekor::LogKey::load(rcfg).map_err(|e| format!("Rekor: {e:#}"))?;
            let mut r = crate::rekor::publish(rcfg, &log, &a, sk).map_err(|e| format!("Rekor: {e:#}"))?;
            // The entry is in the log now: a timestamp failure must not lose
            // its receipt. Write it unstamped and report the failure.
            let stamped = match (&rcfg.tsa, &log.tsa) {
                (Some(cfg), Some(trust)) => Some(crate::rekor::add_timestamp(&mut r, cfg, trust)),
                _ => None,
            };
            let idx: Option<u64> = r.transparency_log_entry["logIndex"].as_str().and_then(|s| s.parse().ok());
            let receipt = crate::rekor::write_receipt(&path, &r).map_err(|e| format!("Rekor: {e:#}"))?;
            rekor_log_index = idx;
            published.push(format!(
                "Rekor log index {} (receipt {})",
                idx.map_or("?".into(), |i| i.to_string()),
                receipt.display()
            ));
            match stamped {
                Some(Ok(t)) => published.push(format!("timestamped {}", t.to_rfc3339())),
                Some(Err(e)) => {
                    return Err(format!(
                        "{}; but the RFC 3161 timestamp failed (receipt kept without one): {e:#}",
                        published.join("; ")
                    ))
                }
                None => {}
            }
        }
        Ok(published.join("; "))
    });
    drop(lock);
    Ok(Outcome { statement, path, digest, anchor, rekor_log_index })
}

/// `seed = first 8 bytes (big-endian) of SHA-256("backdrill-seed-v1\n" +
/// asset + "\n" + (previous digest or "genesis") + "\n" + candidatesDigest)`.
pub fn derive_seed(asset: &str, previous: Option<&str>, candidates_digest: &str) -> u64 {
    let h = Sha256::digest(
        format!("backdrill-seed-v1\n{asset}\n{}\n{candidates_digest}", previous.unwrap_or("genesis")).as_bytes(),
    );
    u64::from_be_bytes(h[..8].try_into().expect("8 bytes"))
}

fn fmt_secs(s: i64) -> String {
    humantime::format_duration(Duration::from_secs(s.max(0) as u64)).to_string()
}

pub(crate) fn drill_one(asset: &Asset, backend: &dyn Backend, p: &select::Picked, scratch_base: &Path) -> Drill {
    let scope = if asset.drill.include.is_empty() { Scope::Full } else { Scope::Partial };
    let mut drill = Drill {
        pick: p.pick,
        snapshot: p.snapshot.clone(),
        scope,
        include: asset.drill.include.clone(),
        restore: RestoreResult { ok: false, duration_ms: 0, files: 0, bytes: 0, error: None },
        checks: vec![],
        total_ms: 0,
        rto_met: None,
        passed: false,
        runner: None,
    };
    let scratch = match private_tempdir(scratch_base) {
        Ok(s) => s,
        Err(e) => {
            drill.restore.error = Some(format!("creating scratch dir: {e}"));
            return drill;
        }
    };
    let restore_root = scratch.path().join("restore");
    let work = scratch.path().join("work");
    let _ = std::fs::create_dir_all(&work);

    // A full restore slower than the RTO has failed anyway; stop it there
    // rather than let a hung backend block the drill (and its evidence).
    let timeout = match (asset.slo.rto, scope) {
        (Some(rto), Scope::Full) => rto,
        _ => DEFAULT_RESTORE_TIMEOUT,
    };
    let start = Instant::now();
    match backend.restore(&p.snapshot, &restore_root, &asset.drill.include, timeout) {
        Ok(stats) => {
            drill.restore.ok = stats.files > 0;
            drill.restore.files = stats.files;
            drill.restore.bytes = stats.bytes;
            if stats.files == 0 {
                drill.restore.error = Some("restore produced no files".into());
            }
        }
        Err(e) => drill.restore.error = Some(format!("restore failed: {e:#}")),
    }
    drill.restore.duration_ms = start.elapsed().as_millis() as u64;

    if drill.restore.ok {
        let ctx = Ctx { restore_root: &restore_root, snapshot: &p.snapshot, asset: &asset.name, scratch: &work };
        drill.checks = asset.checks.iter().map(|c| checks::run(c, &ctx)).collect();
    }
    drill.total_ms = start.elapsed().as_millis() as u64;
    if let (Some(rto), Scope::Full) = (asset.slo.rto, scope) {
        drill.rto_met = Some(drill.total_ms as u128 <= rto.as_millis());
    }
    drill.passed = drill.restore.ok && drill.checks.iter().all(|c| c.passed) && drill.rto_met != Some(false);
    cleanup(scratch);
    drill
}

/// A fresh scratch directory for restored data, mode 0700: restored data
/// may be sensitive, and tempfile applies no mode of its own (the default is
/// 0777 & umask, typically world-readable 0755).
pub(crate) fn private_tempdir(base: &Path) -> std::io::Result<tempfile::TempDir> {
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    tempfile::Builder::new().prefix("backdrill-").permissions(private).tempdir_in(base)
}

/// Delete a drill's scratch dir. Restored directories can be read-only
/// (restic restores modes such as 0555), which makes deletion fail for a
/// non-root runner, so make every directory owner-writable first.
pub(crate) fn cleanup(scratch: tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt;
    for e in walkdir::WalkDir::new(scratch.path()).follow_links(false).into_iter().flatten() {
        if e.file_type().is_dir() {
            if let Ok(m) = e.metadata() {
                let mode = m.permissions().mode();
                if mode & 0o700 != 0o700 {
                    let _ = std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(mode | 0o700));
                }
            }
        }
    }
    let path = scratch.path().to_path_buf();
    if let Err(e) = scratch.close() {
        eprintln!("backdrill: warning: could not delete restored data in {}: {e}", path.display());
    }
}

pub fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RestoreStats;
    use crate::policy::Policy;
    use std::os::unix::fs::PermissionsExt;

    /// In-memory backend: two snapshots; restore writes one file and records
    /// the mode of the scratch dir it was given.
    struct Fake {
        seen_mode: std::cell::Cell<u32>,
        fail_restore: bool,
        /// Shift snapshot times by this many hours (negative = future).
        age_hours: i64,
    }

    impl Backend for Fake {
        fn kind(&self) -> &'static str {
            "fake"
        }
        fn location(&self) -> String {
            "mem://x".into()
        }
        fn version(&self) -> Result<String> {
            Ok("fake 1".into())
        }
        fn snapshots(&self) -> Result<Vec<Snapshot>> {
            let now = Utc::now();
            Ok((0..2)
                .map(|i| Snapshot {
                    id: format!("{:064x}", i + 1),
                    time: now - chrono::Duration::hours(i + self.age_hours),
                    hostname: None,
                    paths: vec![],
                    tags: vec![],
                })
                .collect())
        }
        fn restore(&self, _s: &Snapshot, target: &Path, _i: &[String], _t: Duration) -> Result<RestoreStats> {
            let parent = target.parent().unwrap();
            self.seen_mode.set(std::fs::metadata(parent)?.permissions().mode() & 0o777);
            if self.fail_restore {
                anyhow::bail!("disk on fire");
            }
            std::fs::create_dir_all(target)?;
            std::fs::write(target.join("f"), "x")?;
            Ok(RestoreStats { files: 1, bytes: 1 })
        }
    }

    fn policy(dir: &Path) -> Policy {
        let p: Policy = toml::from_str(&format!(
            r#"
[evidence]
dir = "{d}/ev"
signing_key = "{d}/k"
scratch_dir = "{d}/scratch"
[[asset]]
name = "a"
[asset.slo]
rpo = "1d"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "/nowhere"
[[asset.check]]
type = "exists"
path = "/f"
"#,
            d = dir.display()
        ))
        .unwrap();
        p.validate().unwrap();
        p
    }

    #[test]
    fn scratch_is_private_and_cleaned_and_verdict_passes() {
        let d = tempfile::tempdir().unwrap();
        let p = policy(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let fake = Fake { seen_mode: 0.into(), fail_restore: false, age_hours: 0 };
        let out = run_with_backend(&p, &p.assets[0], &sk, &fake, None).unwrap();
        assert_eq!(fake.seen_mode.get(), 0o700);
        assert_eq!(out.statement.predicate.verdict, Verdict::Pass, "{:?}", out.statement.predicate.failures);
        assert_eq!(out.statement.predicate.drills.len(), 2);
        assert_eq!(std::fs::read_dir(d.path().join("scratch")).unwrap().count(), 0);
    }

    #[test]
    fn pinned_runs_drill_one_snapshot_and_leave_compliance_alone() {
        let d = tempfile::tempdir().unwrap();
        let p = policy(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let ok = Fake { seen_mode: 0.into(), fail_restore: false, age_hours: 0 };
        run_with_backend(&p, &p.assets[0], &sk, &ok, None).unwrap();

        let older = format!("{:064x}", 2);
        let pr = run_with_backend(&p, &p.assets[0], &sk, &ok, Some(&older)).unwrap().statement.predicate;
        assert_eq!(pr.drills.len(), 1);
        assert_eq!((pr.drills[0].pick, pr.drills[0].snapshot.id.as_str()), (Pick::Pinned, older.as_str()));
        assert!(pr.pinned());

        // A failing pinned run is recorded, but status still judges the
        // scheduled runs.
        let broken = Fake { seen_mode: 0.into(), fail_restore: true, age_hours: 0 };
        let pr = run_with_backend(&p, &p.assets[0], &sk, &broken, Some(&older)).unwrap().statement.predicate;
        assert_eq!(pr.verdict, Verdict::Fail);
        let st = crate::status::evaluate(&p, &[sk.verifying_key()], Utc::now());
        assert!(st[0].compliant, "{}", st[0].reason);
        assert_eq!(st[0].runs, 3);

        // Unknown, short and ambiguous IDs fail the run with a reason.
        for (id, why) in [("ffffffff", "not found"), ("0000000", "at least 8"), ("00000000", "matches 2")] {
            let pr = run_with_backend(&p, &p.assets[0], &sk, &ok, Some(id)).unwrap().statement.predicate;
            assert_eq!(pr.verdict, Verdict::Fail);
            assert!(pr.drills.is_empty());
            assert!(pr.failures.iter().any(|f| f.contains(why)), "{id}: {:?}", pr.failures);
        }
    }

    #[test]
    fn restore_error_is_recorded_as_failure() {
        let d = tempfile::tempdir().unwrap();
        let p = policy(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let fake = Fake { seen_mode: 0.into(), fail_restore: true, age_hours: 0 };
        let out = run_with_backend(&p, &p.assets[0], &sk, &fake, None).unwrap();
        let pr = &out.statement.predicate;
        assert_eq!(pr.verdict, Verdict::Fail);
        assert!(pr.failures.iter().any(|f| f.contains("disk on fire")), "{:?}", pr.failures);
    }

    #[test]
    fn future_dated_snapshot_fails_rpo() {
        let d = tempfile::tempdir().unwrap();
        let p = policy(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let fake = Fake { seen_mode: 0.into(), fail_restore: false, age_hours: -48 };
        let pr = run_with_backend(&p, &p.assets[0], &sk, &fake, None).unwrap().statement.predicate;
        assert_eq!(pr.verdict, Verdict::Fail);
        assert!(!pr.rpo.met);
        assert!(pr.failures.iter().any(|f| f.contains("in the future")), "{:?}", pr.failures);
    }

    #[test]
    fn random_pick_is_rederivable_from_evidence() {
        let d = tempfile::tempdir().unwrap();
        let p = policy(d.path());
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let fake = Fake { seen_mode: 0.into(), fail_restore: false, age_hours: 0 };
        for _ in 0..2 {
            let pr = run_with_backend(&p, &p.assets[0], &sk, &fake, None).unwrap().statement.predicate;
            let sel = &pr.selection;
            assert_eq!(sel.seed, derive_seed("a", pr.chain.previous.as_deref(), &sel.candidates_digest));
            assert_eq!(sel.candidates_digest, attest::digest_bytes(sel.candidate_ids.join("\n").as_bytes()));
            let snaps: Vec<Snapshot> = sel
                .candidate_ids
                .iter()
                .map(|id| pr.drills.iter().map(|d| &d.snapshot).find(|s| &s.id == id).cloned().unwrap())
                .collect();
            let again = select::pick(&snaps, &p.assets[0].drill.pick, sel.seed);
            let got: Vec<_> = pr.drills.iter().map(|d| d.snapshot.id.clone()).collect();
            let want: Vec<_> = again.iter().map(|x| x.snapshot.id.clone()).collect();
            assert_eq!(got, want);
        }
    }
}
