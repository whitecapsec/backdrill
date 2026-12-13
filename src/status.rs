//! Compliance status: is each asset's policy currently satisfied by
//! verified evidence? This is what you alert on.

use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use serde::Serialize;

use crate::evidence::{Ledger, Verdict};
use crate::policy::Policy;

#[derive(Debug, Serialize)]
pub struct AssetStatus {
    pub asset: String,
    pub compliant: bool,
    pub ledger_valid: bool,
    pub runs: usize,
    pub last_run: Option<DateTime<Utc>>,
    pub last_verdict: Option<Verdict>,
    pub last_pass: Option<DateTime<Utc>>,
    pub head: Option<String>,
    pub reason: String,
}

pub fn evaluate(policy: &Policy, trusted: &[VerifyingKey], now: DateTime<Utc>) -> Vec<AssetStatus> {
    let ledger = Ledger::new(&policy.evidence.dir);
    policy
        .assets
        .iter()
        .map(|a| {
            let mut s = AssetStatus {
                asset: a.name.clone(),
                compliant: false,
                ledger_valid: false,
                runs: 0,
                last_run: None,
                last_verdict: None,
                last_pass: None,
                head: None,
                reason: String::new(),
            };
            let verified = ledger.verify(&a.name, trusted).and_then(|e| {
                crate::anchor::check_configured(
                    policy.evidence.anchor.as_ref(),
                    &policy.evidence.dir,
                    &a.name,
                    &e,
                    trusted,
                )?;
                Ok(e)
            });
            let entries = match verified {
                Ok(e) => e,
                Err(e) => {
                    s.reason = format!("evidence does not verify: {e:#}");
                    return s;
                }
            };
            s.ledger_valid = true;
            s.runs = entries.len();
            s.head = entries.last().map(|e| e.digest.clone());
            s.last_run = entries.last().map(|e| e.statement.predicate.finished_at);
            // Pinned runs (one operator-chosen snapshot) say nothing about the
            // current backups, so compliance ignores them.
            let scheduled: Vec<_> = entries.iter().filter(|e| !e.statement.predicate.pinned()).collect();
            s.last_verdict = scheduled.last().map(|e| e.statement.predicate.verdict);
            s.last_pass = scheduled
                .iter()
                .rev()
                .find(|e| e.statement.predicate.verdict == Verdict::Pass)
                .map(|e| e.statement.predicate.finished_at);
            let window = chrono::Duration::from_std(a.slo.test_interval).unwrap_or(chrono::Duration::MAX);
            match s.last_pass {
                None => s.reason = "no passing drill on record".into(),
                Some(t) if now - t > window => {
                    s.reason = format!(
                        "last passing drill {} ago exceeds test interval {}",
                        humantime::format_duration(std::time::Duration::from_secs(
                            (now - t).num_seconds().max(0) as u64
                        )),
                        humantime::format_duration(a.slo.test_interval)
                    )
                }
                // A failing latest drill means backups are broken *now*;
                // an older pass inside the window does not excuse it.
                Some(_) if s.last_verdict == Some(Verdict::Fail) => {
                    s.reason = "latest drill failed".into();
                }
                Some(_) => {
                    s.compliant = true;
                    s.reason = "ok".into();
                }
            }
            s
        })
        .collect()
}
