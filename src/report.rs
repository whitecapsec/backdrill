//! Audit report rendering. (Implementation in progress.)

use anyhow::Result;
use chrono::{DateTime, Utc};

use crate::evidence::Entry;
use crate::policy::Policy;

/// Ledger verification outcome for one asset, as fed to the report.
pub struct AssetLedger {
    pub asset: String,
    /// `Ok(entries)` when every signature and chain link verified.
    pub entries: Result<Vec<Entry>>,
}

pub fn markdown(_policy: &Policy, _ledgers: &[AssetLedger], _since: DateTime<Utc>, _now: DateTime<Utc>) -> String {
    String::from("# Recovery evidence report\n\n(not implemented yet)\n")
}
