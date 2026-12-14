//! Prometheus metrics in node_exporter textfile-collector format. One file
//! per asset, written atomically (temp file + rename) so the collector never
//! reads a half-written file.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::evidence::{DrillStatement, Entry, Verdict};

pub struct Snapshot<'a> {
    pub statement: &'a DrillStatement,
    pub last_success: Option<i64>,
    pub ledger_valid: bool,
    /// `None` when no anchor is configured.
    pub anchored: Option<bool>,
    /// Rekor log index of the newest run's receipt. Scraped off the drill
    /// host, its history shows the newest receipt even if the run and its
    /// receipt are later deleted from the ledger.
    pub rekor_log_index: Option<u64>,
}

pub fn render(s: &Snapshot) -> String {
    let p = &s.statement.predicate;
    let l = format!("asset=\"{}\"", escape(&p.asset));
    let mut o = String::new();
    let mut g = |name: &str, help: &str, v: String| {
        let _ =
            writeln!(o, "# HELP backdrill_{name} {help}\n# TYPE backdrill_{name} gauge\nbackdrill_{name}{{{l}}} {v}");
    };
    g("last_run_timestamp_seconds", "Unix time the last drill finished.", p.finished_at.timestamp().to_string());
    g(
        "last_run_success",
        "1 if the last drill passed every check and SLO.",
        u8::from(p.verdict == Verdict::Pass).to_string(),
    );
    if let Some(t) = s.last_success {
        g("last_success_timestamp_seconds", "Unix time of the last passing drill.", t.to_string());
    }
    g(
        "ledger_valid",
        "1 if every signature and chain link in the evidence ledger verifies.",
        u8::from(s.ledger_valid).to_string(),
    );
    if let Some(a) = s.anchored {
        g("anchor_success", "1 if the newest ledger head was published to the anchor store.", u8::from(a).to_string());
    }
    if let Some(i) = s.rekor_log_index {
        g("anchor_rekor_log_index", "Rekor log index of the newest ledger head's receipt.", i.to_string());
    }
    g("chain_sequence", "Sequence number of the newest ledger entry.", p.chain.sequence.to_string());
    if let Some(a) = p.rpo.age_seconds {
        g("snapshot_age_seconds", "Age of the newest snapshot at drill time.", a.to_string());
    }
    g("rpo_seconds", "Declared recovery point objective.", p.slo.rpo_seconds.to_string());
    if let Some(r) = p.slo.rto_seconds {
        g("rto_seconds", "Declared recovery time objective.", r.to_string());
    }
    g("drills", "Snapshots restored in the last run.", p.drills.len().to_string());
    let failed: usize = p.drills.iter().map(|d| d.checks.iter().filter(|c| !c.passed).count()).sum();
    g("checks_failed", "Failed checks in the last run.", failed.to_string());
    if let Some(d) = p.drills.iter().max_by_key(|d| d.total_ms) {
        g(
            "restore_duration_seconds",
            "Slowest restore+checks wall time in the last run.",
            format!("{:.3}", d.total_ms as f64 / 1000.0),
        );
        g("restored_bytes", "Bytes restored by the slowest drill.", d.restore.bytes.to_string());
    }
    o
}

pub fn last_success(entries: &[Entry]) -> Option<i64> {
    entries
        .iter()
        .rev()
        .find(|e| e.statement.predicate.verdict == Verdict::Pass)
        .map(|e| e.statement.predicate.finished_at.timestamp())
}

pub fn write(dir: &Path, asset: &str, body: &str) -> Result<PathBuf> {
    write_file(dir, &format!("backdrill_{asset}.prom"), body)
}

/// Atomically replace `dir/name` (a textfile-collector `.prom` file).
pub fn write_file(dir: &Path, name: &str, body: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{tests::statement, Chain};

    #[test]
    fn renders_gauges() {
        let st = statement("db", Chain { sequence: 3, previous: None }, Verdict::Pass, chrono::Utc::now());
        let out = render(&Snapshot {
            statement: &st,
            last_success: Some(5),
            ledger_valid: true,
            anchored: Some(true),
            rekor_log_index: Some(41),
        });
        assert!(out.contains("backdrill_last_run_success{asset=\"db\"} 1"));
        assert!(out.contains("backdrill_chain_sequence{asset=\"db\"} 3"));
        assert!(out.contains("backdrill_anchor_success{asset=\"db\"} 1"));
        assert!(out.contains("backdrill_anchor_rekor_log_index{asset=\"db\"} 41"));
        assert!(out.contains("backdrill_last_success_timestamp_seconds{asset=\"db\"} 5"));
    }
}
