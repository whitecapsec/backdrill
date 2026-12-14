//! Audit report rendering: a Markdown recovery-evidence pack that an
//! ISO 27001 / CIS / DORA auditor can read without knowing the tool.
//!
//! Everything here is a pure function of the policy, the already-verified
//! ledgers and the reporting window, so the output is reproducible and
//! testable. Ledgers that failed verification contribute no evidence.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::Result;
use chrono::{DateTime, Utc};

use crate::attest;
use crate::evidence::{Drill, Entry, Scope, Verdict};
use crate::policy::{Asset, Pick, Policy};

/// Ledger verification outcome for one asset, as fed to the report.
pub struct AssetLedger {
    pub asset: String,
    /// `Ok(entries)` when every signature and chain link verified (and,
    /// with anchors, matched them).
    pub entries: Result<Vec<Entry>>,
    /// Highest anchored sequence when the ledger was checked against an
    /// anchor store; `None` when no anchor store was checked.
    pub anchored: Option<u64>,
    /// Rekor receipts checked against the ledger; `None` when not configured.
    pub rekor: Option<crate::anchor::RekorChecked>,
    /// Signed clean-point reports kept with the evidence (`cleanpoint
    /// --record`), each verified or carrying the reason it failed.
    pub cleanpoints: Vec<crate::cleanpoint::Record>,
}

/// `writeln!` into a `String` cannot fail; this drops the `fmt::Result`.
macro_rules! w {
    ($dst:expr) => {{
        let _ = writeln!($dst);
    }};
    ($dst:expr, $($arg:tt)*) => {{
        let _ = writeln!($dst, $($arg)*);
    }};
}

const DAY: u64 = 86_400;

// ---------------------------------------------------------------------------
// Control catalogue
// ---------------------------------------------------------------------------

/// What a control demands of restore-drill evidence, where it says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cadence {
    /// No interval in the control text; judged against the policy's own
    /// `test_interval` ("per the backup policy", "defined frequency").
    PolicyDefined,
    /// A passing drill must exist within this many days.
    PassWithin(u64),
    /// The newest snapshot seen by the latest drill must be at most this
    /// many days old (backup frequency, not restore testing).
    SnapshotWithin(u64),
}

struct Control {
    /// Accepted spellings, compared case-insensitively without spaces.
    ids: &'static [&'static str],
    title: &'static str,
    requirement: &'static str,
    cadence: Cadence,
}

const CONTROLS: &[Control] = &[
    Control {
        ids: &["ISO27001:A.8.13", "ISO27001:2022:A.8.13", "ISO/IEC27001:A.8.13", "ISO27001:8.13"],
        title: "ISO/IEC 27001:2022 Annex A 8.13 (Information backup)",
        requirement: "Backup copies of information, software and systems maintained and regularly tested per the agreed topic-specific backup policy.",
        cadence: Cadence::PolicyDefined,
    },
    Control {
        ids: &["CIS:11.5", "CISv8:11.5", "CIS:v8:11.5"],
        title: "CIS Controls v8 11.5 (Test Data Recovery)",
        requirement: "Test backup recovery quarterly or more often for a sampling of in-scope assets (IG2/IG3).",
        cadence: Cadence::PassWithin(90),
    },
    Control {
        ids: &["CIS:11.2", "CISv8:11.2", "CIS:v8:11.2"],
        title: "CIS Controls v8 11.2 (Perform Automated Backups)",
        requirement: "Perform automated backups of in-scope assets weekly or more often, based on data sensitivity.",
        cadence: Cadence::SnapshotWithin(7),
    },
    Control {
        ids: &["DORA:Art.12", "DORA:Art.12(2)", "DORA:12", "DORA:12(2)"],
        title: "EU DORA (Reg. 2022/2554) Art. 12(2)",
        requirement: "Periodic testing of backup and restoration procedures (no interval in the text; frequency follows the backup policy).",
        cadence: Cadence::PolicyDefined,
    },
    Control {
        ids: &["DORA:Art.11", "DORA:Art.11(6)", "DORA:Art.11(6)(a)", "DORA:11", "DORA:11(6)(a)"],
        title: "EU DORA (Reg. 2022/2554) Art. 11(6)(a)",
        requirement: "Test ICT business continuity and response/recovery plans at least yearly (a restore drill is part of, not all of, that test).",
        cadence: Cadence::PassWithin(365),
    },
    Control {
        ids: &["NIST:CP-9", "NIST800-53:CP-9", "NIST-800-53:CP-9"],
        title: "NIST SP 800-53 CP-9 (System Backup)",
        requirement: "Back up user- and system-level information and documentation at a defined frequency and protect the backups.",
        cadence: Cadence::PolicyDefined,
    },
    Control {
        ids: &["NIST:CP-9(1)", "NIST800-53:CP-9(1)", "NIST-800-53:CP-9(1)"],
        title: "NIST SP 800-53 CP-9(1) (Testing for Reliability and Integrity)",
        requirement: "Test backup information for media reliability and information integrity at a defined frequency.",
        cadence: Cadence::PolicyDefined,
    },
    Control {
        ids: &["NIST-CSF:PR.DS-11", "NISTCSF:PR.DS-11", "CSF:PR.DS-11"],
        title: "NIST CSF 2.0 PR.DS-11",
        requirement: "Backups of data are created, protected, maintained, and tested.",
        cadence: Cadence::PolicyDefined,
    },
    Control {
        ids: &["HIPAA:164.308(a)(7)", "HIPAA:45CFR164.308(a)(7)"],
        title: "HIPAA Security Rule 45 CFR 164.308(a)(7) (Contingency plan)",
        requirement: "Data backup and disaster recovery plans with testing and revision procedures (addressable). The stricter restore-test cadences in the Jan 2025 NPRM (90 FR 898) are still a proposed rule as of Dec 2026 and are not checked here.",
        cadence: Cadence::PolicyDefined,
    },
    Control {
        ids: &["NIS2:Art.21", "NIS2:Art.21(2)(c)", "NIS2:21"],
        title: "EU NIS2 Directive Art. 21(2)(c)",
        requirement: "Business continuity measures including backup management; Implementing Reg. (EU) 2024/2690 Annex 4.2 adds regular backup testing with no fixed interval.",
        cadence: Cadence::PolicyDefined,
    },
];

fn normalize_control(id: &str) -> String {
    id.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase()
}

fn lookup_control(id: &str) -> Option<&'static Control> {
    let n = normalize_control(id);
    CONTROLS.iter().find(|c| c.ids.iter().any(|i| normalize_control(i) == n))
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Escape text for a Markdown table cell: pipes, newlines and raw HTML.
fn cell(s: &str) -> String {
    let s = s.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(s.len());
    for c in s.trim_end().chars() {
        match c {
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("<br>"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Single-line text for list items and headings.
fn inline(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").replace('<', "&lt;").replace('>', "&gt;")
}

/// Inline code span that survives backticks in the content.
fn code(s: &str) -> String {
    let s = inline(s);
    let run = longest_backtick_run(&s);
    if run == 0 {
        format!("`{s}`")
    } else {
        let f = "`".repeat(run + 1);
        format!("{f} {s} {f}")
    }
}

fn longest_backtick_run(s: &str) -> usize {
    let (mut best, mut cur) = (0, 0);
    for c in s.chars() {
        if c == '`' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

/// Fenced code block whose fence is longer than any backtick run inside.
fn fenced(body: &str) -> String {
    let f = "`".repeat(longest_backtick_run(body).max(2) + 1);
    format!("{f}text\n{}\n{f}\n", body.trim_end())
}

fn ts(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

fn fmt_secs(s: u64) -> String {
    let (d, h, m, sec) = (s / DAY, s % DAY / 3600, s % 3600 / 60, s % 60);
    if d > 0 && d < 3 && s.is_multiple_of(3600) {
        return format!("{}h", s / 3600);
    }
    let (a, b) = if d > 0 {
        ((d, "d"), (h, "h"))
    } else if h > 0 {
        ((h, "h"), (m, "m"))
    } else if m > 0 {
        ((m, "m"), (sec, "s"))
    } else {
        return format!("{sec}s");
    };
    if b.0 == 0 {
        format!("{}{}", a.0, a.1)
    } else {
        format!("{}{} {}{}", a.0, a.1, b.0, b.1)
    }
}

fn fmt_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        fmt_secs(ms / 1000)
    }
}

fn fmt_age(secs: i64) -> String {
    if secs < 0 {
        format!("{} in the future", fmt_secs(secs.unsigned_abs()))
    } else {
        fmt_secs(secs as u64)
    }
}

fn pick_name(p: Pick) -> &'static str {
    match p {
        Pick::Latest => "latest",
        Pick::Random => "random",
        Pick::Oldest => "oldest",
        Pick::Pinned => "pinned",
    }
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "**NO**"
    }
}

// ---------------------------------------------------------------------------
// Per-asset view
// ---------------------------------------------------------------------------

struct AssetView<'a> {
    asset: &'a Asset,
    /// Verified entries (oldest first), or the verification error.
    ledger: std::result::Result<&'a [Entry], String>,
    anchored: Option<u64>,
    rekor: Option<crate::anchor::RekorChecked>,
    /// Entries that finished inside the reporting window.
    window: Vec<&'a Entry>,
    /// Verified clean-point reports generated inside the window.
    cleanpoints: Vec<&'a crate::cleanpoint::CleanPointStatement>,
    /// Clean-point records that failed verification (any time): shown, never
    /// silently dropped.
    bad_cleanpoints: Vec<(&'a std::path::Path, &'a str)>,
    now: DateTime<Utc>,
}

impl<'a> AssetView<'a> {
    fn new(asset: &'a Asset, ledger: Option<&'a AssetLedger>, since: DateTime<Utc>, now: DateTime<Utc>) -> Self {
        let anchored = ledger.and_then(|l| l.anchored);
        let rekor = ledger.and_then(|l| l.rekor.clone());
        let records: &'a [crate::cleanpoint::Record] = ledger.map_or(&[], |l| l.cleanpoints.as_slice());
        let cleanpoints = records
            .iter()
            .filter_map(|r| r.statement.as_ref().ok())
            .filter(|st| st.predicate.generated_at >= since && st.predicate.generated_at <= now)
            .collect();
        let bad_cleanpoints =
            records.iter().filter_map(|r| r.statement.as_ref().err().map(|e| (r.path.as_path(), e.as_str()))).collect();
        let ledger = match ledger {
            None => Err("no ledger verification result was supplied for this asset".to_string()),
            Some(l) => l.entries.as_ref().map(|v| v.as_slice()).map_err(|e| format!("{e:#}")),
        };
        let window = match &ledger {
            Ok(es) => es
                .iter()
                .filter(|e| {
                    let t = e.statement.predicate.finished_at;
                    t >= since && t <= now
                })
                .collect(),
            Err(_) => vec![],
        };
        Self { asset, ledger, anchored, rekor, window, cleanpoints, bad_cleanpoints, now }
    }

    /// Trusted entries; empty when the ledger is broken.
    fn entries(&self) -> &'a [Entry] {
        match &self.ledger {
            Ok(es) => es,
            Err(_) => &[],
        }
    }

    /// Newest scheduled run. Pinned runs (`run --snapshot`) are listed in
    /// the report but do not count towards compliance.
    fn latest(&self) -> Option<&'a Entry> {
        self.entries().iter().rev().find(|e| !e.statement.predicate.pinned())
    }

    fn last_pass(&self) -> Option<&'a Entry> {
        self.entries()
            .iter()
            .rev()
            .find(|e| e.statement.predicate.verdict == Verdict::Pass && !e.statement.predicate.pinned())
    }

    /// Newest passing drill that finished no more than `secs` before now.
    fn pass_within(&self, secs: u64) -> Option<&'a Entry> {
        self.entries().iter().rev().find(|e| {
            let p = &e.statement.predicate;
            let age = (self.now - p.finished_at).num_seconds();
            p.verdict == Verdict::Pass && !p.pinned() && age >= 0 && age as u64 <= secs
        })
    }

    /// `Ok` when a passing drill exists within `test_interval` and the
    /// latest drill passed; otherwise every reason it is not.
    fn compliance(&self) -> std::result::Result<(), String> {
        if self.ledger.is_err() {
            return Err("ledger broken, no evidence trusted".into());
        }
        let Some(latest) = self.latest() else {
            return Err("no drills recorded".into());
        };
        let mut why = vec![];
        if latest.statement.predicate.verdict != Verdict::Pass {
            why.push(format!("latest drill (#{}) failed", latest.statement.predicate.chain.sequence));
        }
        let interval = self.asset.slo.test_interval.as_secs();
        if self.pass_within(interval).is_none() {
            why.push(format!("no passing drill within test interval {}", fmt_secs(interval)));
        }
        if why.is_empty() {
            Ok(())
        } else {
            Err(why.join("; "))
        }
    }

    fn compliance_cell(&self) -> String {
        match self.compliance() {
            Ok(()) => "yes".into(),
            Err(why) => format!("**NO**: {}", cell(&why)),
        }
    }

    fn window_passes(&self) -> usize {
        self.window.iter().filter(|e| e.statement.predicate.verdict == Verdict::Pass).count()
    }

    fn pass_rate_cell(&self) -> String {
        let n = self.window.len();
        if n == 0 {
            return "-".into();
        }
        let p = self.window_passes();
        format!("{p}/{n} ({:.0}%)", p as f64 * 100.0 / n as f64)
    }

    fn rpo_cell(&self) -> String {
        let Some(latest) = self.latest() else { return "-".into() };
        let r = &latest.statement.predicate.rpo;
        let rpo = fmt_secs(self.asset.slo.rpo.as_secs());
        match r.age_seconds {
            Some(age) => format!("{} (newest snapshot {} old; RPO {rpo})", yes_no(r.met), fmt_age(age)),
            None => format!("{} (no snapshot found; RPO {rpo})", yes_no(r.met)),
        }
    }

    /// Slowest successful full restore (restore + checks) in the window.
    fn worst_full(&self) -> Option<&'a Drill> {
        self.window
            .iter()
            .flat_map(|e| e.statement.predicate.drills.iter())
            .filter(|d| d.scope == Scope::Full && d.restore.ok)
            .max_by_key(|d| d.total_ms)
    }

    fn rto_cell(&self) -> String {
        let Some(d) = self.worst_full() else {
            return "no full restore in window".into();
        };
        match self.asset.slo.rto {
            Some(rto) => {
                let ok = d.total_ms <= rto.as_millis() as u64;
                let verdict = if ok { "met" } else { "**MISSED**" };
                format!("{} vs RTO {}: {verdict}", fmt_ms(d.total_ms), fmt_secs(rto.as_secs()))
            }
            None => format!("{} (no RTO set)", fmt_ms(d.total_ms)),
        }
    }

    fn ledger_cell(&self) -> String {
        match &self.ledger {
            Ok(es) => {
                let dir = match self.anchored {
                    Some(0) => Some("no anchors found".to_string()),
                    Some(n) => Some(format!("anchored through #{n}")),
                    None => None,
                };
                let rekor = self.rekor.as_ref().map(|r| match (r.through, r.log_index) {
                    (0, _) | (_, None) => "no Rekor receipts".to_string(),
                    (n, Some(i)) => match r.latest_time {
                        Some(t) => format!(
                            "Rekor receipts through #{n} (log index {i}, timestamped {})",
                            t.format("%Y-%m-%d %H:%M UTC")
                        ),
                        None => format!("Rekor receipts through #{n} (log index {i})"),
                    },
                });
                let anchors: Vec<String> = dir.into_iter().chain(rekor).collect();
                if anchors.is_empty() {
                    format!("OK ({} runs; not anchored)", es.len())
                } else {
                    format!("OK ({} runs; {})", es.len(), anchors.join("; "))
                }
            }
            Err(e) => format!("**BROKEN**: {}", cell(first_line(e))),
        }
    }

    fn partial_in_window(&self) -> usize {
        self.window
            .iter()
            .flat_map(|e| e.statement.predicate.drills.iter())
            .filter(|d| d.scope == Scope::Partial)
            .count()
    }
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

pub fn markdown(policy: &Policy, ledgers: &[AssetLedger], since: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let views: Vec<AssetView> = policy
        .assets
        .iter()
        .map(|a| AssetView::new(a, ledgers.iter().find(|l| l.asset == a.name), since, now))
        .collect();
    let orphans: Vec<&AssetLedger> = ledgers.iter().filter(|l| policy.asset(&l.asset).is_none()).collect();

    let mut out = String::new();
    render_header(&mut out, &views, since, now);
    render_summary(&mut out, &views, &orphans);
    render_incidents(&mut out, &views);
    render_controls(&mut out, &views);
    render_assets(&mut out, &views);
    out
}

fn render_header(out: &mut String, views: &[AssetView], since: DateTime<Utc>, now: DateTime<Utc>) {
    let compliant = views.iter().filter(|v| v.compliance().is_ok()).count();
    let broken = views.iter().filter(|v| v.ledger.is_err()).count();
    let span = (now - since).num_seconds().max(0) as u64;
    w!(out, "# Recovery evidence report");
    w!(out);
    w!(out, "- **Generated:** {}", now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    w!(
        out,
        "- **Reporting window:** {} → {} ({})",
        since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        fmt_secs(span)
    );
    w!(out, "- **Tool:** backdrill {}", env!("CARGO_PKG_VERSION"));
    w!(out, "- **Result:** {compliant} of {} asset(s) compliant", views.len());
    if broken > 0 {
        w!(out, "- **Ledger integrity:** {broken} asset ledger(s) FAILED verification; their evidence is not trusted");
    }
    w!(out);
    w!(out, "## About this evidence");
    w!(out);
    w!(
        out,
        "Each restore drill produces one in-toto Statement v1 (predicate type `{}`) recording which snapshots \
were restored, how they were chosen (with the random seed), the checks run and their results, the measured \
restore time and the verdict. The statement is wrapped in a DSSE envelope and signed with Ed25519. Each run also \
records the SHA-256 of the previous run's envelope and a sequence number, so every asset has a hash chain of runs: \
deleting, editing or reordering a past run (for example to hide a failure) breaks the chain. Every signature and \
chain link was verified against the trusted public key(s) before this report was written; an asset whose ledger \
failed verification is reported as broken and none of its runs are counted. Limits: a valid signature proves only \
that the holder of the signing key made the statement, so the key should be kept off the backup host. Removing the \
newest runs (truncation), or rebuilding a chain with a stolen key, does not break the chain; it is detectable only \
for assets whose ledger was checked against an anchor store (write-once storage holding every published chain \
head), shown as \"anchored\" in the Ledger integrity column. \"Rekor receipts\" means each listed run's anchor \
was signed by the runner and logged in a Rekor transparency log, and the receipt (an inclusion proof against a \
checkpoint signed by the log) was verified offline: the log committed to exactly that run, so rewriting it later \
is detectable by anyone holding the receipt or watching the log. Receipts carry no timestamp, and deleting the \
newest run together with its receipt is detected only by watching the log for the runner's key or by a \
write-once anchor store. For other assets, compare the head digests below with any copies kept elsewhere.",
        attest::PREDICATE_TYPE
    );
    w!(out);
}

fn render_summary(out: &mut String, views: &[AssetView], orphans: &[&AssetLedger]) {
    w!(out, "## Summary");
    w!(out);
    w!(
        out,
        "Compliant means a passing drill finished within the asset's test interval AND the latest drill passed. \
Restore times are restore plus checks, wall clock; only full (non-sampled) restores are compared with the RTO."
    );
    w!(out);
    w!(out, "| Asset | Owner | Compliant | Drills in window | Pass rate | Last pass | RPO met (latest run) | Worst full restore vs RTO | Ledger integrity |");
    w!(out, "| --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    for v in views {
        w!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&v.asset.name),
            cell(v.asset.owner.as_deref().unwrap_or("-")),
            v.compliance_cell(),
            if v.ledger.is_ok() { v.window.len().to_string() } else { "-".into() },
            v.pass_rate_cell(),
            match (&v.ledger, v.last_pass()) {
                (Err(_), _) => "-".to_string(),
                (Ok(_), Some(e)) => ts(e.statement.predicate.finished_at),
                (Ok(_), None) => "never".to_string(),
            },
            v.rpo_cell(),
            if v.ledger.is_ok() { v.rto_cell() } else { "-".into() },
            v.ledger_cell(),
        );
    }
    w!(out);
    w!(out, "### Chain heads");
    w!(out);
    w!(out, "Compare these with the externally anchored heads to detect truncation of the newest runs.");
    w!(out);
    w!(out, "| Asset | Runs | Head sequence | Head finished | Head digest |");
    w!(out, "| --- | --- | --- | --- | --- |");
    for v in views {
        match &v.ledger {
            Ok(es) => match es.last() {
                Some(h) => w!(
                    out,
                    "| {} | {} | {} | {} | `{}` |",
                    cell(&v.asset.name),
                    es.len(),
                    h.statement.predicate.chain.sequence,
                    ts(h.statement.predicate.finished_at),
                    cell(&h.digest)
                ),
                None => w!(out, "| {} | 0 | - | - | (empty ledger) |", cell(&v.asset.name)),
            },
            Err(_) => w!(out, "| {} | - | - | - | **BROKEN**: not trusted |", cell(&v.asset.name)),
        }
    }
    w!(out);
    if !orphans.is_empty() {
        w!(out, "Ledgers present for assets not in the current policy (not evaluated):");
        w!(out);
        for l in orphans {
            let state = match &l.entries {
                Ok(es) => format!("verified, {} run(s)", es.len()),
                Err(_) => "FAILED verification".into(),
            };
            w!(out, "- {}: {state}", code(&l.asset));
        }
        w!(out);
    }
}

/// The newest pinned drill of `snapshot` in the window, if any.
fn pinned_drill_of<'a>(v: &AssetView<'a>, snapshot: &str) -> Option<&'a Entry> {
    v.window.iter().rev().copied().find(|e| {
        let p = &e.statement.predicate;
        p.pinned() && p.drills.iter().any(|d| d.snapshot.id == snapshot)
    })
}

fn clean_point_outcome(v: &AssetView, st: &crate::cleanpoint::CleanPointStatement) -> String {
    let Some(cp) = &st.predicate.report.clean_point else { return "-".into() };
    match pinned_drill_of(v, &cp.id) {
        Some(e) => {
            let p = &e.statement.predicate;
            let verdict = if p.verdict == Verdict::Pass { "PASS" } else { "**FAIL**" };
            format!("{verdict} (run #{}, {})", p.chain.sequence, ts(p.finished_at))
        }
        None => "not drilled".into(),
    }
}

/// Ransomware-style findings (`cleanpoint --record`) and what was done
/// about them, so the incident record is part of the audit document.
fn render_incidents(out: &mut String, views: &[AssetView]) {
    w!(out, "## Incidents and clean points");
    w!(out);
    let suspicious: Vec<(&AssetView, &crate::cleanpoint::CleanPointStatement)> = views
        .iter()
        .flat_map(|v| v.cleanpoints.iter().filter(|st| st.predicate.report.onset.is_some()).map(move |st| (v, *st)))
        .collect();
    let analyses: usize = views.iter().map(|v| v.cleanpoints.len()).sum();
    let bad: usize = views.iter().map(|v| v.bad_cleanpoints.len()).sum();
    if suspicious.is_empty() {
        w!(
            out,
            "{}",
            if analyses == 0 {
                "No clean-point analyses were recorded in this window.".to_string()
            } else {
                format!("{analyses} recorded clean-point analysis(es) in this window; none found a suspicious change.")
            }
        );
    } else {
        w!(
            out,
            "Recorded clean-point analyses that found a ransomware-like change. The clean point is the newest snapshot before the onset; drilling it (`backdrill run --snapshot`) proves it restores. Pinned drills do not count towards compliance."
        );
        w!(out);
        w!(out, "| Asset | Analysed | Onset | Clean point | Clean point drilled |");
        w!(out, "| --- | --- | --- | --- | --- |");
        for (v, st) in &suspicious {
            let r = &st.predicate.report;
            let snap = |s: &Option<crate::cleanpoint::SnapRef>| {
                s.as_ref().map_or("-".to_string(), |s| format!("`{}` ({})", cell(short_id(&s.id)), ts(s.time)))
            };
            w!(
                out,
                "| {} | {} | {} | {} | {} |",
                cell(&v.asset.name),
                ts(st.predicate.generated_at),
                snap(&r.onset),
                snap(&r.clean_point),
                clean_point_outcome(v, st)
            );
        }
    }
    if bad > 0 {
        w!(out);
        w!(
            out,
            "**{bad} clean-point record(s) FAILED verification** (forged, damaged or signed by an untrusted key); see the asset sections."
        );
    }
    w!(out);
}

fn render_controls(out: &mut String, views: &[AssetView]) {
    w!(out, "## Control mapping");
    w!(out);
    let mut by_control: BTreeMap<String, Vec<&AssetView>> = BTreeMap::new();
    for v in views {
        for c in &v.asset.controls {
            let list = by_control.entry(c.trim().to_string()).or_default();
            if !list.iter().any(|x| x.asset.name == v.asset.name) {
                list.push(v);
            }
        }
    }
    if by_control.is_empty() {
        w!(out, "No control IDs are declared in the policy (`controls = [...]` on each asset).");
        w!(out);
        return;
    }
    w!(
        out,
        "Cadence is checked against the full verified ledger as of the report time, not only the runs inside the \
reporting window. Where the control sets no interval, the asset's own policy test interval is used."
    );
    w!(out);
    for (id, assets) in &by_control {
        let known = lookup_control(id);
        match known {
            Some(c) => w!(out, "- **{}** {}: {}", code(id), c.title, c.requirement),
            None => w!(out, "- **{}** (no built-in description)", code(id)),
        }
        for v in assets {
            let cadence = known.map(|c| c.cadence).unwrap_or(Cadence::PolicyDefined);
            w!(out, "  - {}: {}", code(&v.asset.name), control_status(v, cadence));
        }
    }
    w!(out);
}

fn control_status(v: &AssetView, cadence: Cadence) -> String {
    if v.ledger.is_err() {
        return "**NOT MET**: ledger broken, no evidence trusted".into();
    }
    let n = v.window.len();
    let in_window = format!("{n} drill(s) in window, {} passed", v.window_passes());
    let pass_check = |secs: u64, label: String| match v.pass_within(secs) {
        Some(e) => format!(
            "met: passing drill #{} on {} ({label}); {in_window}",
            e.statement.predicate.chain.sequence,
            ts(e.statement.predicate.finished_at)
        ),
        None => format!("**NOT MET**: no passing drill {label}; {in_window}"),
    };
    match cadence {
        Cadence::PassWithin(days) => pass_check(days * DAY, format!("within {days}d required")),
        Cadence::PolicyDefined => {
            let i = v.asset.slo.test_interval.as_secs();
            pass_check(i, format!("within policy test interval {}", fmt_secs(i)))
        }
        Cadence::SnapshotWithin(days) => {
            let Some(latest) = v.latest() else {
                return "**NOT MET**: no drills recorded".into();
            };
            let p = &latest.statement.predicate;
            match p.rpo.age_seconds {
                Some(age) if age >= 0 && age as u64 <= days * DAY => format!(
                    "met: newest snapshot was {} old at drill #{} ({days}d required)",
                    fmt_age(age),
                    p.chain.sequence
                ),
                Some(age) => format!(
                    "**NOT MET**: newest snapshot was {} old at drill #{} ({days}d required)",
                    fmt_age(age),
                    p.chain.sequence
                ),
                None => format!("**NOT MET**: no snapshot found at drill #{}", p.chain.sequence),
            }
        }
    }
}

fn render_assets(out: &mut String, views: &[AssetView]) {
    w!(out, "## Assets");
    w!(out);
    for v in views {
        render_asset(out, v);
    }
}

fn render_asset(out: &mut String, v: &AssetView) {
    let a = v.asset;
    w!(out, "### {}", inline(&a.name));
    w!(out);
    w!(out, "- **Owner:** {}", inline(a.owner.as_deref().unwrap_or("-")));
    if !a.controls.is_empty() {
        w!(out, "- **Controls:** {}", a.controls.iter().map(|c| code(c)).collect::<Vec<_>>().join(", "));
    }
    w!(
        out,
        "- **SLOs:** RPO {} · RTO {} · test interval {}",
        fmt_secs(a.slo.rpo.as_secs()),
        a.slo.rto.map(|d| fmt_secs(d.as_secs())).unwrap_or_else(|| "not set".into()),
        fmt_secs(a.slo.test_interval.as_secs())
    );

    let entries = match &v.ledger {
        Err(e) => {
            w!(out, "- **Ledger:** **BROKEN**");
            w!(out);
            w!(
                out,
                "**Ledger verification FAILED. NO evidence from this asset is trusted:** none of its runs are \
counted in this report and the asset is reported as non-compliant. Verification error:"
            );
            w!(out);
            out.push_str(&fenced(e));
            w!(out);
            return;
        }
        Ok(es) => es,
    };
    match entries.last() {
        Some(h) => {
            let p = &h.statement.predicate;
            w!(out, "- **Ledger:** verified, {} run(s), head #{} {}", entries.len(), p.chain.sequence, code(&h.digest));
            w!(
                out,
                "- **Backend (latest run):** {} {} at {}; runner {} {} on {}",
                inline(&p.backend.kind),
                // restic's version string already starts with "restic".
                inline(p.backend.version.strip_prefix(p.backend.kind.as_str()).unwrap_or(&p.backend.version).trim()),
                code(&p.backend.location),
                inline(&p.runner.tool),
                inline(&p.runner.version),
                inline(&p.runner.host)
            );
        }
        None => w!(out, "- **Ledger:** verified, empty (no drills recorded)"),
    }
    match v.compliance() {
        Ok(()) => w!(out, "- **Compliant:** yes"),
        Err(why) => w!(out, "- **Compliant:** **NO**: {}", inline(&why)),
    }
    w!(out);

    w!(out, "#### Runs in window");
    w!(out);
    if v.window.is_empty() {
        w!(out, "No drills finished in this window.");
    } else {
        w!(out, "| # | Finished | Verdict | Snapshots drilled | Scope | Restore time | Failed checks |");
        w!(out, "| --- | --- | --- | --- | --- | --- | --- |");
        for e in &v.window {
            render_run_row(out, e);
        }
    }
    let earlier = entries.len() - v.window.len();
    if earlier > 0 {
        w!(out);
        w!(out, "{earlier} other run(s) fall outside the window; they were verified as part of the chain but are not listed.");
    }
    let partial = v.partial_in_window();
    if partial > 0 {
        w!(out);
        w!(
            out,
            "**Note:** {partial} drill(s) in this window were partial (sampled restores of selected paths). They prove \
those paths restore and pass checks, but their timings do not demonstrate the RTO."
        );
    }
    w!(out);

    render_asset_cleanpoints(out, v);

    w!(out, "#### Failures");
    w!(out);
    let failing: Vec<_> = v.window.iter().filter(|e| !e.statement.predicate.failures.is_empty()).collect();
    if failing.is_empty() {
        w!(out, "No failures recorded in this window.");
        w!(out);
    }
    for e in failing {
        let p = &e.statement.predicate;
        w!(out, "**Run #{}** · {} · run id {}", p.chain.sequence, ts(p.finished_at), code(&p.run_id));
        w!(out);
        let body = p.failures.iter().map(|f| format!("- {f}")).collect::<Vec<_>>().join("\n");
        out.push_str(&fenced(&body));
        w!(out);
    }
}

fn render_asset_cleanpoints(out: &mut String, v: &AssetView) {
    let pinned: Vec<&Entry> = v.window.iter().copied().filter(|e| e.statement.predicate.pinned()).collect();
    if v.cleanpoints.is_empty() && pinned.is_empty() && v.bad_cleanpoints.is_empty() {
        return;
    }
    w!(out, "#### Clean-point analyses and pinned drills");
    w!(out);
    if !v.cleanpoints.is_empty() {
        w!(out, "| Analysed | Snapshots | Result | Onset signals | Clean point | Clean point drilled |");
        w!(out, "| --- | --- | --- | --- | --- | --- |");
        for st in &v.cleanpoints {
            let r = &st.predicate.report;
            let onset = r.transitions.iter().find(|t| t.suspicious);
            let signals = onset.map_or("-".to_string(), |t| {
                t.signals.iter().map(|s| cell(&s.describe())).collect::<Vec<_>>().join("; ")
            });
            w!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                ts(st.predicate.generated_at),
                r.examined,
                if r.onset.is_some() { "**suspicious**" } else { "no suspicious change" },
                signals,
                r.clean_point.as_ref().map_or("-".to_string(), |c| format!(
                    "`{}` ({})",
                    cell(short_id(&c.id)),
                    ts(c.time)
                )),
                clean_point_outcome(v, st)
            );
        }
        w!(out);
    }
    if !pinned.is_empty() {
        w!(
            out,
            "{} pinned drill(s) (`run --snapshot`) in this window, listed under runs above; they do not count towards compliance.",
            pinned.len()
        );
        w!(out);
    }
    for (path, e) in &v.bad_cleanpoints {
        w!(out, "**Clean-point record {} FAILED verification:** {}", code(&path.display().to_string()), inline(e));
        w!(out);
    }
}

fn render_run_row(out: &mut String, e: &Entry) {
    let p = &e.statement.predicate;
    let snaps = if p.drills.is_empty() {
        "none".to_string()
    } else {
        p.drills
            .iter()
            .map(|d| {
                let age = (p.started_at - d.snapshot.time).num_seconds();
                let on = d.runner.as_ref().map(|r| format!(", restored on {}", cell(&r.host))).unwrap_or_default();
                format!("{} `{}` (age {}{on})", pick_name(d.pick), cell(short_id(&d.snapshot.id)), fmt_age(age))
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    let scope_of = |d: &Drill| match d.scope {
        Scope::Full => "full".to_string(),
        Scope::Partial if d.include.is_empty() => "partial".to_string(),
        Scope::Partial => format!("partial ({} path(s))", d.include.len()),
    };
    let scopes: Vec<String> = p.drills.iter().map(scope_of).collect();
    let scope = if scopes.is_empty() {
        "-".to_string()
    } else if scopes.iter().all(|s| s == &scopes[0]) {
        scopes[0].clone()
    } else {
        scopes.join("; ")
    };
    let times = if p.drills.is_empty() {
        "-".to_string()
    } else {
        p.drills
            .iter()
            .map(|d| {
                let mut s = if d.restore.ok {
                    format!("{} (total {})", fmt_ms(d.restore.duration_ms), fmt_ms(d.total_ms))
                } else {
                    "restore failed".to_string()
                };
                match (d.scope, d.rto_met) {
                    (Scope::Partial, _) => s.push_str(", no RTO claim"),
                    (Scope::Full, Some(true)) => s.push_str(", RTO met"),
                    (Scope::Full, Some(false)) => s.push_str(", **RTO missed**"),
                    (Scope::Full, None) => {}
                }
                s
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut failed: Vec<String> = vec![];
    if !p.rpo.met {
        failed.push("RPO".into());
    }
    let multi = p.drills.len() > 1;
    for d in &p.drills {
        let mut kinds: Vec<String> = vec![];
        if !d.restore.ok {
            kinds.push("restore".into());
        }
        kinds.extend(d.checks.iter().filter(|c| !c.passed).map(|c| c.kind.clone()));
        if !kinds.is_empty() {
            let k = kinds.join(", ");
            failed.push(if multi { format!("{}: {k}", pick_name(d.pick)) } else { k });
        }
    }
    let failed = if failed.is_empty() { "-".to_string() } else { cell(&failed.join("; ")) };
    let verdict = match p.verdict {
        Verdict::Pass => "PASS",
        Verdict::Fail => "**FAIL**",
    };
    w!(out, "| {} | {} | {verdict} | {snaps} | {scope} | {times} | {failed} |", p.chain.sequence, ts(p.finished_at));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Snapshot;
    use crate::checks::CheckResult;
    use crate::evidence::tests::statement;
    use crate::evidence::{Chain, RestoreResult};
    use std::path::PathBuf;

    const POLICY: &str = r#"
[evidence]
dir = "/e"
signing_key = "/k"

[[asset]]
name = "db"
owner = "team|a"
controls = ["CIS:11.5", "DORA:Art.11", "ACME:42"]
[asset.slo]
rpo = "26h"
rto = "30m"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "/r"

[[asset]]
name = "files"
controls = ["CIS:11.5"]
[asset.slo]
rpo = "26h"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "/r2"
"#;

    fn policy() -> Policy {
        toml::from_str(POLICY).unwrap()
    }

    fn now() -> DateTime<Utc> {
        "2026-12-04T12:00:00Z".parse().unwrap()
    }

    fn days_ago(d: i64) -> DateTime<Utc> {
        now() - chrono::Duration::days(d)
    }

    /// A chained ledger with one entry per (verdict, days ago), oldest first.
    fn ledger(asset: &str, runs: &[(Verdict, i64)]) -> Vec<Entry> {
        let mut out: Vec<Entry> = vec![];
        for (i, (verdict, ago)) in runs.iter().enumerate() {
            let seq = i as u64 + 1;
            let chain = Chain { sequence: seq, previous: out.last().map(|e| e.digest.clone()) };
            out.push(Entry {
                path: PathBuf::from(format!("/e/{asset}/{seq:08}.dsse.json")),
                digest: format!("sha256:{seq:064x}"),
                statement: statement(asset, chain, *verdict, days_ago(*ago)),
            });
        }
        out
    }

    fn drill(scope: Scope, total_ms: u64, checks: Vec<CheckResult>, at: DateTime<Utc>) -> Drill {
        Drill {
            pick: Pick::Latest,
            snapshot: Snapshot {
                id: "abcdef0123456789".into(),
                time: at - chrono::Duration::hours(3),
                hostname: None,
                paths: vec![],
                tags: vec![],
            },
            scope,
            include: if scope == Scope::Partial { vec!["/x".into()] } else { vec![] },
            restore: RestoreResult { ok: true, duration_ms: total_ms / 2, files: 1, bytes: 1, error: None },
            passed: checks.iter().all(|c| c.passed),
            checks,
            total_ms,
            rto_met: None,
            runner: None,
        }
    }

    fn render(ledgers: Vec<AssetLedger>) -> String {
        markdown(&policy(), &ledgers, days_ago(30), now())
    }

    fn summary_row<'a>(md: &'a str, asset: &str) -> &'a str {
        md.lines().find(|l| l.starts_with(&format!("| {asset} |"))).unwrap()
    }

    #[test]
    fn anchored_ledgers_are_labelled() {
        let md = render(vec![
            AssetLedger {
                asset: "db".into(),
                entries: Ok(ledger("db", &[(Verdict::Pass, 1)])),
                anchored: Some(1),
                rekor: None,
                cleanpoints: vec![],
            },
            AssetLedger {
                asset: "files".into(),
                entries: Ok(ledger("files", &[(Verdict::Pass, 1)])),
                anchored: Some(0),
                rekor: None,
                cleanpoints: vec![],
            },
        ]);
        assert!(summary_row(&md, "db").contains("anchored through #1"));
        assert!(summary_row(&md, "files").contains("no anchors found"));
    }

    #[test]
    fn compliant_with_recent_pass() {
        let md = render(vec![
            AssetLedger {
                asset: "db".into(),
                entries: Ok(ledger("db", &[(Verdict::Fail, 10), (Verdict::Pass, 2)])),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
            AssetLedger {
                asset: "files".into(),
                entries: Ok(ledger("files", &[(Verdict::Pass, 1)])),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
        ]);
        let row = summary_row(&md, "db");
        assert!(row.contains("| yes |"), "{row}");
        assert!(row.contains("1/2 (50%)"), "{row}");
        assert!(row.contains("OK (2 runs; not anchored)"), "{row}");
        assert!(md.contains("2 of 2 asset(s) compliant"), "{md}");
        assert!(md.contains(&format!("`sha256:{:064x}`", 2)), "head digest printed");
        assert!(md.contains(&format!("backdrill {}", env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn not_compliant_when_latest_failed_or_stale() {
        let md = render(vec![
            AssetLedger {
                asset: "db".into(),
                entries: Ok(ledger("db", &[(Verdict::Pass, 2), (Verdict::Fail, 1)])),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
            AssetLedger {
                asset: "files".into(),
                entries: Ok(ledger("files", &[(Verdict::Pass, 20)])),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
        ]);
        assert!(summary_row(&md, "db").contains("**NO**: latest drill (#2) failed"), "{md}");
        assert!(summary_row(&md, "files").contains("**NO**: no passing drill within test interval 7d"), "{md}");
        assert!(md.contains("0 of 2 asset(s) compliant"));
    }

    #[test]
    fn broken_ledger_is_not_trusted() {
        let md = render(vec![
            AssetLedger {
                asset: "db".into(),
                entries: Err(anyhow::anyhow!("/e/db/00000002.dsse.json: chain broken (sequence 3)\nsecond line")),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
            AssetLedger {
                asset: "files".into(),
                entries: Ok(vec![]),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
        ]);
        let row = summary_row(&md, "db");
        assert!(row.contains("**BROKEN**: /e/db/00000002.dsse.json: chain broken (sequence 3) |"), "{row}");
        assert!(row.contains("**NO**: ledger broken"), "{row}");
        assert!(md.contains("NO evidence from this asset is trusted"), "{md}");
        assert!(md.contains("chain broken (sequence 3)\nsecond line\n```"), "full error shown: {md}");
        assert!(md.contains("  - `db`: **NOT MET**: ledger broken"), "{md}");
        assert!(summary_row(&md, "files").contains("**NO**: no drills recorded"));
    }

    #[test]
    fn missing_ledger_is_treated_as_broken() {
        let md = render(vec![]);
        assert!(summary_row(&md, "db").contains("**BROKEN**: no ledger verification result"), "{md}");
    }

    #[test]
    fn control_mapping_lines() {
        let md = render(vec![
            AssetLedger {
                asset: "db".into(),
                entries: Ok(ledger("db", &[(Verdict::Pass, 100)])),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
            AssetLedger {
                asset: "files".into(),
                entries: Ok(ledger("files", &[(Verdict::Pass, 5)])),
                anchored: None,
                rekor: None,
                cleanpoints: vec![],
            },
        ]);
        assert!(md.contains(
            "- **`CIS:11.5`** CIS Controls v8 11.5 (Test Data Recovery): Test backup recovery quarterly or more often \
for a sampling of in-scope assets (IG2/IG3)."
        ));
        assert!(md.contains("- **`ACME:42`** (no built-in description)"), "{md}");
        let cis = md.split("**`CIS:11.5`**").nth(1).unwrap();
        assert!(cis.contains("  - `db`: **NOT MET**: no passing drill within 90d required"), "{cis}");
        assert!(cis.contains("  - `files`: met: passing drill #1"), "{cis}");
        let dora = md.split("**`DORA:Art.11`**").nth(1).unwrap();
        assert!(dora.contains("at least yearly"));
        assert!(dora.contains("  - `db`: met: passing drill #1"), "{dora}");
        // ACME is judged against the policy test interval (7d): 100 days ago is stale.
        let acme = md.split("**`ACME:42`**").nth(1).unwrap();
        assert!(acme.contains("  - `db`: **NOT MET**: no passing drill within policy test interval 7d"), "{acme}");
    }

    #[test]
    fn known_controls_and_hipaa_caveat() {
        assert!(lookup_control("dora: art.12(2)").unwrap().requirement.starts_with("Periodic testing of backup"));
        assert_eq!(lookup_control("CIS:11.5").unwrap().cadence, Cadence::PassWithin(90));
        assert_eq!(lookup_control("DORA:Art.11(6)(a)").unwrap().cadence, Cadence::PassWithin(365));
        assert!(lookup_control("HIPAA:164.308(a)(7)").unwrap().requirement.contains("proposed rule as of Dec 2026"));
        assert!(lookup_control("NIST:CP-9(1)").unwrap().requirement.contains("media reliability"));
        assert!(lookup_control("ACME:42").is_none());
    }

    #[test]
    fn cell_escaping() {
        assert_eq!(cell("a|b\nc\r\nd"), "a\\|b<br>c<br>d");
        assert_eq!(cell("<script>"), "&lt;script&gt;");
        let mut es = ledger("db", &[(Verdict::Fail, 1)]);
        let at = es[0].statement.predicate.started_at;
        let bad = CheckResult { kind: "cmd|x\ny".into(), passed: false, detail: "d".into(), duration_ms: 1 };
        es[0].statement.predicate.drills.push(drill(Scope::Full, 1000, vec![bad], at));
        es[0].statement.predicate.failures.push("check `cmd` | exit 1\n```\nboom".into());
        let md = render(vec![AssetLedger {
            asset: "db".into(),
            entries: Ok(es),
            anchored: None,
            rekor: None,
            cleanpoints: vec![],
        }]);
        assert!(summary_row(&md, "db").contains("| team\\|a |"), "owner escaped");
        let run = md.lines().find(|l| l.starts_with("| 1 |")).unwrap();
        assert!(run.ends_with("| cmd\\|x<br>y |"), "{run}");
        assert!(run.contains("latest `abcdef01` (age 3h)"), "{run}");
        // The failure contains a ``` run, so the fence must be longer.
        assert!(md.contains("````text\n- check `cmd` | exit 1\n```\nboom\n````"), "{md}");
    }

    fn cleanpoint_statement(
        at: DateTime<Utc>,
        clean: &str,
        onset: Option<&str>,
    ) -> crate::cleanpoint::CleanPointStatement {
        use crate::cleanpoint::*;
        let snap = |id: &str, h: i64| SnapRef { id: id.to_string(), time: at - chrono::Duration::hours(h) };
        let transitions = onset
            .map(|o| {
                vec![Transition {
                    snapshot: snap(o, 2),
                    previous: snap(clean, 26),
                    files: 40,
                    added: 43,
                    modified: 0,
                    removed: 40,
                    churn: 0.0,
                    signals: vec![Signal::MassRename { extension: "locked".into(), count: 40, examples: vec![] }],
                    suspicious: true,
                    sample_error: None,
                }]
            })
            .unwrap_or_default();
        let report = Report {
            asset: "db".into(),
            examined: 5,
            baseline: Some(snap("base", 100)),
            transitions,
            onset: onset.map(|o| snap(o, 2)),
            clean_point: Some(snap(clean, 26)),
            tainted: onset.map(|o| vec![o.to_string()]).unwrap_or_default(),
            notes: vec![],
        };
        crate::attest::Statement {
            type_: crate::attest::STATEMENT_TYPE.into(),
            subject: vec![],
            predicate_type: PREDICATE_TYPE.into(),
            predicate: CleanPointPredicate {
                asset: "db".into(),
                generated_at: at,
                runner: crate::evidence::Runner { tool: "backdrill".into(), version: "x".into(), host: "h".into() },
                backend: crate::evidence::BackendInfo {
                    kind: "restic".into(),
                    version: "x".into(),
                    location: "/r".into(),
                },
                settings: Settings { limit: 30, samples: 20, threshold_bits: 7.5, ignore: vec![] },
                report,
            },
        }
    }

    #[test]
    fn incidents_clean_points_and_pinned_drills_are_reported() {
        use crate::cleanpoint::Record;
        // Scheduled pass, then a pinned drill of the clean point.
        let mut es = ledger("db", &[(Verdict::Pass, 3), (Verdict::Pass, 1)]);
        let at = es[1].statement.predicate.started_at;
        let mut d = drill(Scope::Full, 5_000, vec![], at);
        d.pick = Pick::Pinned;
        d.snapshot.id = "c1ea9000".repeat(8);
        es[1].statement.predicate.drills.push(d);
        let records = vec![
            Record {
                path: "/e/db/cleanpoint/a.dsse.json".into(),
                statement: Ok(cleanpoint_statement(days_ago(2), &"c1ea9000".repeat(8), Some(&"0bad0000".repeat(8)))),
            },
            Record {
                path: "/e/db/cleanpoint/b.dsse.json".into(),
                statement: Ok(cleanpoint_statement(days_ago(1), &"c1ea9000".repeat(8), None)),
            },
            Record {
                path: "/e/db/cleanpoint/forged.dsse.json".into(),
                statement: Err("no valid signature from a trusted key".into()),
            },
            // Outside the 90-day window: not listed.
            Record {
                path: "/e/db/cleanpoint/old.dsse.json".into(),
                statement: Ok(cleanpoint_statement(days_ago(200), "old", Some("older"))),
            },
        ];
        let md = render(vec![AssetLedger {
            asset: "db".into(),
            entries: Ok(es),
            anchored: None,
            rekor: None,
            cleanpoints: records,
        }]);
        let incidents = &md[md.find("## Incidents and clean points").unwrap()..md.find("## Control mapping").unwrap()];
        assert!(incidents.contains("| db |"), "{incidents}");
        assert!(incidents.contains("`0bad0000` ("), "onset listed: {incidents}");
        assert!(incidents.contains("`c1ea9000` ("), "clean point listed: {incidents}");
        assert!(incidents.contains("PASS (run #2"), "clean point drill linked: {incidents}");
        assert!(incidents.contains("1 clean-point record(s) FAILED verification"), "{incidents}");
        assert!(!incidents.contains("older"), "{incidents}");
        let asset = &md[md.find("#### Clean-point analyses and pinned drills").unwrap()..];
        assert!(asset.contains("**suspicious**") && asset.contains("no suspicious change"), "{asset}");
        assert!(asset.contains("40 file(s) renamed to *.locked"), "{asset}");
        assert!(asset.contains("1 pinned drill(s)"), "{asset}");
        assert!(asset.contains("forged.dsse.json") && asset.contains("FAILED verification"), "{asset}");
        assert!(md.contains("| pinned `"), "pinned pick shown in runs: {md}");
        // Pinned drills never change compliance.
        assert!(summary_row(&md, "db").contains("| yes |"), "{md}");

        // No analyses at all: one plain sentence, no asset subsection.
        let md = render(vec![AssetLedger {
            asset: "db".into(),
            entries: Ok(ledger("db", &[(Verdict::Pass, 1)])),
            anchored: None,
            rekor: None,
            cleanpoints: vec![],
        }]);
        assert!(md.contains("No clean-point analyses were recorded in this window."), "{md}");
        assert!(!md.contains("#### Clean-point analyses"));
    }

    #[test]
    fn partial_drills_do_not_prove_rto() {
        let mut es = ledger("db", &[(Verdict::Pass, 3), (Verdict::Pass, 1)]);
        let at = es[0].statement.predicate.started_at;
        es[0].statement.predicate.drills.push(drill(Scope::Full, 40 * 60_000, vec![], at));
        let at = es[1].statement.predicate.started_at;
        es[1].statement.predicate.drills.push(drill(Scope::Partial, 5_000, vec![], at));
        let md = render(vec![AssetLedger {
            asset: "db".into(),
            entries: Ok(es),
            anchored: None,
            rekor: None,
            cleanpoints: vec![],
        }]);
        assert!(summary_row(&md, "db").contains("40m vs RTO 30m: **MISSED**"), "{md}");
        assert!(md.contains("1 drill(s) in this window were partial"), "{md}");
        assert!(md.contains("do not demonstrate the RTO"));
        assert!(md.contains("| partial (1 path(s)) |"), "{md}");

        let mut es = ledger("db", &[(Verdict::Pass, 1)]);
        let at = es[0].statement.predicate.started_at;
        es[0].statement.predicate.drills.push(drill(Scope::Partial, 5_000, vec![], at));
        let md = render(vec![AssetLedger {
            asset: "db".into(),
            entries: Ok(es),
            anchored: None,
            rekor: None,
            cleanpoints: vec![],
        }]);
        assert!(summary_row(&md, "db").contains("no full restore in window"), "{md}");
    }

    #[test]
    fn window_excludes_old_runs() {
        let md = render(vec![AssetLedger {
            asset: "db".into(),
            entries: Ok(ledger("db", &[(Verdict::Fail, 60), (Verdict::Pass, 1)])),
            anchored: None,
            rekor: None,
            cleanpoints: vec![],
        }]);
        assert!(summary_row(&md, "db").contains("| 1 | 1/1 (100%) |"), "{md}");
        assert!(md.contains("1 other run(s) fall outside the window"));
        if std::env::var_os("BACKDRILL_PRINT_REPORT").is_some() {
            println!("{md}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(fmt_secs(7 * DAY), "7d");
        assert_eq!(fmt_secs(26 * 3600), "26h");
        assert_eq!(fmt_secs(3 * DAY + 3600), "3d 1h");
        assert_eq!(fmt_secs(90), "1m 30s");
        assert_eq!(fmt_ms(1500), "1.5s");
        assert_eq!(fmt_age(-60), "1m in the future");
    }
}
