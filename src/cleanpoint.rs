//! Clean-point detection: find the newest snapshot taken before a
//! ransomware-like change, so a recovery starts from data that was not
//! already encrypted.
//!
//! Consecutive snapshots of one series are compared using the engine's file
//! listings (no data is read). A few changed files are then restored from
//! both sides, to see whether readable content turned into random-looking
//! bytes. The signals:
//!
//! * strong: the same ransom-note file name dropped in several directories;
//!   many files renamed to one new extension; sampled files that turned
//!   high-entropy;
//! * weak: a churn spike against the series' own baseline; a mass deletion.
//!
//! A snapshot is suspicious with one strong or two weak signals. The onset is
//! the earliest suspicious snapshot; the clean point is the one just before
//! it, and everything from the onset on is tainted. This is a heuristic: it
//! narrows the search, and a human decides.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::attest::{self, Statement, Subject};
use crate::backend::{Backend, FileMeta, Snapshot};
use crate::checks::entropy;
use crate::evidence::{BackendInfo, Runner};

/// in-toto predicate type of a signed clean-point report.
pub const PREDICATE_TYPE: &str = "https://whitecapsec.com/attestations/clean-point/v1";

/// Earlier names of the same predicate, still accepted when verifying.
pub const LEGACY_PREDICATE_TYPES: &[&str] =
    &["https://github.com/rootbid/fix-bt/blob/main/docs/predicate-clean-point-v1.md"];

/// Whether `t` names the clean-point predicate, current or legacy.
pub fn is_clean_point_type(t: &str) -> bool {
    t == PREDICATE_TYPE || LEGACY_PREDICATE_TYPES.contains(&t)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub limit: usize,
    pub samples: usize,
    pub threshold_bits: f64,
    #[serde(default)]
    pub ignore: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanPointPredicate {
    pub asset: String,
    pub generated_at: DateTime<Utc>,
    pub runner: Runner,
    pub backend: BackendInfo,
    pub settings: Settings,
    pub report: Report,
}

pub type CleanPointStatement = Statement<CleanPointPredicate>;

pub struct Options {
    /// Examine at most this many of the newest snapshots.
    pub limit: usize,
    /// Changed files to restore and measure per snapshot pair (0: none).
    pub samples: usize,
    /// Bits per byte at or above which content counts as encrypted.
    pub threshold_bits: f64,
    /// Timeout for each sample restore.
    pub timeout: Duration,
    /// Where sample restores go (a private temporary directory inside).
    pub scratch: PathBuf,
    /// Path globs left out of the comparison (see [`glob_match`]).
    pub ignore: Vec<String>,
}

/// Match an absolute path against a glob: `**` spans any number of path
/// components (including none), `*` any run of characters within one
/// component, `?` one character; everything else is literal.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    fn segment(p: &[char], s: &[char]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some('*'), _) => segment(&p[1..], s) || (!s.is_empty() && segment(p, &s[1..])),
            (Some('?'), Some(_)) => segment(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => segment(&p[1..], &s[1..]),
            _ => false,
        }
    }
    fn parts(p: &[&str], s: &[&str]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(&"**"), _) => parts(&p[1..], s) || (!s.is_empty() && parts(p, &s[1..])),
            (Some(a), Some(b)) => {
                let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
                segment(&a, &b) && parts(&p[1..], &s[1..])
            }
            _ => false,
        }
    }
    let p: Vec<&str> = pattern.trim_start_matches('/').split('/').collect();
    let s: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    parts(&p, &s)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapRef {
    pub id: String,
    pub time: DateTime<Utc>,
}

impl SnapRef {
    fn of(s: &Snapshot) -> Self {
        Self { id: s.id.clone(), time: s.time }
    }
    fn short(&self) -> &str {
        &self.id[..self.id.len().min(12)]
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Signal {
    /// Newly added files whose name looks like a ransom note.
    RansomNote { name: String, copies: usize, examples: Vec<String> },
    /// Many files renamed to (or replaced by files with) one new extension.
    MassRename { extension: String, count: usize, examples: Vec<String> },
    /// Of `sampled` changed files that were low-entropy before, `high` are
    /// now at or above the threshold.
    TurnedHighEntropy { sampled: usize, high: usize, examples: Vec<String> },
    /// Share of files rewritten in place, against the series' median.
    ChurnSpike { churn: f64, baseline: f64 },
    /// Files removed without a matching rename.
    MassDeletion { removed: usize, of: usize },
}

impl Signal {
    pub fn strong(&self) -> bool {
        match self {
            Signal::RansomNote { copies, .. } => *copies >= 2,
            Signal::MassRename { .. } => true,
            Signal::TurnedHighEntropy { sampled, high, .. } => *sampled >= 3 && high * 2 >= *sampled,
            Signal::ChurnSpike { .. } | Signal::MassDeletion { .. } => false,
        }
    }

    pub fn describe(&self) -> String {
        let ex = |e: &[String]| if e.is_empty() { String::new() } else { format!(" (e.g. {})", e.join(", ")) };
        match self {
            Signal::RansomNote { name, copies, examples } => {
                format!("ransom-note-like file {name:?} added in {copies} place(s){}", ex(examples))
            }
            Signal::MassRename { extension, count, examples } => {
                format!("{count} file(s) renamed to *.{extension}{}", ex(examples))
            }
            Signal::TurnedHighEntropy { sampled, high, examples } => {
                format!("{high}/{sampled} sampled changed files turned high-entropy{}", ex(examples))
            }
            Signal::ChurnSpike { churn, baseline } => {
                format!("{:.0}% of files rewritten (usual {:.0}%)", churn * 100.0, baseline * 100.0)
            }
            Signal::MassDeletion { removed, of } => format!("{removed} of {of} files deleted"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transition {
    pub snapshot: SnapRef,
    pub previous: SnapRef,
    /// Regular files in the previous snapshot.
    pub files: usize,
    pub added: usize,
    pub modified: usize,
    pub removed: usize,
    /// modified / files: the share rewritten in place. Removals are judged
    /// separately, so one event does not count twice.
    pub churn: f64,
    pub signals: Vec<Signal>,
    pub suspicious: bool,
    /// Why the content sample could not be taken, if it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub asset: String,
    /// Snapshots examined, oldest first: the baseline plus one per transition.
    pub examined: usize,
    /// The oldest examined snapshot. Nothing before it was looked at, so it
    /// is never judged itself.
    pub baseline: Option<SnapRef>,
    pub transitions: Vec<Transition>,
    /// The earliest suspicious snapshot.
    pub onset: Option<SnapRef>,
    /// The newest snapshot before the onset (the newest examined snapshot
    /// when nothing is suspicious).
    pub clean_point: Option<SnapRef>,
    /// IDs of the onset and every later examined snapshot.
    pub tainted: Vec<String>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn suspicious(&self) -> bool {
        self.onset.is_some()
    }
}

/// Measures content entropy of files in two snapshots. The real one restores
/// the files; tests use a fake.
pub trait Sampler {
    /// For each `(previous path, current path)` pair, the entropy of the
    /// previous version in `prev` and of the current one in `cur` (`None`
    /// when a file is missing or too small to judge).
    fn sample(
        &mut self,
        prev: &Snapshot,
        cur: &Snapshot,
        pairs: &[(String, String)],
    ) -> Result<Vec<(Option<f64>, Option<f64>)>>;
}

/// Restores the sampled files with the backend into private scratch dirs.
pub struct RestoreSampler<'a> {
    pub backend: &'a dyn Backend,
    pub scratch: &'a Path,
    pub timeout: Duration,
}

impl RestoreSampler<'_> {
    fn measure(&self, snap: &Snapshot, paths: &[String]) -> Result<Vec<Option<f64>>> {
        let dir = crate::drill::private_tempdir(self.scratch)?;
        let res = (|| {
            self.backend.restore_files(snap, dir.path(), paths, self.timeout)?;
            Ok(paths
                .iter()
                .map(|p| {
                    // Listed paths come from the repository: never let one
                    // point outside the scratch dir.
                    if p.split('/').any(|c| c == "..") {
                        return None;
                    }
                    let f = dir.path().join(p.trim_start_matches('/'));
                    // A path that came back as something other than a regular
                    // file (or not at all) is not judged.
                    match std::fs::symlink_metadata(&f) {
                        Ok(m) if m.is_file() => entropy::file_entropy(&f).ok().flatten(),
                        _ => None,
                    }
                })
                .collect())
        })();
        crate::drill::cleanup(dir);
        res
    }
}

impl Sampler for RestoreSampler<'_> {
    fn sample(
        &mut self,
        prev: &Snapshot,
        cur: &Snapshot,
        pairs: &[(String, String)],
    ) -> Result<Vec<(Option<f64>, Option<f64>)>> {
        let olds: Vec<String> = pairs.iter().map(|(o, _)| o.clone()).collect();
        let news: Vec<String> = pairs.iter().map(|(_, n)| n.clone()).collect();
        let before = self.measure(prev, &olds)?;
        let after = self.measure(cur, &news)?;
        Ok(before.into_iter().zip(after).collect())
    }
}

/// Snapshots that belong together: same host and same backed-up paths.
fn series_key(s: &Snapshot) -> (Option<String>, Vec<String>) {
    let mut p = s.paths.clone();
    p.sort();
    (s.hostname.clone(), p)
}

/// The series of the newest snapshot, oldest first, at most `limit` long.
/// Comparing snapshots of different sources would read as mass changes.
fn pick_series(mut snaps: Vec<Snapshot>, limit: usize, notes: &mut Vec<String>) -> Vec<Snapshot> {
    // Stable: snapshots with equal times (borg prints whole seconds) keep
    // the engine's listing order, which is creation order.
    snaps.sort_by_key(|s| s.time);
    let Some(newest) = snaps.last() else { return snaps };
    let key = series_key(newest);
    let total = snaps.len();
    snaps.retain(|s| series_key(s) == key);
    if snaps.len() < total {
        notes.push(format!(
            "{} snapshot(s) of other hosts or paths were skipped; only the series of the newest snapshot \
             (host {}, paths {}) is compared. Narrow the source filters to pick another.",
            total - snaps.len(),
            key.0.as_deref().unwrap_or("-"),
            if key.1.is_empty() { "-".to_string() } else { key.1.join(", ") }
        ));
    }
    let skip = snaps.len().saturating_sub(limit.max(2));
    snaps.drain(..skip);
    snaps
}

pub fn run(asset: &str, backend: &dyn Backend, opts: &Options) -> Result<Report> {
    let mut notes = Vec::new();
    let snaps = pick_series(backend.snapshots()?, opts.limit, &mut notes);
    let mut sampler = RestoreSampler { backend, scratch: &opts.scratch, timeout: opts.timeout };
    let ignore = &opts.ignore;
    let list = |s: &Snapshot| {
        let mut files = backend.list_files(s)?;
        files.retain(|f| !ignore.iter().any(|g| glob_match(g, &f.path)));
        Ok(files)
    };
    analyze(asset, &snaps, list, &mut sampler, opts, notes)
}

/// Diff of two listings, by path.
struct Diff<'a> {
    added: Vec<&'a FileMeta>,
    modified: Vec<(&'a FileMeta, &'a FileMeta)>,
    removed: Vec<&'a FileMeta>,
}

fn diff<'a>(prev: &'a [FileMeta], cur: &'a [FileMeta]) -> Diff<'a> {
    let before: HashMap<&str, &FileMeta> = prev.iter().map(|f| (f.path.as_str(), f)).collect();
    let after: HashSet<&str> = cur.iter().map(|f| f.path.as_str()).collect();
    let mut d = Diff { added: vec![], modified: vec![], removed: vec![] };
    for f in cur {
        match before.get(f.path.as_str()) {
            None => d.added.push(f),
            Some(old) => {
                let changed = match (&old.content, &f.content) {
                    (Some(a), Some(b)) => a != b,
                    _ => old.size != f.size || old.mtime != f.mtime,
                };
                if changed {
                    d.modified.push((old, f));
                }
            }
        }
    }
    d.removed = prev.iter().filter(|f| !after.contains(f.path.as_str())).collect();
    d
}

fn split_ext(path: &str) -> Option<(&str, String)> {
    let slash = path.rfind('/').map_or(0, |i| i + 1);
    let dot = path.rfind('.').filter(|&d| d > slash)?;
    let ext = &path[dot + 1..];
    (!ext.is_empty() && !ext.contains(char::is_whitespace)).then(|| (&path[..dot], ext.to_ascii_lowercase()))
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Names ransomware typically gives its notes (lower-case substrings), and
/// the extensions a note has.
const NOTE_WORDS: &[&str] = &[
    "decrypt",
    "ransom",
    "recover",
    "restore_files",
    "restore-files",
    "restore_my",
    "restore-my",
    "files_encrypted",
    "files-encrypted",
    "encrypted_files",
    "your_files",
    "your-files",
    "unlock_files",
    "readme_now",
    "!!!",
];
const NOTE_EXTS: &[&str] = &["txt", "html", "htm", "hta", "rtf", "url"];

fn looks_like_note(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let ext_ok = match n.rsplit_once('.') {
        Some((_, e)) => NOTE_EXTS.contains(&e),
        None => true,
    };
    ext_ok && (n == "_readme.txt" || NOTE_WORDS.iter().any(|w| n.contains(w)))
}

fn examples<'a>(it: impl Iterator<Item = &'a str>) -> Vec<String> {
    it.take(3).map(String::from).collect()
}

/// Signals visible in the listings alone, plus the direct renames found
/// (old path, new path), which the content sample also looks at.
fn listing_signals(prev: &[FileMeta], d: &Diff) -> (Vec<Signal>, Vec<(String, String)>) {
    let mut signals = Vec::new();
    let threshold = 3usize.max(prev.len().div_ceil(10));

    // Ransom notes: one name, newly dropped in several places.
    let mut notes: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for f in &d.added {
        let name = file_name(&f.path);
        if looks_like_note(name) {
            notes.entry(name.to_string()).or_default().push(&f.path);
        }
    }
    if let Some((name, paths)) = notes.into_iter().max_by_key(|(_, p)| p.len()) {
        signals.push(Signal::RansomNote { name, copies: paths.len(), examples: examples(paths.iter().copied()) });
    }

    // Renames: `x.doc` removed and `x.doc.locked` added.
    let removed: HashSet<&str> = d.removed.iter().map(|f| f.path.as_str()).collect();
    let mut direct: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
    for f in &d.added {
        if let Some((stem, ext)) = split_ext(&f.path) {
            if removed.contains(stem) {
                direct.entry(ext).or_default().push((stem, &f.path));
            }
        }
    }
    let renames: Vec<(String, String)> =
        direct.values().flatten().map(|(o, n)| (o.to_string(), n.to_string())).collect();
    let renamed_away: HashSet<&str> = direct.values().flatten().map(|(o, _)| *o).collect();
    let best = direct.iter().max_by_key(|(_, v)| v.len());
    if let Some((ext, v)) = best.filter(|(_, v)| v.len() >= threshold) {
        signals.push(Signal::MassRename {
            extension: ext.clone(),
            count: v.len(),
            examples: examples(v.iter().map(|(_, n)| *n)),
        });
    } else if d.removed.len() >= threshold {
        // Files replaced by new names with an extension the snapshot never
        // had (`<random>.crypt`), alongside removals.
        let known: HashSet<String> = prev.iter().filter_map(|f| split_ext(&f.path).map(|(_, e)| e)).collect();
        let mut novel: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for f in &d.added {
            if let Some((_, ext)) = split_ext(&f.path).filter(|(_, e)| !known.contains(e)) {
                novel.entry(ext).or_default().push(&f.path);
            }
        }
        if let Some((ext, v)) = novel.into_iter().max_by_key(|(_, v)| v.len()).filter(|(_, v)| v.len() >= threshold) {
            signals.push(Signal::MassRename { extension: ext, count: v.len(), examples: examples(v.iter().copied()) });
        }
    }

    let deleted = d.removed.iter().filter(|f| !renamed_away.contains(f.path.as_str())).count();
    if deleted >= 10usize.max(prev.len().div_ceil(2)) {
        signals.push(Signal::MassDeletion { removed: deleted, of: prev.len() });
    }
    (signals, renames)
}

/// Up to `n` (previous, current) path pairs worth measuring, spread evenly
/// over the sorted candidates so repeated runs pick the same files.
fn sample_pairs(d: &Diff, renames: &[(String, String)], prev: &[FileMeta], n: usize) -> Vec<(String, String)> {
    if n == 0 {
        return vec![];
    }
    let min = entropy::MIN_BYTES as u64;
    let size_of: HashMap<&str, u64> = prev.iter().map(|f| (f.path.as_str(), f.size)).collect();
    let added_size: HashMap<&str, u64> = d.added.iter().map(|f| (f.path.as_str(), f.size)).collect();
    let mut cands: Vec<(String, String)> = d
        .modified
        .iter()
        .filter(|(o, f)| o.size >= min && f.size >= min)
        .map(|(o, f)| (o.path.clone(), f.path.clone()))
        .chain(
            renames
                .iter()
                .filter(|(o, n)| {
                    size_of.get(o.as_str()).is_some_and(|s| *s >= min)
                        && added_size.get(n.as_str()).is_some_and(|s| *s >= min)
                })
                .cloned(),
        )
        .filter(|(o, _)| !entropy::compressed_by_design(o))
        .collect();
    cands.sort();
    let step = (cands.len() as f64 / n as f64).max(1.0);
    let mut out = Vec::new();
    let mut i = 0.0;
    while (i as usize) < cands.len() && out.len() < n {
        out.push(cands[i as usize].clone());
        i += step;
    }
    out
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let m = v.len() / 2;
    if v.len().is_multiple_of(2) {
        (v[m - 1] + v[m]) / 2.0
    } else {
        v[m]
    }
}

pub fn analyze(
    asset: &str,
    snaps: &[Snapshot],
    mut list: impl FnMut(&Snapshot) -> Result<Vec<FileMeta>>,
    sampler: &mut dyn Sampler,
    opts: &Options,
    mut notes: Vec<String>,
) -> Result<Report> {
    let mut report = Report {
        asset: asset.to_string(),
        examined: snaps.len(),
        baseline: snaps.first().map(SnapRef::of),
        transitions: vec![],
        onset: None,
        clean_point: None,
        tainted: vec![],
        notes: vec![],
    };
    if snaps.len() < 2 {
        notes.push("at least two snapshots are needed to compare".into());
        report.clean_point = None;
        report.notes = notes;
        return Ok(report);
    }
    let n = snaps.len();
    eprintln!("cleanpoint {asset}: listing snapshot 1/{n}");
    let mut prev_files = list(&snaps[0])?;
    for (i, pair) in snaps.windows(2).enumerate() {
        let (prev, cur) = (&pair[0], &pair[1]);
        eprintln!("cleanpoint {asset}: listing snapshot {}/{n}", i + 2);
        let cur_files = list(cur)?;
        let d = diff(&prev_files, &cur_files);
        let files = prev_files.len();
        let churn = if files == 0 { 0.0 } else { d.modified.len() as f64 / files as f64 };
        let (mut signals, renames) = listing_signals(&prev_files, &d);

        // The series' usual churn, from earlier transitions that looked clean.
        let calm: Vec<f64> = report.transitions.iter().filter(|t| !t.suspicious).map(|t| t.churn).collect();
        if calm.len() >= 3 {
            let baseline = median(calm);
            if churn >= 0.5 && churn >= 3.0 * baseline + 0.1 {
                signals.push(Signal::ChurnSpike { churn, baseline });
            }
        }

        let mut sample_error = None;
        let pairs = sample_pairs(&d, &renames, &prev_files, opts.samples);
        if !pairs.is_empty() {
            match sampler.sample(prev, cur, &pairs) {
                Ok(measured) => {
                    let mut sampled = 0;
                    let mut high = Vec::new();
                    for ((_, path), m) in pairs.iter().zip(measured) {
                        if let (Some(before), Some(after)) = m {
                            if before < opts.threshold_bits {
                                sampled += 1;
                                if after >= opts.threshold_bits {
                                    high.push(path.as_str());
                                }
                            }
                        }
                    }
                    if !high.is_empty() {
                        signals.push(Signal::TurnedHighEntropy {
                            sampled,
                            high: high.len(),
                            examples: examples(high.iter().copied()),
                        });
                    }
                }
                Err(e) => sample_error = Some(format!("{e:#}")),
            }
        }

        let strong = signals.iter().filter(|s| s.strong()).count();
        let suspicious = strong >= 1 || signals.len() - strong >= 2;
        report.transitions.push(Transition {
            snapshot: SnapRef::of(cur),
            previous: SnapRef::of(prev),
            files,
            added: d.added.len(),
            modified: d.modified.len(),
            removed: d.removed.len(),
            churn,
            signals,
            suspicious,
            sample_error,
        });
        prev_files = cur_files;
    }

    match report.transitions.iter().position(|t| t.suspicious) {
        Some(i) => {
            let t = &report.transitions[i];
            report.onset = Some(t.snapshot.clone());
            report.clean_point = Some(t.previous.clone());
            report.tainted = report.transitions[i..].iter().map(|t| t.snapshot.id.clone()).collect();
            if i == 0 {
                notes.push(
                    "the clean point is the oldest snapshot examined, which was not itself compared with an \
                     earlier one; raise --limit to look further back"
                        .into(),
                );
            }
            if report.transitions[i + 1..].iter().all(|t| !t.suspicious) && i + 1 < report.transitions.len() {
                notes.push(
                    "later snapshots look calm, but they were taken after the onset and can still hold \
                     encrypted files"
                        .into(),
                );
            }
        }
        None => report.clean_point = snaps.last().map(SnapRef::of),
    }
    if report.transitions.iter().any(|t| t.sample_error.is_some()) {
        notes.push("some content samples could not be restored; those snapshots were judged on listings only".into());
    }
    report.notes = notes;
    Ok(report)
}

/// Human-readable report.
pub fn render_text(r: &Report) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let fmt_t = |t: &DateTime<Utc>| t.format("%Y-%m-%d %H:%M").to_string();
    let _ = writeln!(s, "asset {}: {} snapshot(s) examined", r.asset, r.examined);
    if let Some(b) = &r.baseline {
        let _ = writeln!(s, "  {}  {}  baseline", fmt_t(&b.time), b.short());
    }
    for t in &r.transitions {
        let verdict = if t.suspicious {
            "SUSPICIOUS"
        } else if t.signals.is_empty() {
            "clean"
        } else {
            "noted"
        };
        let _ = writeln!(
            s,
            "  {}  {}  +{} ~{} -{} of {}  {verdict}",
            fmt_t(&t.snapshot.time),
            t.snapshot.short(),
            t.added,
            t.modified,
            t.removed,
            t.files
        );
        for sig in &t.signals {
            let _ = writeln!(s, "      {} {}", if sig.strong() { "!" } else { "?" }, sig.describe());
        }
        if let Some(e) = &t.sample_error {
            let _ = writeln!(s, "      sample not taken: {e}");
        }
    }
    match (&r.onset, &r.clean_point) {
        (Some(o), Some(c)) => {
            let _ = writeln!(s, "onset:       {} ({})", o.id, fmt_t(&o.time));
            let _ = writeln!(s, "clean point: {} ({})", c.id, fmt_t(&c.time));
            let _ = writeln!(s, "tainted:     {} snapshot(s) from the onset on", r.tainted.len());
        }
        (None, Some(c)) => {
            let _ =
                writeln!(s, "no suspicious change; newest snapshot {} ({}) is the clean point", c.id, fmt_t(&c.time));
        }
        _ => {}
    }
    for n in &r.notes {
        let _ = writeln!(s, "note: {n}");
    }
    s
}

/// The signed form of a report. Subjects are the clean point and the onset
/// snapshots (the predicate says which is which); with neither, the asset.
pub fn statement(r: &Report, backend: &dyn Backend, opts: &Options) -> CleanPointStatement {
    let location = backend.location();
    let mut subject: Vec<Subject> = [&r.clean_point, &r.onset]
        .into_iter()
        .flatten()
        .map(|s| Subject {
            name: format!("{}:{}#{}", backend.kind(), location, s.id),
            digest: BTreeMap::from([(backend.id_digest().to_string(), s.id.clone())]),
        })
        .collect();
    if subject.is_empty() {
        use sha2::{Digest, Sha256};
        subject.push(Subject {
            name: format!("backdrill-asset:{}", r.asset),
            digest: BTreeMap::from([("sha256".to_string(), hex::encode(Sha256::digest(r.asset.as_bytes())))]),
        });
    }
    Statement {
        type_: attest::STATEMENT_TYPE.into(),
        subject,
        predicate_type: PREDICATE_TYPE.into(),
        predicate: CleanPointPredicate {
            asset: r.asset.clone(),
            generated_at: Utc::now(),
            runner: Runner {
                tool: "backdrill".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                host: crate::drill::hostname(),
            },
            backend: BackendInfo {
                kind: backend.kind().into(),
                version: backend.version().unwrap_or_else(|_| "unknown".into()),
                location,
            },
            settings: Settings {
                limit: opts.limit,
                samples: opts.samples,
                threshold_bits: opts.threshold_bits,
                ignore: opts.ignore.clone(),
            },
            report: r.clone(),
        },
    }
}

/// Sign `st` and write the DSSE envelope to a new file at `path`.
pub fn write_signed(path: &Path, st: &CleanPointStatement, sk: &ed25519_dalek::SigningKey) -> Result<()> {
    use std::io::Write;
    let env = attest::sign(&serde_json::to_vec(st)?, sk);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(&serde_json::to_vec_pretty(&env)?)?;
    f.write_all(b"\n")?;
    Ok(())
}

/// Signed clean-point reports kept with the evidence live in
/// `<evidence>/<asset>/cleanpoint/`. Ledger verification ignores that
/// subdirectory; `report` reads it.
pub const RECORD_DIR: &str = "cleanpoint";

/// A clean-point report found with the evidence: verified, or why not.
#[derive(Debug, Clone)]
pub struct Record {
    pub path: PathBuf,
    pub statement: std::result::Result<CleanPointStatement, String>,
}

fn record_dir(evidence: &Path, asset: &str) -> Result<PathBuf> {
    ensure_safe(asset)?;
    Ok(evidence.join(asset).join(RECORD_DIR))
}

fn ensure_safe(asset: &str) -> Result<()> {
    if !crate::policy::is_safe_name(asset) {
        bail!("unsafe asset name {asset:?}");
    }
    Ok(())
}

/// Sign `st` and keep it with the asset's evidence; returns the new file.
pub fn record(evidence: &Path, st: &CleanPointStatement, sk: &ed25519_dalek::SigningKey) -> Result<PathBuf> {
    use rand::RngCore;
    let dir = record_dir(evidence, &st.predicate.asset)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = format!(
        "{}-{:08x}.dsse.json",
        st.predicate.generated_at.format("%Y%m%dT%H%M%SZ"),
        rand::rngs::OsRng.next_u32()
    );
    let path = dir.join(name);
    write_signed(&path, st, sk)?;
    Ok(path)
}

/// Every clean-point report kept for `asset`, oldest first, each verified
/// against `keys`. A file that fails is returned with the reason, never
/// dropped: a forged or damaged record must show up in the report.
pub fn load_records(evidence: &Path, asset: &str, keys: &[ed25519_dalek::VerifyingKey]) -> Result<Vec<Record>> {
    let dir = record_dir(evidence, asset)?;
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with(".dsse.json"))
        .collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .map(|path| {
            let statement = crate::evidence::read_envelope(&path)
                .and_then(|env| attest::verify(&env, keys))
                .and_then(|payload| parse_statement(&payload))
                .and_then(|st| {
                    if st.predicate.asset != asset {
                        bail!("report is for asset {:?}, filed under {asset:?}", st.predicate.asset);
                    }
                    Ok(st)
                })
                .map_err(|e| format!("{e:#}"));
            Record { path, statement }
        })
        .collect())
}

/// Check a decoded, signature-verified payload is a clean-point statement.
pub fn parse_statement(payload: &[u8]) -> Result<CleanPointStatement> {
    let st: CleanPointStatement = serde_json::from_slice(payload).context("parsing clean-point statement")?;
    if st.type_ != attest::STATEMENT_TYPE {
        bail!("unexpected statement _type {:?}", st.type_);
    }
    if !is_clean_point_type(&st.predicate_type) {
        bail!("unexpected predicateType {:?}", st.predicate_type);
    }
    if st.subject.is_empty() {
        bail!("statement has no subject");
    }
    if st.predicate.asset != st.predicate.report.asset {
        bail!("predicate asset {:?} differs from its report's", st.predicate.asset);
    }
    Ok(st)
}

/// Prometheus textfile metrics for one asset's clean-point check. `r` is
/// `None` when the analysis failed. File name: `backdrill-cleanpoint-<asset>.prom`
/// (the hyphen keeps it apart from a run's `backdrill_<asset>.prom`).
pub fn metrics(asset: &str, r: Option<&Report>, now: DateTime<Utc>) -> String {
    use std::fmt::Write;
    let l = format!("asset=\"{}\"", crate::metrics::escape(asset));
    let mut s = String::new();
    let mut g = |name: &str, help: &str, v: String| {
        let _ = writeln!(s, "# HELP backdrill_cleanpoint_{name} {help}");
        let _ = writeln!(s, "# TYPE backdrill_cleanpoint_{name} gauge");
        let _ = writeln!(s, "backdrill_cleanpoint_{name}{{{l}}} {v}");
    };
    g("last_run_timestamp_seconds", "When the clean-point check last ran.", now.timestamp().to_string());
    g("success", "1 if the clean-point analysis ran, 0 if it failed.", u8::from(r.is_some()).to_string());
    if let Some(r) = r {
        g("suspicious", "1 if a ransomware-like change was found.", u8::from(r.suspicious()).to_string());
        g("snapshots_examined", "Snapshots compared.", r.examined.to_string());
        if let Some(o) = &r.onset {
            g("onset_timestamp_seconds", "Time of the earliest suspicious snapshot.", o.time.timestamp().to_string());
        }
        if let Some(c) = &r.clean_point {
            g("clean_point_timestamp_seconds", "Time of the clean-point snapshot.", c.time.timestamp().to_string());
        }
    }
    s
}

pub fn metrics_file_name(asset: &str) -> String {
    format!("backdrill-cleanpoint-{asset}.prom")
}

const ALERT_STATE: &str = ".alerted-onset";

/// Run the alert command for a new onset. Returns `Ok(false)` when this
/// onset was already alerted. Clears the state when nothing is suspicious,
/// so a later attack alerts again.
pub fn alert(
    cfg: &crate::policy::CleanpointGlobal,
    evidence: &Path,
    r: &Report,
    record: Option<&Path>,
    scratch: &Path,
) -> Result<bool> {
    let state = record_dir(evidence, &r.asset)?.join(ALERT_STATE);
    let Some(onset) = &r.onset else {
        let _ = std::fs::remove_file(&state);
        return Ok(false);
    };
    let Some(cmd) = &cfg.alert_command else { return Ok(false) };
    if std::fs::read_to_string(&state).is_ok_and(|s| s.trim() == onset.id) {
        return Ok(false);
    }
    let dir = crate::drill::private_tempdir(scratch)?;
    let report_file = dir.path().join("cleanpoint.txt");
    std::fs::write(&report_file, render_text(r))?;
    let mut c = std::process::Command::new("sh");
    c.arg("-c")
        .arg(cmd)
        .env("BACKDRILL_ASSET", &r.asset)
        .env("BACKDRILL_ONSET", &onset.id)
        .env("BACKDRILL_ONSET_TIME", onset.time.to_rfc3339())
        .env("BACKDRILL_REPORT_FILE", &report_file);
    if let Some(cp) = &r.clean_point {
        c.env("BACKDRILL_CLEAN_POINT", &cp.id).env("BACKDRILL_CLEAN_POINT_TIME", cp.time.to_rfc3339());
    }
    if let Some(p) = record {
        c.env("BACKDRILL_RECORD", p);
    }
    let res = crate::exec::run_ok(&mut c, Some(cfg.alert_timeout.unwrap_or(Duration::from_secs(60))));
    crate::drill::cleanup(dir);
    res.context("alert command failed")?;
    std::fs::create_dir_all(state.parent().expect("record dir"))?;
    std::fs::write(&state, format!("{}\n", onset.id))?;
    Ok(true)
}

/// Fail early on options that cannot work.
pub fn check_options(opts: &Options) -> Result<()> {
    if opts.limit < 2 {
        bail!("--limit must be at least 2");
    }
    if !(0.0..=8.0).contains(&opts.threshold_bits) {
        bail!("--threshold-bits must be between 0 and 8");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(i: u32) -> Snapshot {
        Snapshot {
            id: format!("{i:064x}"),
            time: DateTime::from_timestamp(1_800_000_000 + i as i64 * 86400, 0).unwrap(),
            hostname: Some("h".into()),
            paths: vec!["/d".into()],
            tags: vec![],
        }
    }

    fn file(path: &str, size: u64, mtime: &str) -> FileMeta {
        FileMeta { path: path.into(), size, mtime: mtime.into(), content: None }
    }

    /// 40 documents; `day` changes a few of them, like ordinary use.
    fn normal(day: u32) -> Vec<FileMeta> {
        (0..40)
            .map(|i| {
                let touched = i % 10 == day % 10;
                file(
                    &format!("/d/dir{}/doc{i}.txt", i % 4),
                    4096 + if touched { day as u64 } else { 0 },
                    if touched { "new" } else { "old" },
                )
            })
            .collect()
    }

    /// Every document renamed to `.locked`, one note per directory.
    fn encrypted() -> Vec<FileMeta> {
        let mut v: Vec<FileMeta> =
            normal(0).into_iter().map(|f| file(&format!("{}.locked", f.path), f.size + 16, "enc")).collect();
        for d in 0..4 {
            v.push(file(&format!("/d/dir{d}/HOW_TO_DECRYPT.txt"), 900, "enc"));
        }
        v
    }

    /// Entropy by file name: `.locked` files are random, others are text.
    struct ByName(usize);
    impl Sampler for ByName {
        fn sample(
            &mut self,
            _: &Snapshot,
            _: &Snapshot,
            pairs: &[(String, String)],
        ) -> Result<Vec<(Option<f64>, Option<f64>)>> {
            self.0 += 1;
            Ok(pairs.iter().map(|(_, n)| (Some(4.5), Some(if n.ends_with(".locked") { 7.99 } else { 4.6 }))).collect())
        }
    }

    fn opts() -> Options {
        Options {
            limit: 30,
            samples: 8,
            threshold_bits: 7.5,
            timeout: Duration::from_secs(60),
            scratch: std::env::temp_dir(),
            ignore: vec![],
        }
    }

    fn analyze_days(listings: Vec<Vec<FileMeta>>, sampler: &mut dyn Sampler) -> Report {
        let snaps: Vec<Snapshot> = (0..listings.len() as u32).map(snap).collect();
        let by_id: HashMap<String, Vec<FileMeta>> = snaps.iter().map(|s| s.id.clone()).zip(listings).collect();
        analyze("a", &snaps, |s| Ok(by_id[&s.id].clone()), sampler, &opts(), vec![]).unwrap()
    }

    #[test]
    fn finds_the_last_snapshot_before_encryption() {
        let mut days: Vec<Vec<FileMeta>> = (0..5).map(normal).collect();
        days.push(encrypted());
        days.push(encrypted());
        let mut sampler = ByName(0);
        let r = analyze_days(days, &mut sampler);
        assert!(r.suspicious());
        assert_eq!(r.onset.as_ref().unwrap().id, snap(5).id);
        assert_eq!(r.clean_point.as_ref().unwrap().id, snap(4).id);
        assert_eq!(r.tainted, vec![snap(5).id, snap(6).id]);
        let t = &r.transitions[4];
        assert!(t.signals.iter().any(|s| matches!(s, Signal::RansomNote { copies: 4, .. })), "{:?}", t.signals);
        assert!(t
            .signals
            .iter()
            .any(|s| matches!(s, Signal::MassRename { count: 40, extension, .. } if extension == "locked")));
        assert!(t.signals.iter().any(|s| matches!(s, Signal::TurnedHighEntropy { sampled: 8, high: 8, .. })));
        assert!(!r.transitions[..4].iter().any(|t| t.suspicious));
        // An unchanged (still encrypted) snapshot after the onset is not
        // flagged again, but it is tainted and the report says so.
        assert!(!r.transitions[5].suspicious);
        assert!(r.notes.iter().any(|n| n.contains("after the onset")));
        let text = render_text(&r);
        assert!(text.contains(&format!("clean point: {}", snap(4).id)), "{text}");
    }

    #[test]
    fn ordinary_use_is_clean() {
        let mut sampler = ByName(0);
        let r = analyze_days((0..8).map(normal).collect(), &mut sampler);
        assert!(!r.suspicious(), "{:#?}", r.transitions);
        assert_eq!(r.clean_point.unwrap().id, snap(7).id);
        assert!(r.transitions.iter().all(|t| t.signals.is_empty()));
        assert!(sampler.0 > 0, "modified files were sampled");
    }

    #[test]
    fn in_place_encryption_is_caught_by_content() {
        // Same names, every file rewritten: only the content sample shows it.
        let mut days: Vec<Vec<FileMeta>> = (0..4).map(normal).collect();
        days.push(normal(0).into_iter().map(|f| file(&f.path, f.size, "enc")).collect());
        struct AllHigh;
        impl Sampler for AllHigh {
            fn sample(
                &mut self,
                _: &Snapshot,
                cur: &Snapshot,
                pairs: &[(String, String)],
            ) -> Result<Vec<(Option<f64>, Option<f64>)>> {
                let enc = cur.id == snap(4).id;
                Ok(pairs.iter().map(|_| (Some(4.5), Some(if enc { 7.98 } else { 4.5 }))).collect())
            }
        }
        let r = analyze_days(days, &mut AllHigh);
        assert_eq!(r.onset.unwrap().id, snap(4).id);
        let t = r.transitions.last().unwrap();
        assert!(t.signals.iter().any(|s| matches!(s, Signal::TurnedHighEntropy { .. })));
        assert!(t.signals.iter().any(|s| matches!(s, Signal::ChurnSpike { .. })), "{:?}", t.signals);
    }

    #[test]
    fn weak_signals_need_company() {
        // A clean-up deleting most files: one weak signal, not suspicious.
        let mut days: Vec<Vec<FileMeta>> = (0..4).map(normal).collect();
        days.push(normal(4).into_iter().take(5).collect());
        let r = analyze_days(days, &mut ByName(0));
        let t = r.transitions.last().unwrap();
        assert!(t.signals.iter().any(|s| matches!(s, Signal::MassDeletion { .. })), "{:?}", t.signals);
        assert!(!t.suspicious, "{:?}", t.signals);
        // A lone note-like file is listed but weak.
        let mut days: Vec<Vec<FileMeta>> = (0..2).map(normal).collect();
        days[1].push(file("/d/docs/how_to_recover_the_db.txt", 2000, "x"));
        let r = analyze_days(days, &mut ByName(0));
        assert!(!r.suspicious());
        assert!(matches!(r.transitions[0].signals[..], [Signal::RansomNote { copies: 1, .. }]));
    }

    #[test]
    fn random_names_with_a_new_extension_count_as_renames() {
        let mut days: Vec<Vec<FileMeta>> = (0..2).map(normal).collect();
        days.push((0..40).map(|i| file(&format!("/d/x/{i:08x}.crypt"), 4112, "enc")).collect());
        let r = analyze_days(days, &mut ByName(0));
        let t = r.transitions.last().unwrap();
        assert!(t.suspicious);
        assert!(t
            .signals
            .iter()
            .any(|s| matches!(s, Signal::MassRename { count: 40, extension, .. } if extension == "crypt")));
    }

    #[test]
    fn content_ids_decide_when_present() {
        let mut a = file("/d/a", 10, "t1");
        let mut b = file("/d/a", 10, "t2");
        a.content = Some("x".into());
        b.content = Some("x".into());
        let (p, c) = (vec![a.clone()], vec![b.clone()]);
        assert!(diff(&p, &c).modified.is_empty(), "touched but same content");
        b.mtime = "t1".into();
        b.content = Some("y".into());
        let c = vec![b];
        assert_eq!(diff(&p, &c).modified.len(), 1, "same size and time, new content");
    }

    #[test]
    fn sample_failures_are_reported_not_fatal() {
        struct Broken;
        impl Sampler for Broken {
            fn sample(
                &mut self,
                _: &Snapshot,
                _: &Snapshot,
                _: &[(String, String)],
            ) -> Result<Vec<(Option<f64>, Option<f64>)>> {
                bail!("restore failed")
            }
        }
        let mut days: Vec<Vec<FileMeta>> = (0..3).map(normal).collect();
        days.push(encrypted());
        let r = analyze_days(days, &mut Broken);
        let t = r.transitions.last().unwrap();
        assert_eq!(t.sample_error.as_deref(), Some("restore failed"));
        assert!(t.suspicious, "listing signals still count");
        assert!(r.notes.iter().any(|n| n.contains("listings only")));
    }

    #[test]
    fn series_and_limit() {
        let mut notes = vec![];
        let picked = pick_series(vec![snap(3), snap(1), snap(2), snap(4)], 3, &mut notes);
        assert_eq!(picked.iter().map(|s| s.id.clone()).collect::<Vec<_>>(), vec![snap(2).id, snap(3).id, snap(4).id]);
        assert!(notes.is_empty());
        // Equal times keep the engine's (creation) order, not ID order.
        let (mut x, mut y) = (snap(7), snap(1));
        y.time = x.time;
        x.id = "f".repeat(64);
        let picked = pick_series(vec![x.clone(), y.clone()], 30, &mut notes);
        assert_eq!(picked, vec![x, y]);
        // Another source's snapshots are skipped; the newest one's series wins.
        let mut other = snap(0);
        other.paths = vec!["/other".into()];
        let picked = pick_series(vec![other.clone(), snap(1), snap(2)], 30, &mut notes);
        assert_eq!(picked.len(), 2);
        assert!(notes[0].contains("1 snapshot(s) of other hosts or paths"), "{notes:?}");
        other.time = snap(5).time;
        let picked = pick_series(vec![other, snap(1), snap(2)], 30, &mut vec![]);
        assert_eq!(picked.len(), 1);
    }

    #[test]
    fn globs() {
        assert!(glob_match("/srv/cache/**", "/srv/cache/a/b.bin"));
        assert!(glob_match("/srv/cache/**", "/srv/cache"));
        assert!(!glob_match("/srv/cache/**", "/srv/cached/x"));
        assert!(glob_match("**/*.tmp", "/a/b/c.tmp"));
        assert!(glob_match("**/*.tmp", "/c.tmp"));
        assert!(!glob_match("**/*.tmp", "/a/c.tmp.txt"));
        assert!(glob_match("/var/log/app-?.log", "/var/log/app-1.log"));
        assert!(!glob_match("/var/*/x", "/var/a/b/x"));
        assert!(glob_match("/var/**/x", "/var/a/b/x"));
        assert!(glob_match("/d/w[1]/f", "/d/w[1]/f"), "brackets are literal");
    }

    #[test]
    fn helpers() {
        assert_eq!(split_ext("/d/a.txt.locked"), Some(("/d/a.txt", "locked".into())));
        assert_eq!(split_ext("/d.x/noext"), None);
        assert_eq!(split_ext("/d/.bashrc"), None);
        assert!(looks_like_note("HOW_TO_DECRYPT.txt"));
        assert!(looks_like_note("_readme.txt"));
        assert!(looks_like_note("README_FOR_DECRYPT.hta"));
        assert!(!looks_like_note("decrypt.rs"));
        assert!(!looks_like_note("README.md"));
        assert_eq!(median(vec![3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(vec![4.0, 1.0, 2.0, 3.0]), 2.5);
    }
}

#[cfg(test)]
mod type_name_tests {
    use super::*;

    #[test]
    fn accepts_current_and_legacy_clean_point_types() {
        assert!(is_clean_point_type(PREDICATE_TYPE));
        for t in LEGACY_PREDICATE_TYPES {
            assert!(is_clean_point_type(t));
        }
        assert!(!is_clean_point_type(crate::attest::PREDICATE_TYPE));
    }
}
