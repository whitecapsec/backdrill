use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::VerifyingKey;

use backdrill::evidence::{self, Ledger, Verdict};
use backdrill::policy::Policy;
use backdrill::{attest, drill, metrics, report, status};

/// Write to stdout, ignoring a closed pipe (`backdrill run | head -1`).
///
/// `println!` panics when the reader has gone. Restoring the default SIGPIPE
/// action instead would kill the process silently, possibly between writing a
/// ledger entry and publishing its anchor. So output simply stops and the
/// work finishes; other write errors are reported once on stderr.
fn emit(args: std::fmt::Arguments) {
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    static GONE: AtomicBool = AtomicBool::new(false);
    if GONE.load(Ordering::Relaxed) {
        return;
    }
    if let Err(e) = std::io::stdout().lock().write_fmt(args) {
        GONE.store(true, Ordering::Relaxed);
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("backdrill: warning: writing output: {e}");
        }
    }
}

macro_rules! out {
    ($($t:tt)*) => { emit(format_args!($($t)*)) };
}

macro_rules! outln {
    () => { emit(format_args!("\n")) };
    ($($t:tt)*) => { emit(format_args!("{}\n", format_args!($($t)*))) };
}

/// Restore CI for backups: prove they come back, with signed evidence.
#[derive(Parser)]
#[command(name = "backdrill", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum RecordWhen {
    Always,
    Suspicious,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print an annotated example policy.
    Init,
    /// Generate an Ed25519 signing key (KEY, mode 0600) and its public key (KEY.pub).
    Keygen {
        #[arg(long, default_value = "backdrill.key")]
        out: PathBuf,
    },
    /// Pre-flight checks: keys, directories, repository access, read-only
    /// credentials, scratch space, Postgres prerequisites. Exit 1 on failure.
    Doctor {
        #[arg(short, long, default_value = "backdrill.toml")]
        config: PathBuf,
        /// Treat warnings as failures.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Parse and validate a policy file.
    Validate {
        #[arg(short, long, default_value = "backdrill.toml")]
        config: PathBuf,
    },
    /// Run restore drills and append signed evidence. Exit 1 if any drill fails.
    Run {
        #[arg(short, long, default_value = "backdrill.toml")]
        config: PathBuf,
        /// Only these assets (repeatable). Default: all.
        #[arg(long = "asset")]
        assets: Vec<String>,
        /// Print the signed statement(s) as JSON.
        #[arg(long)]
        json: bool,
        /// Drill exactly this snapshot (full ID or a unique prefix of 8+
        /// characters) instead of the policy picks, e.g. a clean point found
        /// by `cleanpoint`. Needs exactly one --asset. The run is signed and
        /// chained like any other but does not count towards compliance.
        #[arg(long)]
        snapshot: Option<String>,
    },
    /// Check every asset against its policy using verified evidence. Exit 1 if any is non-compliant.
    Status {
        #[arg(short, long, default_value = "backdrill.toml")]
        config: PathBuf,
        /// Trusted public key(s). Default: the signing key's .pub file.
        #[arg(long)]
        pubkey: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify evidence: individual envelope files, or whole ledger chains.
    Verify {
        /// Trusted public key(s).
        #[arg(long, required = true)]
        pubkey: Vec<PathBuf>,
        /// Ledger directory to verify (every asset's chain).
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Anchor store (a WORM mount, or a local copy synced from it) to check
        /// the ledger against, detecting deleted or rewritten runs.
        #[arg(long, requires = "ledger")]
        anchors: Option<PathBuf>,
        /// Rekor log public key (PEM, Ed25519): verify the Rekor receipts kept
        /// in the ledger and check them against it.
        #[arg(long, requires_all = ["ledger", "rekor_origin"])]
        rekor_key: Option<PathBuf>,
        /// The Rekor log's checkpoint origin, e.g. log2025-1.rekor.sigstore.dev.
        #[arg(long, requires = "rekor_key")]
        rekor_origin: Option<String>,
        /// Timestamp authority certificate chain (PEM, leaf first): also
        /// verify the RFC 3161 timestamps in the Rekor receipts.
        #[arg(long, requires = "rekor_key")]
        tsa_chain: Option<PathBuf>,
        /// Individual `.dsse.json` envelope files.
        files: Vec<PathBuf>,
    },
    /// Render an audit report (Markdown) from verified evidence.
    Report {
        #[arg(short, long, default_value = "backdrill.toml")]
        config: PathBuf,
        #[arg(long)]
        pubkey: Vec<PathBuf>,
        /// Look-back window, e.g. 90d.
        #[arg(long, default_value = "90d", value_parser = humantime::parse_duration)]
        since: Duration,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Find the newest snapshot taken before a ransomware-like change (the
    /// clean point). Compares consecutive snapshots' file listings and samples
    /// changed files' content. Exit 1 if anything looks suspicious or an
    /// analysis failed. Run it on a schedule with --record and an
    /// alert_command to hear about an attack early.
    Cleanpoint {
        #[arg(short, long, default_value = "backdrill.toml")]
        config: PathBuf,
        /// Only these assets (repeatable). Default: all.
        #[arg(long = "asset")]
        assets: Vec<String>,
        /// Examine at most this many of the newest snapshots
        /// [default: the asset's cleanpoint.limit, else 30].
        #[arg(long)]
        limit: Option<usize>,
        /// Changed files to restore and measure per snapshot pair, 0 for
        /// listings only [default: cleanpoint.samples, else 20].
        #[arg(long)]
        samples: Option<usize>,
        /// Entropy (bits/byte) at or above which content counts as encrypted
        /// [default: cleanpoint.threshold_bits, else 7.5].
        #[arg(long)]
        threshold_bits: Option<f64>,
        /// Timeout for each sample restore.
        #[arg(long, default_value = "1h", value_parser = humantime::parse_duration)]
        timeout: Duration,
        /// JSON output: one report object for a single --asset, else an array.
        #[arg(long)]
        json: bool,
        /// Sign the report and write the DSSE envelope to this new file
        /// (check it with `backdrill verify`). Needs exactly one --asset.
        #[arg(long, value_name = "FILE")]
        sign: Option<PathBuf>,
        /// Sign the report and keep it with the evidence, where `report`
        /// includes it: `always`, or only when `suspicious`.
        #[arg(long, value_name = "WHEN", num_args = 0..=1, default_missing_value = "always")]
        record: Option<RecordWhen>,
    },
    /// Write a canary file (RFC 3339 timestamp). Run right before each backup.
    Canary { path: PathBuf },
    /// Record a SHA-256 digest of every file under DIR in DIR/.backdrill-manifest.
    /// Run right before each backup; the `manifest` check verifies restores
    /// against it.
    Manifest { dir: PathBuf },
    /// Runner side of `[asset.drill.runner]`: one JSON request on stdin,
    /// one JSON response on stdout.
    #[command(hide = true)]
    AgentDrill,
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("backdrill: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    match Cli::parse().cmd {
        Cmd::Init => {
            out!("{}", include_str!("../examples/policy.toml"));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Keygen { out } => {
            let vk = attest::generate_keypair(&out)?;
            outln!("wrote {} (secret, 0600) and {}", out.display(), out.with_extension("pub").display());
            outln!("keyid {}", attest::keyid(&vk));
            outln!("Keep the secret key off the backup host if you can; anyone holding it can forge evidence.");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Doctor { config, strict, json } => {
            use backdrill::doctor::Level;
            let findings = backdrill::doctor::run(&config);
            if json {
                outln!("{}", serde_json::to_string_pretty(&findings)?);
            } else {
                for f in &findings {
                    let tag = match f.level {
                        Level::Ok => " ok ",
                        Level::Warn => "warn",
                        Level::Fail => "FAIL",
                    };
                    outln!("[{tag}] {}: {}", f.scope, f.msg);
                }
            }
            let worst = findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok);
            let bad = worst == Level::Fail || (strict && worst == Level::Warn);
            Ok(if bad { ExitCode::from(1) } else { ExitCode::SUCCESS })
        }
        Cmd::Validate { config } => {
            let p = Policy::load(&config)?;
            for a in &p.assets {
                if a.checks.is_empty() {
                    eprintln!("warning: asset {} has no checks; a drill will only prove that files came back", a.name);
                }
            }
            outln!("ok: {} asset(s)", p.assets.len());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Run { config, assets, json, snapshot } => cmd_run(&config, &assets, json, snapshot.as_deref()),
        Cmd::Status { config, pubkey, json } => {
            let policy = Policy::load(&config)?;
            let keys = trusted_keys(&policy, &pubkey)?;
            let st = status::evaluate(&policy, &keys, chrono::Utc::now());
            if json {
                outln!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                outln!("{:<24} {:<6} {:>5}  {:<20}  REASON", "ASSET", "OK", "RUNS", "LAST PASS");
                for s in &st {
                    let last = s.last_pass.map(|t| t.format("%Y-%m-%d %H:%M").to_string()).unwrap_or("-".into());
                    let ok = if s.compliant { "yes" } else { "NO" };
                    outln!("{:<24} {:<6} {:>5}  {:<20}  {}", s.asset, ok, s.runs, last, s.reason);
                }
            }
            Ok(if st.iter().all(|s| s.compliant) { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Cmd::Verify { pubkey, ledger, anchors, rekor_key, rekor_origin, tsa_chain, files } => {
            let keys = load_keys(&pubkey)?;
            let rekor_log = match (&rekor_key, &rekor_origin) {
                (Some(k), Some(o)) => {
                    let pem = std::fs::read_to_string(k).with_context(|| format!("reading {}", k.display()))?;
                    Some(backdrill::rekor::LogKey {
                        origin: o.clone(),
                        key: backdrill::rekor::parse_ed25519_pem(&pem).with_context(|| format!("{}", k.display()))?,
                        tsa: tsa_chain.as_deref().map(backdrill::tsa::TsaTrust::load).transpose()?,
                    })
                }
                _ => None,
            };
            if ledger.is_none() && files.is_empty() {
                bail!("give envelope files or --ledger DIR");
            }
            let mut bad = false;
            for f in &files {
                let res = evidence::read_envelope(f).and_then(|env| attest::verify(&env, &keys)).and_then(|payload| {
                    let kind: serde_json::Value = serde_json::from_slice(&payload)?;
                    if kind["predicateType"].as_str().is_some_and(backdrill::cleanpoint::is_clean_point_type) {
                        let st = backdrill::cleanpoint::parse_statement(&payload)?;
                        let r = &st.predicate.report;
                        let short = |s: &Option<backdrill::cleanpoint::SnapRef>| {
                            s.as_ref().map_or("-".to_string(), |s| s.id[..s.id.len().min(12)].to_string())
                        };
                        return Ok(format!(
                            "clean-point report asset={} clean_point={} onset={} generated={}",
                            st.predicate.asset,
                            short(&r.clean_point),
                            short(&r.onset),
                            st.predicate.generated_at.to_rfc3339()
                        ));
                    }
                    let st: evidence::DrillStatement = serde_json::from_slice(&payload)?;
                    evidence::check_statement(&st)?;
                    Ok(format!(
                        "asset={} seq={} verdict={:?}",
                        st.predicate.asset, st.predicate.chain.sequence, st.predicate.verdict
                    ))
                });
                match res {
                    Ok(what) => outln!("ok   {}  {what}", f.display()),
                    Err(e) => {
                        bad = true;
                        outln!("FAIL {}  {e:#}", f.display());
                    }
                }
            }
            if let Some(dir) = ledger {
                // A mistyped path must not read as "verified".
                if !dir.is_dir() {
                    bail!("ledger directory {} does not exist", dir.display());
                }
                let l = Ledger::new(&dir);
                let assets = l.assets()?;
                if assets.is_empty() {
                    outln!("FAIL {}: no asset ledgers found", dir.display());
                    bad = true;
                }
                for name in l.unexpected_entries()? {
                    outln!("FAIL {}: unexpected entry {name:?} (not a plain asset directory)", dir.display());
                    bad = true;
                }
                // With anchors, an asset that has anchors but no ledger at all
                // (deleted wholesale) must be reported too.
                let mut names = assets;
                if let Some(store) = &anchors {
                    if !store.is_dir() {
                        bail!("anchor store {} does not exist", store.display());
                    }
                    names.extend(Ledger::new(store).assets()?);
                    names.sort();
                    names.dedup();
                }
                for a in names {
                    let checked = l.verify(&a, &keys).and_then(|entries| {
                        let anchored = match &anchors {
                            Some(store) => {
                                Some(backdrill::anchor::check(&entries, &backdrill::anchor::load(store, &a)?)?)
                            }
                            None => None,
                        };
                        let rekor = match &rekor_log {
                            Some(log) => Some(backdrill::anchor::check_rekor(&dir, &entries, &a, &keys, log)?),
                            None => None,
                        };
                        Ok((entries, anchored, rekor))
                    });
                    match checked {
                        Ok((entries, anchored, rekor)) => outln!(
                            "ok   {a}: {} run(s), head {}{}{}",
                            entries.len(),
                            entries.last().map(|e| e.digest.as_str()).unwrap_or("-"),
                            match anchored {
                                Some(0) => ", NO anchors found".to_string(),
                                Some(n) => format!(", anchored through sequence {n}"),
                                None => String::new(),
                            },
                            match rekor {
                                Some(r) if r.receipts == 0 => ", NO Rekor receipts found".to_string(),
                                Some(r) => format!(
                                    ", Rekor receipts through sequence {} (log index {}){}{}",
                                    r.through,
                                    r.log_index.unwrap_or(0),
                                    if r.unreceipted > 0 {
                                        format!(", {} run(s) without a receipt", r.unreceipted)
                                    } else {
                                        String::new()
                                    },
                                    match (&tsa_chain, r.latest_time) {
                                        (Some(_), Some(t)) => format!(
                                            ", {} timestamped (newest {})",
                                            r.timestamped,
                                            t.format("%Y-%m-%d %H:%M:%S UTC")
                                        ),
                                        (Some(_), None) => ", none timestamped".to_string(),
                                        _ => String::new(),
                                    }
                                ),
                                None => String::new(),
                            }
                        ),
                        Err(e) => {
                            bad = true;
                            outln!("FAIL {a}: {e:#}");
                        }
                    }
                }
            }
            Ok(if bad { ExitCode::from(1) } else { ExitCode::SUCCESS })
        }
        Cmd::Report { config, pubkey, since, out } => {
            let policy = Policy::load(&config)?;
            let keys = trusted_keys(&policy, &pubkey)?;
            let l = Ledger::new(&policy.evidence.dir);
            let ledgers: Vec<report::AssetLedger> = policy
                .assets
                .iter()
                .map(|a| {
                    // Anchored ledgers must also match their anchors to count.
                    let mut checked = backdrill::anchor::Checked::default();
                    let entries = l.verify(&a.name, &keys).and_then(|e| {
                        checked = backdrill::anchor::check_configured(
                            policy.evidence.anchor.as_ref(),
                            &policy.evidence.dir,
                            &a.name,
                            &e,
                            &keys,
                        )?;
                        Ok(e)
                    });
                    let cleanpoints = backdrill::cleanpoint::load_records(&policy.evidence.dir, &a.name, &keys)
                        .unwrap_or_else(|e| {
                            vec![backdrill::cleanpoint::Record {
                                path: policy.evidence.dir.join(&a.name).join(backdrill::cleanpoint::RECORD_DIR),
                                statement: Err(format!("reading clean-point records: {e:#}")),
                            }]
                        });
                    report::AssetLedger {
                        asset: a.name.clone(),
                        entries,
                        anchored: checked.dir,
                        rekor: checked.rekor,
                        cleanpoints,
                    }
                })
                .collect();
            let now = chrono::Utc::now();
            let md = report::markdown(&policy, &ledgers, now - chrono::Duration::from_std(since)?, now);
            match out {
                Some(p) => std::fs::write(&p, md).with_context(|| format!("writing {}", p.display()))?,
                None => out!("{md}"),
            }
            // Same contract as `status`: exit 1 when any asset is not compliant
            // or its evidence does not verify, so CI can gate on the report.
            let ok = status::evaluate(&policy, &keys, now).iter().all(|s| s.compliant);
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Cmd::Cleanpoint { config, assets, limit, samples, threshold_bits, timeout, json, sign, record } => {
            let args = CleanpointArgs { limit, samples, threshold_bits, timeout, json, sign, record };
            cmd_cleanpoint(&config, &assets, &args)
        }
        Cmd::AgentDrill => {
            let r = backdrill::remote::agent()?;
            outln!("{}", serde_json::to_string(&r)?);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Manifest { dir } => {
            let w = backdrill::checks::manifest::write(&dir)?;
            outln!("{}: {} files, {} bytes, sha256 {}", w.path.display(), w.files, w.bytes, w.sha256);
            if w.skipped > 0 {
                eprintln!("backdrill: warning: {} file(s) with non-UTF-8 names were not recorded", w.skipped);
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Canary { path } => {
            let tmp = path.with_extension("backdrill-tmp");
            std::fs::write(&tmp, format!("{}\n", chrono::Utc::now().to_rfc3339()))?;
            std::fs::rename(&tmp, &path)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_run(config: &Path, only: &[String], json: bool, pinned: Option<&str>) -> Result<ExitCode> {
    let policy = Policy::load(config)?;
    if pinned.is_some() && only.len() != 1 {
        bail!("--snapshot needs exactly one --asset");
    }
    for name in only {
        if policy.asset(name).is_none() {
            bail!("unknown asset {name:?}");
        }
    }
    let sk = attest::load_signing_key(&policy.evidence.signing_key)?;
    let vk = sk.verifying_key();
    let mut all_pass = true;
    for asset in policy.assets.iter().filter(|a| only.is_empty() || only.contains(&a.name)) {
        // One asset's infrastructure error (lock held, ledger unwritable) must
        // not stop the others, and it is a drill failure (exit 1), not a
        // usage error.
        let out = match drill::run_asset(&policy, asset, &sk, pinned) {
            Ok(o) => o,
            Err(e) => {
                all_pass = false;
                outln!("FAIL {} (no evidence written): {e:#}", asset.name);
                continue;
            }
        };
        let p = &out.statement.predicate;
        all_pass &= p.verdict == Verdict::Pass;

        if let Some(dir) = &policy.evidence.metrics_dir {
            let verified = Ledger::new(&policy.evidence.dir).verify(&asset.name, &[vk]);
            let body = metrics::render(&metrics::Snapshot {
                statement: &out.statement,
                last_success: verified.as_ref().ok().and_then(|e| metrics::last_success(e)),
                ledger_valid: verified.is_ok(),
                anchored: out.anchor.as_ref().map(|r| r.is_ok()),
                rekor_log_index: out.rekor_log_index,
            });
            if let Err(e) = metrics::write(dir, &asset.name, &body) {
                eprintln!("backdrill: warning: writing metrics for {}: {e:#}", asset.name);
            }
        }

        if json {
            outln!("{}", serde_json::to_string_pretty(&out.statement)?);
        } else {
            let verdict = if p.verdict == Verdict::Pass { "PASS" } else { "FAIL" };
            outln!(
                "{verdict} {} (seq {}, {} drill(s)) -> {}",
                asset.name,
                p.chain.sequence,
                p.drills.len(),
                out.path.display()
            );
            for d in &p.drills {
                outln!(
                    "  {:?} {} restored {} files / {} bytes in {} ms ({:?}), total {} ms{}",
                    d.pick,
                    &d.snapshot.id[..12],
                    d.restore.files,
                    d.restore.bytes,
                    d.restore.duration_ms,
                    d.scope,
                    d.total_ms,
                    d.runner.as_ref().map(|r| format!(" on {}", r.host)).unwrap_or_default()
                );
                for c in &d.checks {
                    outln!("    [{}] {}: {}", if c.passed { "ok" } else { "FAIL" }, c.kind, c.detail);
                }
            }
            for f in &p.failures {
                outln!("  ! {f}");
            }
        }
        // Without its anchor, deleting this run later would go unnoticed:
        // that is an operational failure even when the drill passed.
        match &out.anchor {
            Some(Ok(to)) => outln!("  anchored seq {} -> {to}", p.chain.sequence),
            Some(Err(e)) => {
                all_pass = false;
                outln!("FAIL {} anchor not published: {e}", asset.name);
            }
            None => {}
        }
    }
    Ok(if all_pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

struct CleanpointArgs {
    limit: Option<usize>,
    samples: Option<usize>,
    threshold_bits: Option<f64>,
    timeout: Duration,
    json: bool,
    sign: Option<PathBuf>,
    record: Option<RecordWhen>,
}

fn cmd_cleanpoint(config: &Path, only: &[String], a: &CleanpointArgs) -> Result<ExitCode> {
    use backdrill::cleanpoint;
    let policy = Policy::load(config)?;
    for name in only {
        if policy.asset(name).is_none() {
            bail!("unknown asset {name:?}");
        }
    }
    if a.sign.is_some() && only.len() != 1 {
        bail!("--sign needs exactly one --asset");
    }
    if let Some(p) = a.sign.as_ref().filter(|p| p.exists()) {
        bail!("{} already exists; --sign never overwrites", p.display());
    }
    let scratch = policy.evidence.scratch_dir.clone().unwrap_or_else(std::env::temp_dir);
    std::fs::create_dir_all(&scratch).with_context(|| format!("creating {}", scratch.display()))?;
    // Load the key first: a missing key must not cost a long analysis.
    let signing = a.sign.is_some() || a.record.is_some();
    let sk = signing.then(|| attest::load_signing_key(&policy.evidence.signing_key)).transpose()?;

    let mut ok = true;
    let mut reports = Vec::new();
    for asset in policy.assets.iter().filter(|x| only.is_empty() || only.contains(&x.name)) {
        let cp = &asset.cleanpoint;
        let opts = cleanpoint::Options {
            limit: a.limit.unwrap_or(cp.limit),
            samples: a.samples.unwrap_or(cp.samples),
            threshold_bits: a.threshold_bits.unwrap_or(cp.threshold_bits),
            timeout: a.timeout,
            scratch: scratch.clone(),
            ignore: cp.ignore.clone(),
        };
        cleanpoint::check_options(&opts)?;
        let backend = backdrill::backend::from_source(&asset.source);
        // One asset's failure must not stop the others.
        let result = cleanpoint::run(&asset.name, backend.as_ref(), &opts).and_then(|r| {
            let st = || cleanpoint::statement(&r, backend.as_ref(), &opts);
            if let (Some(path), Some(sk)) = (&a.sign, &sk) {
                cleanpoint::write_signed(path, &st(), sk)?;
                eprintln!("signed clean-point report written to {}", path.display());
            }
            let keep = match a.record {
                Some(RecordWhen::Always) => true,
                Some(RecordWhen::Suspicious) => r.suspicious(),
                None => false,
            };
            let recorded = match (&sk, keep) {
                (Some(sk), true) => Some(cleanpoint::record(&policy.evidence.dir, &st(), sk)?),
                _ => None,
            };
            if let Some(p) = &recorded {
                eprintln!("clean-point report recorded: {}", p.display());
            }
            if cleanpoint::alert(&policy.cleanpoint, &policy.evidence.dir, &r, recorded.as_deref(), &scratch)? {
                eprintln!("alert sent for {} (onset {})", r.asset, r.onset.as_ref().map_or("-", |o| &o.id[..12]));
            }
            Ok(r)
        });
        if let Some(dir) = &policy.evidence.metrics_dir {
            let body = cleanpoint::metrics(&asset.name, result.as_ref().ok(), chrono::Utc::now());
            if let Err(e) = metrics::write_file(dir, &cleanpoint::metrics_file_name(&asset.name), &body) {
                eprintln!("backdrill: warning: writing clean-point metrics for {}: {e:#}", asset.name);
            }
        }
        match result {
            Ok(r) => {
                ok &= !r.suspicious();
                if !a.json {
                    out!("{}", cleanpoint::render_text(&r));
                }
                reports.push(r);
            }
            Err(e) => {
                ok = false;
                outln!("FAIL {} clean-point check: {e:#}", asset.name);
            }
        }
    }
    if a.json {
        if only.len() == 1 && reports.len() == 1 {
            outln!("{}", serde_json::to_string_pretty(&reports[0])?);
        } else {
            outln!("{}", serde_json::to_string_pretty(&reports)?);
        }
    }
    Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn load_keys(paths: &[PathBuf]) -> Result<Vec<VerifyingKey>> {
    paths.iter().map(|p| attest::load_verifying_key(p)).collect()
}

fn trusted_keys(policy: &Policy, explicit: &[PathBuf]) -> Result<Vec<VerifyingKey>> {
    if !explicit.is_empty() {
        return load_keys(explicit);
    }
    let p = policy.evidence.signing_key.with_extension("pub");
    Ok(vec![attest::load_verifying_key(&p).with_context(|| "pass --pubkey or keep KEY.pub next to the signing key")?])
}
