//! `backdrill doctor`: pre-flight checks before the first drill.
//!
//! Each finding is ok / warn / fail. Fail means a drill would certainly not
//! work (or would be unsafe); warn means it would work but weakens the
//! guarantees backdrill exists to give, such as read-only credentials.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use chrono::Utc;
use serde::Serialize;

use crate::attest;
use crate::backend::{self, WriteProbe};
use crate::checks::postgres;
use crate::evidence::Ledger;
use crate::exec;
use crate::policy::{Asset, Check, Policy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub level: Level,
    /// `global` or the asset name.
    pub scope: String,
    pub msg: String,
}

struct Out(Vec<Finding>);

impl Out {
    fn push(&mut self, level: Level, scope: &str, msg: impl Into<String>) {
        self.0.push(Finding { level, scope: scope.to_string(), msg: msg.into() });
    }
    fn ok(&mut self, scope: &str, msg: impl Into<String>) {
        self.push(Level::Ok, scope, msg)
    }
    fn warn(&mut self, scope: &str, msg: impl Into<String>) {
        self.push(Level::Warn, scope, msg)
    }
    fn fail(&mut self, scope: &str, msg: impl Into<String>) {
        self.push(Level::Fail, scope, msg)
    }
}

/// Restores need some headroom beyond the snapshot's own size.
const SPACE_HEADROOM: f64 = 1.1;

pub fn run(policy_path: &Path) -> Vec<Finding> {
    let mut out = Out(Vec::new());
    let policy = match Policy::load(policy_path) {
        Ok(p) => {
            out.ok("global", format!("policy {} is valid ({} asset(s))", policy_path.display(), p.assets.len()));
            p
        }
        Err(e) => {
            out.fail("global", format!("{e:#}"));
            return out.0;
        }
    };
    if policy.assets.is_empty() {
        out.warn("global", "policy declares no assets");
    }

    let vk = signing_key(&policy, &mut out);
    writable_dir(&mut out, "evidence dir", &policy.evidence.dir);
    if let Some(m) = &policy.evidence.metrics_dir {
        writable_dir(&mut out, "metrics dir", m);
    }
    match &policy.evidence.anchor {
        None => out.warn(
            "global",
            "no evidence.anchor: someone with access to this host could delete the newest runs undetected",
        ),
        Some(a) => {
            match (&a.dir, &a.command) {
                (Some(d), _) => writable_dir(&mut out, "anchor dir", d),
                (_, Some(_)) => out.ok("global", "anchor command configured (exercised on the next run)"),
                _ => {}
            }
            if let Some(r) = &a.rekor {
                rekor_checks(&mut out, r, a.dir.is_some());
            }
        }
    }
    let scratch = policy.evidence.scratch_dir.clone().unwrap_or_else(std::env::temp_dir);
    writable_dir(&mut out, "scratch dir", &scratch);
    let free = free_bytes(&scratch);

    for asset in &policy.assets {
        asset_checks(&policy, asset, vk.as_ref(), free, &mut out);
    }
    out.0
}

fn signing_key(policy: &Policy, out: &mut Out) -> Option<ed25519_dalek::VerifyingKey> {
    let path = &policy.evidence.signing_key;
    let sk = match attest::load_signing_key(path) {
        Ok(k) => k,
        Err(e) => {
            out.fail("global", format!("signing key: {e:#}"));
            return None;
        }
    };
    let vk = sk.verifying_key();
    out.ok("global", format!("signing key {} loads (keyid {}, mode 0600)", path.display(), attest::keyid(&vk)));
    let pub_path = path.with_extension("pub");
    match attest::load_verifying_key(&pub_path) {
        Ok(p) if p == vk => out.ok("global", format!("public key {} matches", pub_path.display())),
        Ok(_) => out.fail("global", format!("{} does not match the signing key", pub_path.display())),
        Err(_) => out
            .warn("global", format!("no {}: `status`, `report` and auditors need the public key", pub_path.display())),
    }
    Some(vk)
}

fn rekor_checks(out: &mut Out, r: &crate::policy::RekorConfig, has_dir: bool) {
    if let Some(t) = &r.tsa {
        match crate::tsa::TsaTrust::load(&t.cert_chain) {
            Ok(_) => out.ok(
                "global",
                format!(
                    "timestamp authority {} configured; its pinned chain verifies; exercised on the next run",
                    t.url
                ),
            ),
            Err(e) => out.fail("global", format!("timestamp authority chain: {e:#}")),
        }
        if t.url.starts_with("http://") {
            // Tokens are verified against the pinned chain, so plain http is
            // tolerable, but it tells the network what is being stamped.
            out.warn("global", format!("timestamp authority URL {} is plain http", t.url));
        }
    }
    let key_only = crate::policy::RekorConfig { tsa: None, ..r.clone() };
    match crate::rekor::LogKey::load(&key_only) {
        Ok(log) => out.ok(
            "global",
            format!(
                "Rekor log {} configured; checkpoint key loads (origin {:?}); exercised on the next run",
                r.url, log.origin
            ),
        ),
        Err(e) => out.fail("global", format!("Rekor log key: {e:#}")),
    }
    let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"].iter().any(|p| r.url.starts_with(p));
    if r.url.starts_with("http://") && !local {
        out.warn("global", format!("Rekor URL {} is plain http", r.url));
    }
    if !has_dir {
        out.warn(
            "global",
            "Rekor receipts alone cannot show that the newest runs were deleted (with their receipts): \
             also set evidence.anchor.dir on write-once storage, or watch the log for the runner key \
             and alert on backdrill_anchor_rekor_log_index",
        );
    }
}

fn writable_dir(out: &mut Out, what: &str, dir: &Path) {
    if let Err(e) = std::fs::create_dir_all(dir) {
        out.fail("global", format!("{what} {}: cannot create: {e}", dir.display()));
        return;
    }
    match tempfile::Builder::new().prefix(".backdrill-doctor-").tempfile_in(dir) {
        Ok(_) => out.ok("global", format!("{what} {} is writable", dir.display())),
        Err(e) => out.fail("global", format!("{what} {} is not writable: {e}", dir.display())),
    }
}

fn asset_checks(
    policy: &Policy,
    asset: &Asset,
    vk: Option<&ed25519_dalek::VerifyingKey>,
    free: Option<u64>,
    out: &mut Out,
) {
    let a = asset.name.as_str();

    if let Some(vk) = vk {
        match Ledger::new(&policy.evidence.dir).verify(a, &[*vk]) {
            Ok(e) if e.is_empty() => out.ok(a, "no evidence yet (first drill pending)"),
            Ok(e) => out.ok(a, format!("evidence ledger verifies ({} run(s))", e.len())),
            Err(e) => out.fail(a, format!("evidence ledger does not verify: {e:#}")),
        }
    }

    if asset.checks.is_empty() {
        out.warn(a, "no checks: a drill will only prove that files came back");
    }

    let backend = backend::from_source(&asset.source);
    match backend.version() {
        Ok(v) => out.ok(a, format!("{} available: {v}", backend.kind())),
        Err(e) => {
            out.fail(a, format!("{} not usable: {e:#}", backend.kind()));
            return;
        }
    }
    let snaps = match backend.snapshots() {
        Ok(s) => s,
        Err(e) => {
            out.fail(a, format!("cannot list snapshots (repository, password or network?): {e:#}"));
            return;
        }
    };
    let Some(latest) = snaps.iter().max_by_key(|s| s.time) else {
        out.fail(a, "repository opened, but no snapshot matches the source filters");
        return;
    };
    let age = (Utc::now() - latest.time).num_seconds();
    if age < -300 {
        out.fail(a, "newest snapshot is dated in the future: fix the backup host's clock");
    } else if age > asset.slo.rpo.as_secs() as i64 {
        out.warn(
            a,
            format!(
                "newest snapshot is {} old, beyond the RPO of {}: the next drill will fail",
                fmt_secs(age),
                humantime::format_duration(asset.slo.rpo)
            ),
        );
    } else {
        out.ok(
            a,
            format!(
                "{} snapshot(s); newest {} old (RPO {})",
                snaps.len(),
                fmt_secs(age),
                humantime::format_duration(asset.slo.rpo)
            ),
        );
    }

    match backend.probe_write() {
        Ok(WriteProbe::ReadOnly(_)) => out.ok(a, "storage credentials are read-only"),
        Ok(WriteProbe::Writable) => out.warn(
            a,
            "storage credentials can WRITE to the repository (a lock file was created and removed): \
             give the drill runner read-only credentials so it cannot delete the backups it tests",
        ),
        Ok(WriteProbe::ClientReadOnly(why)) => {
            out.ok(a, format!("engine connection is read-only ({why}); storage credentials were not tested"))
        }
        Ok(WriteProbe::Unsupported) => out.warn(a, "cannot tell whether storage credentials are read-only"),
        Ok(WriteProbe::Unknown(why)) => out.warn(a, format!("write probe inconclusive: {why}")),
        Err(e) => out.warn(a, format!("write probe failed: {e:#}")),
    }

    if let Some(r) = &asset.drill.runner {
        runner_preflight(a, r, out);
        // Scratch space and check tools are the runner's, not this host's.
        return;
    }

    if asset.drill.include.is_empty() {
        match (backend.restore_size(latest), free) {
            (Ok(Some(size)), Some(free)) if (free as f64) < size as f64 * SPACE_HEADROOM => {
                out.fail(a, format!("scratch dir has {} free; a full restore needs about {}", human(free), human(size)))
            }
            (Ok(Some(size)), Some(free)) => {
                out.ok(a, format!("full restore needs about {}; scratch has {} free", human(size), human(free)))
            }
            (Ok(Some(size)), None) => {
                out.warn(a, format!("full restore needs about {}; free space unknown", human(size)))
            }
            (Ok(None), _) => out.warn(a, "restore size unknown; make sure the scratch dir has room"),
            (Err(e), _) => out.warn(a, format!("could not size the latest snapshot: {e:#}")),
        }
    }

    for c in &asset.checks {
        if let Check::Postgres(pg) = c {
            postgres_preflight(a, pg, out);
        }
    }
}

/// The runner answers `--version` with a compatible backdrill.
fn runner_preflight(a: &str, r: &crate::policy::RunnerConfig, out: &mut Out) {
    let label = r.command.join(" ");
    let mut c = Command::new(&r.command[0]);
    c.args(&r.command[1..]).arg("--version");
    match exec::run_ok(&mut c, Some(Duration::from_secs(120))) {
        Ok(o) => {
            let v = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let ours = format!("backdrill {}", env!("CARGO_PKG_VERSION"));
            if v == ours {
                out.ok(
                    a,
                    format!(
                        "drill runner `{label}` answers ({v}); scratch space and check tools are checked by its drills"
                    ),
                );
            } else {
                out.warn(
                    a,
                    format!("drill runner `{label}` runs {v:?}, this host {ours:?}: keep them on the same release"),
                );
            }
        }
        Err(e) => out.fail(a, format!("drill runner `{label}` is not usable: {e:#}")),
    }
}

fn postgres_preflight(a: &str, pg: &crate::policy::PostgresCheck, out: &mut Out) {
    match postgres::is_root() {
        Ok(true) => {}
        Ok(false) => out.fail(a, "postgres check needs backdrill to run as root (it drops to run_as with runuser)"),
        Err(e) => out.warn(a, format!("cannot tell whether running as root: {e:#}")),
    }
    match &pg.run_as {
        None => out.fail(a, "postgres check has no run_as"),
        Some(u) => match postgres::check_account(u) {
            Ok(()) if u == "postgres" => out.warn(
                a,
                "postgres run_as is the shared `postgres` account: fine on a drill-only host, but if a \
                 production cluster runs as it, a malicious dump could reach that cluster's files",
            ),
            Ok(()) => out.ok(a, format!("postgres run_as {u:?} is an unprivileged account")),
            Err(e) => out.fail(a, format!("{e:#}")),
        },
    }
    let missing: Vec<&str> = ["initdb", "pg_ctl", "psql", "pg_restore"]
        .into_iter()
        .filter(|b| find_binary(b, pg.bin_dir.as_deref()).is_none())
        .collect();
    if missing.is_empty() {
        out.ok(a, "postgres binaries found");
    } else {
        out.fail(a, format!("postgres binaries not found: {} (set bin_dir?)", missing.join(", ")));
    }
}

fn find_binary(name: &str, bin_dir: Option<&Path>) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = match bin_dir {
        Some(d) => vec![d.to_path_buf()],
        None => std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect(),
    };
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

/// Free bytes on the filesystem holding `dir`, via POSIX `df -Pk`.
fn free_bytes(dir: &Path) -> Option<u64> {
    let mut c = Command::new("df");
    c.arg("-Pk").arg(dir);
    let out = exec::run_ok(&mut c, Some(Duration::from_secs(30))).ok()?;
    parse_df(&String::from_utf8_lossy(&out.stdout))
}

fn parse_df(s: &str) -> Option<u64> {
    let kb: u64 = s.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()?;
    Some(kb * 1024)
}

fn human(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

fn fmt_secs(s: i64) -> String {
    humantime::format_duration(Duration::from_secs(s.max(0) as u64)).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_df() {
        let s = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
                 /dev/sda1        100000000  40000000  60000000      40% /\n";
        assert_eq!(parse_df(s), Some(60_000_000 * 1024));
        assert_eq!(parse_df("garbage"), None);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(512), "512.0 B");
        assert_eq!(human(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn bad_policy_is_a_single_failure() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("p.toml");
        std::fs::write(&p, "not = [valid").unwrap();
        let f = run(&p);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::Fail);
    }
}
