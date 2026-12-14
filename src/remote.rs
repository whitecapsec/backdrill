//! Drills that restore somewhere else: another host, a fresh VM or a
//! throwaway container, the realistic disaster-recovery case.
//!
//! The signing host keeps everything that makes evidence trustworthy: it
//! lists snapshots, picks them (seeded from its own chain), signs and anchors
//! the result. Only the restore and the checks move. For each picked
//! snapshot it runs `<runner.command...> agent-drill`, writes one JSON
//! [`Request`] to its stdin and reads one JSON [`Response`] from its stdout.
//! Restore timing (and so the RTO) is measured on the runner, where the data
//! lands.
//!
//! The runner is trusted to report honestly, like the local host is; what
//! the evidence adds is *where* the drill ran (`drills[].runner`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::backend::{self, Snapshot};
use crate::evidence::{Drill, RestoreResult, Runner, Scope};
use crate::policy::{Asset, Pick, RunnerConfig, Source};
use crate::select::Picked;

pub const PROTOCOL: u32 = 1;
/// The repository password travels in this variable of the request's env.
const PASSWORD_VAR: &str = "BACKDRILL_RUNNER_PASSWORD";
const MAX_MESSAGE: u64 = 16 << 20;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
const PASSWORD_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub asset: Asset,
    pub pick: Pick,
    pub snapshot: Snapshot,
    #[serde(default)]
    pub scratch_dir: Option<PathBuf>,
    /// Set in the agent's environment before anything runs. Holds secrets:
    /// only ever sent over the runner command's stdin.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub v: u32,
    pub runner: Runner,
    pub drill: Drill,
}

/// Run one drill through the runner. Every failure becomes a failed drill.
pub fn drill(asset: &Asset, cfg: &RunnerConfig, p: &Picked) -> Drill {
    let scope = if asset.drill.include.is_empty() { Scope::Full } else { Scope::Partial };
    let failed = |e: String| Drill {
        pick: p.pick,
        snapshot: p.snapshot.clone(),
        scope,
        include: asset.drill.include.clone(),
        restore: RestoreResult { ok: false, duration_ms: 0, files: 0, bytes: 0, error: Some(e) },
        checks: vec![],
        total_ms: 0,
        rto_met: None,
        passed: false,
        runner: None,
    };
    let label = cfg.command.join(" ");
    let res = request(asset, cfg, p).and_then(|req| call(cfg, &req)).and_then(|r| accept(asset, p, scope, r));
    res.unwrap_or_else(|e| failed(format!("runner `{label}`: {e:#}")))
}

fn request(asset: &Asset, cfg: &RunnerConfig, p: &Picked) -> Result<Request> {
    let mut env = BTreeMap::new();
    for v in &cfg.env {
        let val = std::env::var(v).with_context(|| format!("drill.runner.env: {v} is not set"))?;
        env.insert(v.clone(), val);
    }
    let mut asset = asset.clone();
    asset.drill.runner = None;
    if let Some(pw) = resolve_password(&asset.source)? {
        env.insert(PASSWORD_VAR.into(), pw);
        point_password_at_env(&mut asset.source);
    }
    Ok(Request {
        v: PROTOCOL,
        asset,
        pick: p.pick,
        snapshot: p.snapshot.clone(),
        scratch_dir: cfg.scratch_dir.clone(),
        env,
    })
}

/// The repository password as the local host sees it, so that the runner
/// needs no copy of the secret store. `None`: the policy names no password
/// source and the engine's own environment applies (on the runner).
fn resolve_password(src: &Source) -> Result<Option<String>> {
    let (env, file, command) = match src {
        Source::Restic(r) => (r.password_env.as_deref(), r.password_file.as_deref(), r.password_command.as_deref()),
        Source::Borg(b) => (b.password_env.as_deref(), b.password_file.as_deref(), b.password_command.as_deref()),
        Source::Kopia(k) => (k.password_env.as_deref(), k.password_file.as_deref(), None),
    };
    if let Some(pw) = backend::read_secret(env, file)? {
        return Ok(Some(pw));
    }
    let Some(cmd) = command else { return Ok(None) };
    let out = crate::exec::run_ok(Command::new("sh").arg("-c").arg(cmd), Some(PASSWORD_COMMAND_TIMEOUT))
        .context("password_command")?;
    let pw = String::from_utf8(out.stdout).context("password_command printed non-UTF-8")?;
    Ok(Some(pw.trim_end_matches(['\n', '\r']).to_string()))
}

fn point_password_at_env(src: &mut Source) {
    match src {
        Source::Restic(r) => {
            (r.password_env, r.password_file, r.password_command) = (Some(PASSWORD_VAR.into()), None, None);
        }
        Source::Borg(b) => {
            (b.password_env, b.password_file, b.password_command) = (Some(PASSWORD_VAR.into()), None, None);
        }
        Source::Kopia(k) => (k.password_env, k.password_file) = (Some(PASSWORD_VAR.into()), None),
    }
}

fn call(cfg: &RunnerConfig, req: &Request) -> Result<Response> {
    let mut c = Command::new(&cfg.command[0]);
    c.args(&cfg.command[1..]).arg("agent-drill");
    let input = serde_json::to_vec(req)?;
    let out = crate::exec::run_with_input(&mut c, Some(input), Some(cfg.timeout.unwrap_or(DEFAULT_TIMEOUT)))?;
    if !out.status.success() {
        bail!("exited {}: {}", out.status, crate::exec::tail(&out.stderr, 2000));
    }
    if out.stdout.len() as u64 > MAX_MESSAGE {
        bail!("response too large");
    }
    let r: Response = serde_json::from_slice(&out.stdout).with_context(|| {
        format!(
            "unreadable response (is the runner's backdrill too old?): {}",
            crate::exec::tail(if out.stdout.is_empty() { &out.stderr } else { &out.stdout }, 500)
        )
    })?;
    if r.v != PROTOCOL {
        bail!("runner speaks protocol {}, this backdrill {PROTOCOL}", r.v);
    }
    Ok(r)
}

/// Take the runner's drill, but derive everything the verdict depends on
/// here, from the policy this host signs under.
fn accept(asset: &Asset, p: &Picked, scope: Scope, r: Response) -> Result<Drill> {
    let mut d = r.drill;
    if d.snapshot.id != p.snapshot.id || d.pick != p.pick {
        bail!("runner answered for snapshot {} ({:?}), not the one requested", d.snapshot.id, d.pick);
    }
    d.snapshot = p.snapshot.clone();
    d.scope = scope;
    d.include = asset.drill.include.clone();
    if d.restore.ok && d.checks.len() != asset.checks.len() {
        bail!("runner ran {} checks, the policy has {}", d.checks.len(), asset.checks.len());
    }
    for (got, want) in d.checks.iter().zip(&asset.checks) {
        if got.kind != want.kind() {
            bail!("runner ran a {} check where the policy has {}", got.kind, want.kind());
        }
    }
    d.rto_met = match (asset.slo.rto, scope) {
        (Some(rto), Scope::Full) => Some(d.total_ms as u128 <= rto.as_millis()),
        _ => None,
    };
    d.passed = d.restore.ok && d.checks.iter().all(|c| c.passed) && d.rto_met != Some(false);
    d.runner = Some(r.runner);
    Ok(d)
}

/// `backdrill agent-drill`: the runner side. Reads one request from stdin,
/// restores and checks, prints one response.
pub fn agent() -> Result<Response> {
    let mut raw = Vec::new();
    std::io::stdin().take(MAX_MESSAGE).read_to_end(&mut raw)?;
    let req: Request = serde_json::from_slice(&raw).context("reading the drill request from stdin")?;
    if req.v != PROTOCOL {
        bail!("request uses protocol {}, this backdrill speaks {PROTOCOL}", req.v);
    }
    for (k, v) in &req.env {
        std::env::set_var(k, v);
    }
    let scratch = req.scratch_dir.clone().unwrap_or_else(std::env::temp_dir);
    std::fs::create_dir_all(&scratch).with_context(|| format!("creating scratch dir {}", scratch.display()))?;
    let backend = backend::from_source(&req.asset.source);
    let picked = Picked { pick: req.pick, snapshot: req.snapshot.clone() };
    let drill = crate::drill::drill_one(&req.asset, backend.as_ref(), &picked, &scratch);
    Ok(Response {
        v: PROTOCOL,
        runner: Runner {
            tool: "backdrill".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            host: crate::drill::hostname(),
        },
        drill,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn restic(extra: &str) -> Source {
        toml::from_str(&format!("type = \"restic\"\nrepository = \"/r\"\n{extra}")).unwrap()
    }

    #[test]
    fn password_is_resolved_locally_and_sent_as_env() {
        std::env::set_var("BACKDRILL_TEST_REMOTE_PW", "s3cret");
        for (src, want) in [
            (restic("password_env = \"BACKDRILL_TEST_REMOTE_PW\""), Some("s3cret")),
            (restic("password_command = \"printf 'from-cmd\\\\n'\""), Some("from-cmd")),
            (restic(""), None),
        ] {
            assert_eq!(resolve_password(&src).unwrap().as_deref(), want);
            let mut s = src.clone();
            point_password_at_env(&mut s);
            let Source::Restic(r) = s else { unreachable!() };
            assert_eq!(r.password_env.as_deref(), Some(PASSWORD_VAR));
            assert!(r.password_file.is_none() && r.password_command.is_none());
        }
        assert!(resolve_password(&restic("password_command = \"exit 3\"")).is_err());
    }
}
