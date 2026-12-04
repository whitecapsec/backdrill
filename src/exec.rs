//! Small helpers for running external tools with timeouts and readable errors.

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use wait_timeout::ChildExt;

/// Run a command to completion, capturing stdout/stderr, killing it on timeout.
pub fn run(cmd: &mut Command, timeout: Option<Duration>) -> Result<Output> {
    let desc = describe(cmd);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {desc}"))?;

    // Drain pipes on threads so a chatty child cannot deadlock on a full pipe.
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let t_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });

    let status = match timeout {
        Some(t) => match child.wait_timeout(t)? {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("{desc} timed out after {}", humantime::format_duration(t));
            }
        },
        None => child.wait()?,
    };
    Ok(Output { status, stdout: t_out.join().unwrap_or_default(), stderr: t_err.join().unwrap_or_default() })
}

/// Like [`run`] but fails on a non-zero exit, including stderr in the error.
pub fn run_ok(cmd: &mut Command, timeout: Option<Duration>) -> Result<Output> {
    let desc = describe(cmd);
    let out = run(cmd, timeout)?;
    if !out.status.success() {
        bail!("{desc} failed ({}): {}", out.status, tail(&out.stderr, 2000));
    }
    Ok(out)
}

/// Program name plus subcommand-ish args; never includes env (secrets).
pub fn describe(cmd: &Command) -> String {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    let args: Vec<String> = cmd.get_args().take(3).map(|a| a.to_string_lossy().into_owned()).collect();
    format!("`{} {}`", prog, args.join(" ")).replace(" `", "`")
}

/// Last `max` bytes of a byte buffer as lossy UTF-8, trimmed.
pub fn tail(b: &[u8], max: usize) -> String {
    let start = b.len().saturating_sub(max);
    String::from_utf8_lossy(&b[start..]).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills() {
        let e = run(Command::new("sleep").arg("5"), Some(Duration::from_millis(100))).unwrap_err();
        assert!(e.to_string().contains("timed out"));
    }

    #[test]
    fn nonzero_is_error() {
        let e = run_ok(Command::new("sh").args(["-c", "echo boom >&2; exit 3"]), None).unwrap_err();
        assert!(e.to_string().contains("boom"));
    }
}
