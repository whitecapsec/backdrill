//! Small helpers for running external tools with timeouts and readable errors.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use wait_timeout::ChildExt;

/// After the direct child exits, how long its output pipes may stay open.
/// Longer means a background grandchild is holding them: it gets killed.
const PIPE_GRACE: Duration = Duration::from_secs(5);

/// Run a command to completion, capturing stdout/stderr, killing it on timeout.
///
/// The child runs in its own process group. On timeout the whole group is
/// killed, and so is any background process that keeps the output pipes open
/// after the child exits (`sh -c "sleep 999 & exit 0"`), so neither a check
/// nor a restored dump can hang a drill. Daemons that detach their output
/// (e.g. `pg_ctl start -l log`) are left alone.
pub fn run(cmd: &mut Command, timeout: Option<Duration>) -> Result<Output> {
    run_with_input(cmd, None, timeout)
}

/// Like [`run`], feeding `input` to the child's stdin (then closing it).
pub fn run_with_input(cmd: &mut Command, input: Option<Vec<u8>>, timeout: Option<Duration>) -> Result<Output> {
    let desc = describe(cmd);
    let mut child = cmd
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .with_context(|| format!("spawning {desc}"))?;
    let pgid = child.id();

    // Drain pipes on threads so a chatty child cannot deadlock on a full pipe.
    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    let pipes: [(u8, Box<dyn Read + Send>); 2] =
        [(0, Box::new(child.stdout.take().expect("piped"))), (1, Box::new(child.stderr.take().expect("piped")))];
    for (which, mut pipe) in pipes {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = pipe.read_to_end(&mut b);
            let _ = tx.send((which, b));
        });
    }
    drop(tx);
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // On a thread: a child that does not read its stdin must not block us.
        std::thread::spawn(move || {
            let _ = std::io::Write::write_all(&mut stdin, &input);
        });
    }

    let status = match timeout {
        Some(t) => match child.wait_timeout(t)? {
            Some(s) => s,
            None => {
                kill_group(pgid);
                let _ = child.kill();
                let _ = child.wait();
                bail!("{desc} timed out after {}", humantime::format_duration(t));
            }
        },
        None => child.wait()?,
    };

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut deadline = Instant::now() + PIPE_GRACE;
    let mut killed = false;
    for _ in 0..2 {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((0, b)) => stdout = b,
            Ok((_, b)) => stderr = b,
            Err(RecvTimeoutError::Timeout) if !killed => {
                // A leftover background process holds the pipes: kill it.
                kill_group(pgid);
                killed = true;
                deadline = Instant::now() + PIPE_GRACE;
                if let Ok((w, b)) = rx.recv_timeout(PIPE_GRACE) {
                    if w == 0 {
                        stdout = b
                    } else {
                        stderr = b
                    }
                }
            }
            Err(_) => break,
        }
    }
    Ok(Output { status, stdout, stderr })
}

fn kill_group(pgid: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pgid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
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
    fn background_grandchild_cannot_hang() {
        let t = Instant::now();
        let out =
            run(Command::new("sh").args(["-c", "sleep 30 & echo hi; exit 0"]), Some(Duration::from_secs(60))).unwrap();
        assert!(t.elapsed() < Duration::from_secs(15), "took {:?}", t.elapsed());
        assert!(out.status.success());
        let t = Instant::now();
        assert!(run(Command::new("sh").args(["-c", "sleep 30 & sleep 30"]), Some(Duration::from_millis(200))).is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn stdin_is_fed() {
        let out = run_with_input(Command::new("sh").args(["-c", "tr a-z A-Z"]), Some(b"hi".to_vec()), None).unwrap();
        assert_eq!(out.stdout, b"HI");
        // A child that never reads a large input still finishes.
        let big = vec![b'x'; 4 << 20];
        assert!(run_with_input(&mut Command::new("true"), Some(big), Some(Duration::from_secs(10))).is_ok());
    }

    #[test]
    fn nonzero_is_error() {
        let e = run_ok(Command::new("sh").args(["-c", "echo boom >&2; exit 3"]), None).unwrap_err();
        assert!(e.to_string().contains("boom"));
    }
}
