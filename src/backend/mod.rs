//! Backup backends. Each one can list snapshots and restore one into a
//! scratch directory. The engine is pluggable; drills, checks and evidence
//! are backend-independent.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::policy::Source;

pub mod borg;
pub mod kopia;
pub mod restic;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Full content-addressed ID (restic: SHA-256 of the snapshot object).
    pub id: String,
    pub time: DateTime<Utc>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RestoreStats {
    pub files: u64,
    pub bytes: u64,
}

/// One regular file in a snapshot, as the engine lists it (no data read).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Absolute path, as it was on the backed-up host.
    pub path: String,
    pub size: u64,
    /// Modification time as the engine prints it. Only compared for
    /// equality with the same engine's listing of another snapshot.
    pub mtime: String,
    /// Content identifier, when the engine lists one (kopia's object ID).
    /// Two equal identifiers mean equal content.
    #[serde(default)]
    pub content: Option<String>,
}

/// Outcome of asking whether the drill's storage credentials can write.
#[derive(Debug, Clone, PartialEq)]
pub enum WriteProbe {
    /// A write was refused: the credentials look read-only.
    ReadOnly(String),
    /// The engine's client was connected read-only. It refuses writes itself,
    /// but the storage credentials behind it were not tested.
    ClientReadOnly(String),
    /// A harmless write (e.g. a lock file) succeeded.
    Writable,
    /// The backend cannot tell.
    Unsupported,
    /// The probe failed for some other reason.
    Unknown(String),
}

pub trait Backend {
    /// Short engine name, e.g. `"restic"`.
    fn kind(&self) -> &'static str;
    /// Repository location with any credentials stripped; safe to log/sign.
    fn location(&self) -> String;
    /// Engine version string, recorded in evidence.
    fn version(&self) -> Result<String>;
    fn snapshots(&self) -> Result<Vec<Snapshot>>;
    /// Restore one snapshot into `target`, giving up after `timeout`.
    fn restore(&self, snap: &Snapshot, target: &Path, include: &[String], timeout: Duration) -> Result<RestoreStats>;
    /// Can the configured credentials write to the repository? Used by
    /// `backdrill doctor`; must leave the repository as it found it.
    fn probe_write(&self) -> Result<WriteProbe> {
        Ok(WriteProbe::Unsupported)
    }
    /// Bytes a full restore of `snap` would write, if the backend knows.
    fn restore_size(&self, _snap: &Snapshot) -> Result<Option<u64>> {
        Ok(None)
    }
    /// Every regular file in `snap`, from the engine's metadata (no data is
    /// restored). Used by clean-point detection.
    fn list_files(&self, _snap: &Snapshot) -> Result<Vec<FileMeta>> {
        anyhow::bail!("listing files is not supported for {} repositories", self.kind())
    }
    /// Restore exactly these absolute file paths (literal paths, not
    /// patterns) from `snap` into `target`, in the usual layout.
    fn restore_files(
        &self,
        snap: &Snapshot,
        target: &Path,
        paths: &[String],
        timeout: Duration,
    ) -> Result<RestoreStats> {
        // No paths must not mean "everything".
        if paths.is_empty() {
            return Ok(RestoreStats::default());
        }
        self.restore(snap, target, paths, timeout)
    }
    /// Name of the in-toto digest algorithm that `Snapshot::id` is. Only
    /// `sha256` when the engine's ID really is a SHA-256 of the snapshot
    /// object (restic). Other engines use their own IDs, which an outside
    /// verifier cannot recompute, so the name says which scheme it is.
    fn id_digest(&self) -> &'static str {
        "sha256"
    }
}

pub fn from_source(src: &Source) -> Box<dyn Backend> {
    match src {
        Source::Restic(r) => Box::new(restic::Restic::new(r.clone())),
        Source::Kopia(k) => Box::new(kopia::Kopia::new(k.clone())),
        Source::Borg(b) => Box::new(borg::Borg::new(b.clone())),
    }
}

/// Decide whether a failed, locking read-only command means "credentials
/// cannot write" (`ReadOnly`), "the failure is something else" (`Unknown`).
/// Shared by engines whose read commands take a lock file.
///
/// The reason is the stderr line that explains the failure, not simply the
/// last line: borg ends a failure with a traceback and a platform dump.
pub fn classify_lock_failure(stderr: &str) -> WriteProbe {
    let refused = ["permission denied", "access denied", "accessdenied", "read-only", "forbidden", "403"];
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let last = lines.last().copied().unwrap_or("").to_string();
    let l = stderr.to_ascii_lowercase();
    if l.contains("lock") && refused.iter().any(|r| l.contains(r)) {
        let why = lines
            .iter()
            .find(|line| {
                let line = line.to_ascii_lowercase();
                line.contains("lock") && refused.iter().any(|r| line.contains(r))
            })
            .map_or(last, |s| s.to_string());
        WriteProbe::ReadOnly(why)
    } else {
        let why = lines
            .iter()
            .find(|line| {
                let line = line.to_ascii_lowercase();
                ["error", "fatal", "failed"].iter().any(|k| line.contains(k))
            })
            .map_or(last, |s| s.to_string());
        WriteProbe::Unknown(why)
    }
}

/// Snapshot IDs are interpolated into engine arguments, so accept only hex
/// of a plausible length. A leading `-` or a path separator is refused.
pub fn check_hex_id(id: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Read a password from an environment variable or a file (trailing newline
/// removed). Returns `None` when neither is configured.
pub fn read_secret(env: Option<&str>, file: Option<&Path>) -> Result<Option<String>> {
    if let Some(var) = env {
        return std::env::var(var).with_context(|| format!("password_env {var} is not set")).map(Some);
    }
    if let Some(f) = file {
        let s = std::fs::read_to_string(f).with_context(|| format!("reading password_file {}", f.display()))?;
        return Ok(Some(s.trim_end_matches(['\n', '\r']).to_string()));
    }
    Ok(None)
}

/// Make a repository location safe to log and sign.
///
/// Remote locations keep only the backend prefix and host; userinfo, the
/// path, query string and fragment are dropped, because any of them can
/// carry a token (`user:pass@`, `/<token>/repo`, `?sig=…`). Guessing which
/// part is secret would miss some. In their place goes a fingerprint,
/// `sha256:<16 hex>` of the full original string, so an auditor who knows the
/// real location can confirm it without the evidence revealing it. Local
/// filesystem paths are kept as-is.
pub fn redact_location(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let fingerprint = || format!("sha256:{}", &hex::encode(Sha256::digest(s.as_bytes()))[..16]);
    let strip_user = |host: &str| host.rsplit_once('@').map_or(host, |(_, h)| h).to_string();

    // `rest:https://u:p@host:8000/repo?x` -> `rest:https://host:8000/… sha256:…`
    if let Some(i) = s.find("://") {
        // Only a recognisable scheme may stand before `://` (`https`,
        // `rest:https`, `s3:http`); anything else is a noncanonical form whose
        // prefix could itself hold a secret, so record the fingerprint alone.
        let scheme_ok =
            |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
        if !s[..i].split(':').all(scheme_ok) || s[..i].split(':').count() > 2 {
            return format!("redacted {}", fingerprint());
        }
        let rest = &s[i + 3..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        return format!("{}://{}/… {}", &s[..i], strip_user(&rest[..end]), fingerprint());
    }
    // restic backend syntax without a URL: `s3:host/bucket`, `sftp:user@host:/p`,
    // `b2:bucket:path`, `rclone:remote:path`.
    if let Some((prefix, rest)) = s.split_once(':') {
        let is_backend = !prefix.is_empty()
            && prefix.len() > 1 // not a Windows drive letter
            && prefix.chars().all(|c| c.is_ascii_alphanumeric());
        if is_backend {
            let end = rest.find(['/', ':', '?', '#']).unwrap_or(rest.len());
            return format!("{prefix}:{}/… {}", strip_user(&rest[..end]), fingerprint());
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape of borg 1.2's stderr when it cannot create its lock file.
    const BORG_LOCK_FAILED: &str = "\
Failed to create/acquire the lock /r/lock.exclusive ([Errno 13] Permission denied: '/r/lock.exclusive.x.tmp').
Traceback (most recent call last):
  File \"/usr/lib/python3/dist-packages/borg/locking.py\", line 137, in acquire
    raise LockFailed(self.path, str(err)) from None
borg.locking.LockFailed: Failed to create/acquire the lock /r/lock.exclusive ([Errno 13] Permission denied).

Platform: Linux host 6.1.0 #1 SMP x86_64
Borg: 1.2.8  Python: CPython 3.12.3
sys.argv: ['/usr/bin/borg', 'list', '--last', '1', '--short', '/r']
SSH_ORIGINAL_COMMAND: None
";

    #[test]
    fn lock_failure_reason_is_the_explaining_line() {
        match classify_lock_failure(BORG_LOCK_FAILED) {
            WriteProbe::ReadOnly(why) => {
                assert!(why.starts_with("Failed to create/acquire the lock"), "{why}");
            }
            other => panic!("expected ReadOnly, got {other:?}"),
        }
        let other = "Repository /r does not exist.\nTraceback (most recent call last):\nborg.repository.Repository.\
                     DoesNotExist: error\n\nSSH_ORIGINAL_COMMAND: None\n";
        match classify_lock_failure(other) {
            WriteProbe::Unknown(why) => assert!(!why.contains("SSH_ORIGINAL_COMMAND"), "{why}"),
            p => panic!("expected Unknown, got {p:?}"),
        }
        // A one-line restic failure keeps that line.
        match classify_lock_failure("Fatal: wrong password or no key found") {
            WriteProbe::Unknown(why) => assert_eq!(why, "Fatal: wrong password or no key found"),
            p => panic!("expected Unknown, got {p:?}"),
        }
    }

    #[test]
    fn redacts_everything_but_backend_and_host() {
        let r = redact_location("rest:https://u:p@host:8000/repo");
        assert!(r.starts_with("rest:https://host:8000/… sha256:"), "{r}");
        for secret in [
            "rest:https://host/repo?token=s3cr3t",
            "rest:https://host/r#s3cr3t",
            "rest:https://host/s3cr3t@repo",
            "rest:https://host/s3cr3t/repo",
            "rest:https://host?sig=s3cr3t@def/r",
            "s3:s3.amazonaws.com/bucket/s3cr3t",
            "sftp:s3cr3t@backup-host:/srv/restic",
            "rclone:remote:s3cr3t/path",
            "weird:s3cr3t@x://host/r",
            "s3cr3t token://host/r",
        ] {
            let r = redact_location(secret);
            assert!(!r.contains("s3cr3t"), "{secret} -> {r}");
            assert!(r.contains(" sha256:"), "{secret} -> {r}");
        }
        assert_eq!(redact_location("s3:s3.amazonaws.com/b").split(' ').next(), Some("s3:s3.amazonaws.com/…"));
        // Same input, same fingerprint; different input, different one.
        assert_eq!(redact_location("s3:h/a"), redact_location("s3:h/a"));
        assert_ne!(redact_location("s3:h/a"), redact_location("s3:h/b"));
        assert!(redact_location("weird:s3cr3t@x://host/r").starts_with("redacted sha256:"));
        assert!(redact_location("s3:https://minio:9000/b").starts_with("s3:https://minio:9000/… "));
        assert_eq!(redact_location("/srv/restic"), "/srv/restic");
        assert_eq!(redact_location("C:/restic"), "C:/restic");
    }
}
