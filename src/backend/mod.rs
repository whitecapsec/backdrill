//! Backup backends. Each one can list snapshots and restore one into a
//! scratch directory. The engine is pluggable; drills, checks and evidence
//! are backend-independent.

use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::policy::Source;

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
}

pub fn from_source(src: &Source) -> Box<dyn Backend> {
    match src {
        Source::Restic(r) => Box::new(restic::Restic::new(r.clone())),
    }
}

/// Make a repository location safe to log and sign: drop `user:pass@`
/// userinfo, and drop any query string or fragment entirely, since those
/// commonly carry tokens or signed-URL credentials (`?token=…`, `?sig=…`).
/// Dropping them all is deliberate: guessing which parameters are secret
/// would miss some.
pub fn redact_location(s: &str) -> String {
    let (base, had_extra) = match s.find(['?', '#']) {
        Some(i) => (&s[..i], true),
        None => (s, false),
    };
    let mut out = base.to_string();
    if let Some(scheme_end) = base.find("://") {
        let rest = &base[scheme_end + 3..];
        let host_end = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..host_end].rfind('@') {
            out = format!("{}://***@{}", &base[..scheme_end], &rest[at + 1..]);
        }
    }
    if had_extra {
        out.push_str("?***");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_userinfo() {
        assert_eq!(redact_location("rest:https://u:p@host:8000/repo"), "rest:https://***@host:8000/repo");
        assert_eq!(redact_location("s3:s3.amazonaws.com/bucket"), "s3:s3.amazonaws.com/bucket");
        assert_eq!(redact_location("/srv/restic"), "/srv/restic");
        assert_eq!(redact_location("rest:https://host/repo?token=s3cr3t&x=1"), "rest:https://host/repo?***");
        assert_eq!(redact_location("rest:https://u:p@host/r#frag-secret"), "rest:https://***@host/r?***");
        assert_eq!(redact_location("rest:https://host?sig=abc@def/r"), "rest:https://host?***");
    }
}
