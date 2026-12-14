//! Content manifests: per-file SHA-256 digests captured at backup time
//! (`backdrill manifest DIR`, run right before the backup) and checked
//! against the restored files by the `manifest` check.
//!
//! Format: JSON lines in `DIR/.backdrill-manifest`. A header line, one line
//! per regular file (path relative to DIR, size, mtime, digest), and a
//! trailer with the counts, so a truncated manifest is detected.
//!
//! The verdict per file:
//! - digest matches: verified;
//! - digest differs but size and mtime are what the manifest recorded:
//!   **corrupted** (the bytes changed without a write; bit rot, a bad
//!   backend, a broken restore), a failure;
//! - digest differs and size or mtime differ: changed after the manifest was
//!   written (the application kept writing during the backup), reported;
//! - missing from the restore: a failure beyond `max_missing`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{sha256_file, Ctx};

pub const FILE_NAME: &str = ".backdrill-manifest";
const VERSION: u32 = 1;
const MAX_LINE: u64 = 64 * 1024;
const EXAMPLES: usize = 5;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    backdrill_manifest: u32,
    created: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    size: u64,
    mtime: (i64, u32),
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trailer {
    end: bool,
    files: u64,
    skipped: u64,
}

#[derive(Debug)]
pub struct Written {
    pub path: std::path::PathBuf,
    pub files: u64,
    pub bytes: u64,
    /// Entries that could not be recorded: non-regular files under DIR are
    /// not counted, but paths that are not valid UTF-8 are.
    pub skipped: u64,
    pub sha256: String,
}

/// Write `dir/.backdrill-manifest` atomically.
pub fn write(dir: &Path) -> Result<Written> {
    let dir = dir.canonicalize().with_context(|| format!("manifest directory {}", dir.display()))?;
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let out = dir.join(FILE_NAME);
    let mut tmp = tempfile::Builder::new().prefix(".backdrill-manifest.").tempfile_in(&dir)?;
    let mut w = std::io::BufWriter::new(tmp.as_file_mut());
    serde_json::to_writer(&mut w, &Header { backdrill_manifest: VERSION, created: Utc::now() })?;
    w.write_all(b"\n")?;
    let (mut files, mut bytes, mut skipped) = (0u64, 0u64, 0u64);
    let walk = walkdir::WalkDir::new(&dir).follow_links(false).sort_by_file_name();
    for e in walk {
        let e = e?;
        if !e.file_type().is_file() {
            continue;
        }
        let rel = e.path().strip_prefix(&dir).expect("under dir");
        let name = e.file_name().to_string_lossy();
        if rel == Path::new(FILE_NAME) || (e.depth() == 1 && name.starts_with(".backdrill-manifest.")) {
            continue;
        }
        let Some(rel) = rel.to_str() else {
            skipped += 1;
            continue;
        };
        // Metadata before hashing: if the file is rewritten while we hash it,
        // the recorded mtime is older than the content and the check reports
        // it as changed, not as corrupted.
        let m = e.metadata()?;
        let sha256 = match sha256_file(e.path()) {
            Ok(h) => h,
            // Deleted while we walked: not part of the backup either.
            Err(err)
                if err.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue
            }
            Err(err) => return Err(err.context(format!("hashing {}", e.path().display()))),
        };
        let entry = Entry { path: rel.to_string(), size: m.len(), mtime: (m.mtime(), m.mtime_nsec() as u32), sha256 };
        serde_json::to_writer(&mut w, &entry)?;
        w.write_all(b"\n")?;
        files += 1;
        bytes += m.len();
    }
    serde_json::to_writer(&mut w, &Trailer { end: true, files, skipped })?;
    w.write_all(b"\n")?;
    w.flush()?;
    drop(w);
    tmp.as_file().sync_all()?;
    let tmp_path = tmp.into_temp_path();
    std::fs::set_permissions(&tmp_path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    tmp_path.persist(&out)?;
    let sha256 = sha256_file(&out)?;
    Ok(Written { path: out, files, bytes, skipped, sha256 })
}

#[derive(Default)]
struct Tally {
    verified: u64,
    changed: Vec<String>,
    corrupted: Vec<String>,
    missing: Vec<String>,
    unsafe_paths: Vec<String>,
}

/// The `manifest` check.
pub fn check(ctx: &Ctx, path: &str, max_missing: u64) -> Result<String> {
    let file = ctx.resolve_file(path)?;
    let root = path.trim_end_matches('/').rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    let mut r = BufReader::new(std::fs::File::open(&file).with_context(|| format!("opening manifest {path}"))?);
    let mut line = Vec::new();
    let mut next = |r: &mut BufReader<std::fs::File>| -> Result<Option<Vec<u8>>> {
        line.clear();
        let n = std::io::Read::take(&mut *r, MAX_LINE).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(None);
        }
        if line.last() != Some(&b'\n') {
            bail!("manifest {path}: line too long or truncated");
        }
        Ok(Some(line.clone()))
    };
    let header: Header = match next(&mut r)? {
        Some(l) => serde_json::from_slice(&l).with_context(|| format!("manifest {path}: bad header"))?,
        None => bail!("manifest {path} is empty"),
    };
    if header.backdrill_manifest != VERSION {
        bail!("manifest {path}: unsupported version {}", header.backdrill_manifest);
    }
    let mut t = Tally::default();
    let mut seen = 0u64;
    let trailer = loop {
        let Some(l) = next(&mut r)? else { bail!("manifest {path} is truncated (no trailer)") };
        if let Ok(tr) = serde_json::from_slice::<Trailer>(&l) {
            break tr;
        }
        let e: Entry = serde_json::from_slice(&l).with_context(|| format!("manifest {path}: bad entry"))?;
        seen += 1;
        verify_entry(ctx, root, &e, &mut t);
    };
    if next(&mut r)?.is_some() {
        bail!("manifest {path}: data after the trailer");
    }
    if !trailer.end || trailer.files != seen {
        bail!("manifest {path}: trailer says {} files, found {seen}", trailer.files);
    }

    let lag = ctx.snapshot.time.signed_duration_since(header.created);
    let mut detail = format!(
        "{}/{seen} files match the manifest written {} before the snapshot",
        t.verified,
        humantime::format_duration(std::time::Duration::from_secs(lag.num_seconds().max(0) as u64))
    );
    if !t.changed.is_empty() {
        detail += &format!("; {} changed after it (not judged): {}", t.changed.len(), examples(&t.changed));
    }
    if trailer.skipped > 0 {
        detail += &format!("; {} non-UTF-8 path(s) were not recorded", trailer.skipped);
    }
    let mut problems = Vec::new();
    if !t.unsafe_paths.is_empty() {
        problems.push(format!(
            "{} unsafe path(s) in the manifest: {}",
            t.unsafe_paths.len(),
            examples(&t.unsafe_paths)
        ));
    }
    if !t.corrupted.is_empty() {
        problems.push(format!(
            "{} file(s) CORRUPTED (content differs, size and mtime unchanged): {}",
            t.corrupted.len(),
            examples(&t.corrupted)
        ));
    }
    if t.missing.len() as u64 > max_missing {
        problems.push(format!(
            "{} file(s) missing from the restore (max {max_missing}): {}",
            t.missing.len(),
            examples(&t.missing)
        ));
    } else if !t.missing.is_empty() {
        detail += &format!("; {} missing (allowed {max_missing})", t.missing.len());
    }
    if !problems.is_empty() {
        bail!("{}; {detail}", problems.join("; "));
    }
    Ok(detail)
}

fn verify_entry(ctx: &Ctx, root: &str, e: &Entry, t: &mut Tally) {
    let rel = Path::new(&e.path);
    if e.path.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        t.unsafe_paths.push(e.path.clone());
        return;
    }
    let snap_path = format!("{root}/{}", e.path);
    let p = match ctx.resolve(&snap_path) {
        Ok(p) => p,
        Err(_) => {
            // A symlink on the way: the file is not where the manifest says.
            t.corrupted.push(e.path.clone());
            return;
        }
    };
    let m = match std::fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(_) => {
            t.missing.push(e.path.clone());
            return;
        }
    };
    if !m.file_type().is_file() {
        t.corrupted.push(e.path.clone());
        return;
    }
    let same_meta = m.len() == e.size && same_mtime((m.mtime(), m.mtime_nsec() as u32), e.mtime);
    match sha256_file(&p) {
        Ok(h) if h.eq_ignore_ascii_case(&e.sha256) => t.verified += 1,
        Ok(_) if same_meta => t.corrupted.push(e.path.clone()),
        Ok(_) => t.changed.push(e.path.clone()),
        Err(_) => t.corrupted.push(e.path.clone()),
    }
}

/// Backup engines and file systems may keep mtimes at coarser precision
/// than the source; equal seconds and equal (or truncated) sub-seconds count.
fn same_mtime(restored: (i64, u32), recorded: (i64, u32)) -> bool {
    restored.0 == recorded.0 && (restored.1 == recorded.1 || restored.1 == 0 || restored.1 / 1000 == recorded.1 / 1000)
}

fn examples(v: &[String]) -> String {
    let mut s = v.iter().take(EXAMPLES).map(|p| format!("{p:?}")).collect::<Vec<_>>().join(", ");
    if v.len() > EXAMPLES {
        s += &format!(" (+{} more)", v.len() - EXAMPLES);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Snapshot;
    use crate::checks::run;
    use crate::policy::Check;

    fn setup() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("var/data");
        std::fs::create_dir_all(data.join("sub")).unwrap();
        for i in 0..10 {
            std::fs::write(data.join(format!("f{i}.txt")), format!("file {i}\n")).unwrap();
        }
        std::fs::write(data.join("sub/deep.bin"), [0u8, 1, 2, 3]).unwrap();
        (d, data)
    }

    fn check_at(root: &Path, max_missing: u64) -> crate::checks::CheckResult {
        let s = Snapshot { id: "0".repeat(64), time: Utc::now(), hostname: None, paths: vec![], tags: vec![] };
        let c = Ctx { restore_root: root, snapshot: &s, asset: "t", scratch: root };
        run(&Check::Manifest { path: "/var/data/.backdrill-manifest".into(), max_missing }, &c)
    }

    fn set_mtime(p: &Path, to: &Path) {
        let m = std::fs::metadata(to).unwrap().modified().unwrap();
        std::fs::File::options().write(true).open(p).unwrap().set_modified(m).unwrap();
    }

    #[test]
    fn round_trip_and_verdicts() {
        let (d, data) = setup();
        let w = write(&data).unwrap();
        assert_eq!(w.files, 11);
        let r = check_at(d.path(), 0);
        assert!(r.passed, "{}", r.detail);
        assert!(r.detail.starts_with("11/11 files match"), "{}", r.detail);
        // A second manifest run does not include the first.
        assert_eq!(write(&data).unwrap().files, 11);

        // Same size and mtime, different bytes: corruption.
        let f = data.join("f3.txt");
        let keep = data.join("keep");
        std::fs::copy(&f, &keep).unwrap();
        set_mtime(&keep, &f);
        std::fs::write(&f, "FILE 3\n").unwrap();
        set_mtime(&f, &keep);
        std::fs::remove_file(&keep).unwrap();
        let r = check_at(d.path(), 0);
        assert!(!r.passed && r.detail.contains("1 file(s) CORRUPTED") && r.detail.contains("f3.txt"), "{}", r.detail);

        // Written after the manifest (size differs): changed, not a failure.
        std::fs::write(&f, "file 3 rewritten later\n").unwrap();
        let r = check_at(d.path(), 0);
        assert!(r.passed && r.detail.contains("1 changed after it"), "{}", r.detail);

        // Missing.
        std::fs::remove_file(data.join("sub/deep.bin")).unwrap();
        let r = check_at(d.path(), 0);
        assert!(!r.passed && r.detail.contains("missing") && r.detail.contains("sub/deep.bin"), "{}", r.detail);
        assert!(check_at(d.path(), 1).passed);
    }

    #[test]
    fn tampered_manifests_fail() {
        let (d, data) = setup();
        write(&data).unwrap();
        let mf = data.join(FILE_NAME);
        let body = std::fs::read_to_string(&mf).unwrap();
        let lines: Vec<&str> = body.lines().collect();

        // Truncated: drop the trailer.
        std::fs::write(&mf, lines[..lines.len() - 1].join("\n") + "\n").unwrap();
        assert!(check_at(d.path(), 0).detail.contains("truncated"));
        // An entry dropped: the trailer count disagrees.
        let mut fewer = lines.clone();
        fewer.remove(2);
        std::fs::write(&mf, fewer.join("\n") + "\n").unwrap();
        assert!(check_at(d.path(), 0).detail.contains("trailer says 11"));
        // Path traversal.
        let evil = body.replacen("\"path\":\"f0.txt\"", "\"path\":\"../../../etc/passwd\"", 1);
        std::fs::write(&mf, evil).unwrap();
        let r = check_at(d.path(), 0);
        assert!(!r.passed && r.detail.contains("unsafe path"), "{}", r.detail);
    }

    #[test]
    fn symlinks_are_not_followed() {
        let (d, data) = setup();
        write(&data).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("deep.bin"), [0u8, 1, 2, 3]).unwrap();
        std::fs::remove_dir_all(data.join("sub")).unwrap();
        std::os::unix::fs::symlink(outside.path(), data.join("sub")).unwrap();
        let r = check_at(d.path(), 0);
        assert!(!r.passed && r.detail.contains("sub/deep.bin"), "{}", r.detail);
    }

    #[test]
    fn mtime_precision() {
        assert!(same_mtime((5, 123_456_789), (5, 123_456_789)));
        assert!(same_mtime((5, 123_456_000), (5, 123_456_789)));
        assert!(same_mtime((5, 0), (5, 123_456_789)));
        assert!(!same_mtime((6, 0), (5, 0)));
        assert!(!same_mtime((5, 100_000_000), (5, 200_000_000)));
    }
}
