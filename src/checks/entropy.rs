//! Ransomware heuristic: encrypted data looks like uniform random bytes
//! (Shannon entropy close to 8 bits/byte). Files that are compressed by
//! design are skipped, so a high ratio among the rest is a strong signal
//! that a snapshot captured already-encrypted data.

use std::io::Read;
use std::path::Path;

use anyhow::Result;

/// Extensions whose content is legitimately high-entropy.
const COMPRESSED: &[&str] = &[
    "7z", "aac", "avif", "br", "bz2", "cab", "crt", "deb", "docx", "enc", "flac", "gif", "gpg", "gz", "heic", "jar",
    "jpeg", "jpg", "key", "lz", "lz4", "lzma", "m4a", "mkv", "mov", "mp3", "mp4", "odt", "ogg", "opus", "pack", "pdf",
    "pem", "png", "pptx", "rar", "rpm", "tgz", "webm", "webp", "whl", "xlsx", "xz", "zip", "zst",
];
/// Files smaller than this say too little about their entropy.
pub const MIN_BYTES: usize = 512;
const READ_BYTES: usize = 64 * 1024;

#[derive(Debug, Default)]
pub struct Scan {
    pub sampled: usize,
    pub high: usize,
    pub examples: Vec<String>,
}

impl Scan {
    pub fn ratio(&self) -> f64 {
        if self.sampled == 0 {
            0.0
        } else {
            self.high as f64 / self.sampled as f64
        }
    }
}

pub fn shannon(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in bytes {
        counts[*b as usize] += 1;
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Is `path`'s extension one whose content is compressed by design?
pub fn compressed_by_design(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => COMPRESSED.contains(&ext.to_ascii_lowercase().as_str()),
        _ => false,
    }
}

/// Entropy of the first 64 KiB of a file, or `None` when it is smaller than
/// [`MIN_BYTES`].
pub fn file_entropy(path: &Path) -> Result<Option<f64>> {
    let mut buf = Vec::with_capacity(READ_BYTES);
    std::fs::File::open(path)?.take(READ_BYTES as u64).read_to_end(&mut buf)?;
    Ok((buf.len() >= MIN_BYTES).then(|| shannon(&buf)))
}

/// Sample up to `max_files` candidate files, spread evenly across the tree
/// in a stable (sorted) order so repeated runs examine the same files.
pub fn scan(root: &Path, threshold_bits: f64, max_files: usize) -> Result<Scan> {
    let mut candidates = Vec::new();
    for e in walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let e = e?;
        if !e.file_type().is_file() || e.metadata()?.len() < MIN_BYTES as u64 {
            continue;
        }
        if compressed_by_design(&e.path().to_string_lossy()) {
            continue;
        }
        candidates.push(e.into_path());
    }
    let step = (candidates.len() as f64 / max_files.max(1) as f64).max(1.0);
    let mut out = Scan::default();
    let mut i = 0.0;
    while (i as usize) < candidates.len() && out.sampled < max_files {
        let p = &candidates[i as usize];
        i += step;
        let mut buf = Vec::with_capacity(READ_BYTES);
        std::fs::File::open(p)?.take(READ_BYTES as u64).read_to_end(&mut buf)?;
        out.sampled += 1;
        if shannon(&buf) >= threshold_bits {
            out.high += 1;
            if out.examples.len() < 5 {
                out.examples.push(p.strip_prefix(root).unwrap_or(p).display().to_string());
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon(&[7u8; 1000]), 0.0);
        let mut r = vec![0u8; 65536];
        rand::thread_rng().fill_bytes(&mut r);
        assert!(shannon(&r) > 7.9);
        let text = "the quick brown fox jumps over the lazy dog ".repeat(100);
        assert!(shannon(text.as_bytes()) < 5.0);
    }

    #[test]
    fn flags_encrypted_files_skips_archives() {
        let d = tempfile::tempdir().unwrap();
        let mut r = vec![0u8; 4096];
        rand::thread_rng().fill_bytes(&mut r);
        std::fs::write(d.path().join("a.txt"), "hello world\n".repeat(100)).unwrap();
        std::fs::write(d.path().join("b.txt.locked"), &r).unwrap();
        std::fs::write(d.path().join("c.zip"), &r).unwrap();
        let s = scan(d.path(), 7.5, 100).unwrap();
        assert_eq!(s.sampled, 2);
        assert_eq!(s.high, 1);
        assert_eq!(s.examples, vec!["b.txt.locked"]);
    }

    #[test]
    fn compressed_extensions() {
        assert!(compressed_by_design("/a/b/photo.JPG"));
        assert!(!compressed_by_design("/a/b.zip/notes.txt"));
        assert!(!compressed_by_design("/a/.zip"));
        assert!(!compressed_by_design("/a/zip"));
    }
}
