//! Anchoring to a Rekor v2 transparency log.
//!
//! After each drill the anchor record (asset, sequence, ledger digest,
//! verdict) is signed with the runner key and logged in a Rekor v2 log as a
//! `hashedrekord` entry. Only three things leave the host: the SHA-512
//! digest of the anchor, an Ed25519ph signature over it and the runner's
//! public key. The anchor itself, and so the asset name and verdict, stays
//! in the receipt next to the ledger entry.
//!
//! The log returns an inclusion proof against a signed checkpoint. That is
//! the receipt: `verify` checks it offline, rebuilding the log leaf from the
//! anchor rather than trusting anything the log stored, so a receipt proves
//! the log committed to exactly this anchor, signed by this runner.
//!
//! What a receipt does not prove on its own: *when* (Rekor v2 entries carry
//! no timestamp; configure an RFC 3161 timestamp authority, see
//! [`crate::tsa`], and each receipt also holds a signed time), and that no newer
//! receipt existed (Rekor v2 has no search, so deleting the newest run and
//! its receipt is only caught by someone watching the log, e.g.
//! rekor-monitor, or by an additional write-once `dir` anchor).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::anchor::Anchor;
use crate::policy::{is_safe_name, RekorConfig};

/// Identifies the receipt file format.
pub const RECEIPT_TYPE: &str = "https://whitecapsec.com/attestations/rekor-receipt/v1";
/// Earlier names of the receipt format, still accepted when verifying.
pub const LEGACY_RECEIPT_TYPES: &[&str] = &["https://github.com/rootbid/fix-bt/rekor-receipt/v1"];
/// Receipt files sit next to the ledger entry they anchor.
pub const RECEIPT_SUFFIX: &str = ".rekor.json";

const KIND: &str = "hashedrekord";
const API_VERSION: &str = "0.0.2";
const KEY_DETAILS: &str = "PKIX_ED25519_PH";
const HASH_ALG: &str = "SHA2_512";
/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410); the 32-byte
/// key follows.
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// A receipt: the exact anchor bytes that were logged, and the log's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    #[serde(rename = "_type")]
    pub type_: String,
    /// The anchor, for people reading the file. `verify` uses `artifact`.
    pub anchor: Anchor,
    /// Base64 of the exact bytes whose SHA-512 was logged.
    pub artifact: String,
    pub log_url: String,
    /// The log's `TransparencyLogEntry`, as returned.
    pub transparency_log_entry: serde_json::Value,
    /// Base64 of an RFC 3161 `TimeStampToken` over the logged signature,
    /// when a timestamp authority is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

/// What a verified receipt establishes.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub anchor: Anchor,
    pub log_index: u64,
    pub tree_size: u64,
    /// The TSA's time, when the receipt has a timestamp and a TSA chain is
    /// trusted.
    pub time: Option<chrono::DateTime<chrono::Utc>>,
}

/// A log's identity: checkpoint origin and Ed25519 checkpoint key.
#[derive(Debug, Clone)]
pub struct LogKey {
    pub origin: String,
    pub key: VerifyingKey,
    /// Pinned timestamp-authority chain. With it, receipt timestamps are
    /// verified (a bad one fails the receipt); without it they are ignored.
    pub tsa: Option<crate::tsa::TsaTrust>,
}

impl LogKey {
    pub fn load(cfg: &RekorConfig) -> Result<Self> {
        let origin = match &cfg.origin {
            Some(o) => o.clone(),
            None => host_of(&cfg.url)?,
        };
        let pem = std::fs::read_to_string(&cfg.log_public_key)
            .with_context(|| format!("reading Rekor log key {}", cfg.log_public_key.display()))?;
        let key = parse_ed25519_pem(&pem).with_context(|| format!("{}", cfg.log_public_key.display()))?;
        let tsa = cfg.tsa.as_ref().map(|t| crate::tsa::TsaTrust::load(&t.cert_chain)).transpose()?;
        Ok(LogKey { origin, key, tsa })
    }
}

/// Only http(s) URLs, no credentials or query in them.
pub fn validate_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .context("must start with https:// (or http:// for a local test log)")?;
    ensure!(!rest.is_empty(), "has no host");
    ensure!(!rest.contains(['@', '?', '#', ' ']), "must not contain credentials, a query or a fragment");
    Ok(())
}

fn host_of(url: &str) -> Result<String> {
    validate_url(url)?;
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let host = rest.split(['/', ':']).next().unwrap_or("");
    ensure!(!host.is_empty(), "no host in {url:?}");
    Ok(host.to_string())
}

/// Parse a PEM `PUBLIC KEY` holding an Ed25519 SubjectPublicKeyInfo.
pub fn parse_ed25519_pem(pem: &str) -> Result<VerifyingKey> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "-----BEGIN PUBLIC KEY-----")
        .skip(1)
        .take_while(|l| *l != "-----END PUBLIC KEY-----")
        .collect();
    ensure!(!b64.is_empty(), "no PEM PUBLIC KEY block");
    let der = B64.decode(b64).context("PEM body is not base64")?;
    ensure!(
        der.len() == 44 && der[..12] == ED25519_SPKI_PREFIX,
        "not an Ed25519 public key (only Ed25519 checkpoint keys are supported)"
    );
    Ok(VerifyingKey::from_bytes(der[12..].try_into().expect("32 bytes"))?)
}

pub fn spki_der(vk: &VerifyingKey) -> Vec<u8> {
    let mut v = ED25519_SPKI_PREFIX.to_vec();
    v.extend_from_slice(vk.as_bytes());
    v
}

/// The bytes that get logged: the anchor as compact JSON (struct field
/// order is fixed, so this is deterministic).
pub fn artifact_bytes(anchor: &Anchor) -> Vec<u8> {
    serde_json::to_vec(anchor).expect("anchor serializes")
}

fn sign_ph(sk: &SigningKey, artifact: &[u8]) -> Signature {
    // Ed25519ph needs ed25519-dalek's own SHA-512 (its digest generation).
    use ed25519_dalek::ed25519::signature::digest::Digest as _;
    sk.sign_prehashed(ed25519_dalek::Sha512::new().chain_update(artifact), None).expect("no context, cannot fail")
}

/// The log entry as Rekor canonicalizes it (protojson, then RFC 8785 JSON
/// canonicalization: sorted keys, no whitespace). Every value is base64 or
/// a fixed enum name, so nothing needs escaping.
fn canonical_body(digest: &[u8], signature: &[u8], spki: &[u8]) -> Vec<u8> {
    format!(
        concat!(
            r#"{{"apiVersion":"{}","kind":"{}","spec":{{"hashedRekordV002":{{"#,
            r#""data":{{"algorithm":"{}","digest":"{}"}},"#,
            r#""signature":{{"content":"{}","verifier":{{"keyDetails":"{}","publicKey":{{"rawBytes":"{}"}}}}}}}}}}}}"#
        ),
        API_VERSION,
        KIND,
        HASH_ALG,
        B64.encode(digest),
        B64.encode(signature),
        KEY_DETAILS,
        B64.encode(spki)
    )
    .into_bytes()
}

fn leaf_hash(data: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update([0u8]).chain_update(data).finalize().into()
}

fn node_hash(l: &[u8], r: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update([1u8]).chain_update(l).chain_update(r).finalize().into()
}

/// RFC 9162 section 2.1.3.2: verify an inclusion proof.
pub fn verify_inclusion(index: u64, size: u64, leaf: &[u8; 32], proof: &[[u8; 32]], root: &[u8; 32]) -> bool {
    if index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                loop {
                    fn_ >>= 1;
                    sn >>= 1;
                    if fn_ & 1 == 1 || fn_ == 0 {
                        break;
                    }
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &r == root
}

/// A verified C2SP checkpoint.
#[derive(Debug, PartialEq)]
pub struct Checkpoint {
    pub size: u64,
    pub root: [u8; 32],
}

/// Verify a C2SP signed note (tlog-checkpoint) with an Ed25519 key and
/// return its tree size and root hash. Signature lines from other keys
/// (witnesses) are ignored; one from the log key is required.
pub fn verify_checkpoint(note: &str, log: &LogKey) -> Result<Checkpoint> {
    let (text, sigs) = note.split_once("\n\n").context("checkpoint has no signature block")?;
    let text = format!("{text}\n");
    let mut lines = text.lines();
    let origin = lines.next().unwrap_or("");
    ensure!(origin == log.origin, "checkpoint origin {origin:?}, expected {:?}", log.origin);
    let size: u64 = lines.next().unwrap_or("").parse().context("checkpoint tree size")?;
    let root: [u8; 32] = B64
        .decode(lines.next().unwrap_or(""))
        .context("checkpoint root hash")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("checkpoint root hash is not 32 bytes"))?;

    let mut id_input = log.origin.as_bytes().to_vec();
    id_input.push(b'\n');
    id_input.push(0x01); // C2SP signed-note signature type: Ed25519
    id_input.extend_from_slice(log.key.as_bytes());
    let key_id: [u8; 4] = Sha256::digest(&id_input)[..4].try_into().expect("4 bytes");

    for line in sigs.lines() {
        let Some(rest) = line.strip_prefix("\u{2014} ") else { continue };
        let Some((name, b64)) = rest.split_once(' ') else { continue };
        if name != log.origin {
            continue;
        }
        let Ok(raw) = B64.decode(b64) else { continue };
        if raw.len() != 68 || raw[..4] != key_id {
            continue;
        }
        let sig = Signature::from_bytes(raw[4..].try_into().expect("64 bytes"));
        log.key.verify_strict(text.as_bytes(), &sig).context("checkpoint signature does not verify")?;
        return Ok(Checkpoint { size, root });
    }
    bail!("checkpoint carries no signature from the log key ({})", log.origin)
}

// The fields of a TransparencyLogEntry that verification needs. protojson
// writes int64 as strings and bytes as base64.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tle {
    log_index: String,
    kind_version: KindVersion,
    inclusion_proof: InclusionProof,
    canonicalized_body: String,
}

#[derive(Deserialize)]
struct KindVersion {
    kind: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionProof {
    log_index: String,
    #[serde(default)]
    hashes: Vec<String>,
    checkpoint: CheckpointEnvelope,
}

#[derive(Deserialize)]
struct CheckpointEnvelope {
    envelope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Body {
    spec: BodySpec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BodySpec {
    hashed_rekord_v002: BodyEntry,
}

#[derive(Deserialize)]
struct BodyEntry {
    signature: BodySignature,
}

#[derive(Deserialize)]
struct BodySignature {
    content: String,
}

/// Verify a receipt offline. `runner_keys` are the trusted evidence keys;
/// the logged signature must come from one of them.
pub fn verify_receipt(r: &Receipt, runner_keys: &[VerifyingKey], log: &LogKey) -> Result<Verified> {
    ensure!(
        r.type_ == RECEIPT_TYPE || LEGACY_RECEIPT_TYPES.contains(&r.type_.as_str()),
        "not a backdrill Rekor receipt ({:?})",
        r.type_
    );
    let artifact = B64.decode(&r.artifact).context("receipt artifact is not base64")?;
    let anchor: Anchor = serde_json::from_slice(&artifact).context("receipt artifact is not an anchor")?;
    ensure!(anchor == r.anchor, "receipt's readable anchor differs from its logged artifact");
    ensure!(artifact == artifact_bytes(&anchor), "receipt artifact is not in canonical form");

    let tle: Tle = serde_json::from_value(r.transparency_log_entry.clone()).context("parsing log entry")?;
    ensure!(
        tle.kind_version.kind == KIND && tle.kind_version.version == API_VERSION,
        "log entry is {} {}, expected {KIND} {API_VERSION}",
        tle.kind_version.kind,
        tle.kind_version.version
    );
    let log_index: u64 = tle.log_index.parse().context("log index")?;
    let proof_index: u64 = tle.inclusion_proof.log_index.parse().context("proof log index")?;
    ensure!(log_index == proof_index, "entry log index {log_index} differs from proof index {proof_index}");

    // Only the signature is taken from the stored body; the leaf is rebuilt
    // from the anchor so the receipt cannot vouch for anything else.
    let body: Body = serde_json::from_slice(&B64.decode(&tle.canonicalized_body).context("canonicalized body")?)
        .context("parsing canonicalized body")?;
    let sig_bytes = B64.decode(&body.spec.hashed_rekord_v002.signature.content).context("signature")?;
    let sig = Signature::from_slice(&sig_bytes).context("signature is not 64 bytes")?;
    let signer = runner_keys
        .iter()
        .find(|k| {
            use ed25519_dalek::ed25519::signature::digest::Digest as _;
            k.verify_prehashed_strict(ed25519_dalek::Sha512::new().chain_update(&artifact), None, &sig).is_ok()
        })
        .context("logged signature is not from a trusted runner key")?;
    let digest = Sha512::digest(&artifact);
    let leaf = leaf_hash(&canonical_body(&digest, &sig_bytes, &spki_der(signer)));

    let cp = verify_checkpoint(&tle.inclusion_proof.checkpoint.envelope, log)?;
    let hashes: Vec<[u8; 32]> = tle
        .inclusion_proof
        .hashes
        .iter()
        .map(|h| {
            B64.decode(h).context("proof hash")?.try_into().map_err(|_| anyhow::anyhow!("proof hash is not 32 bytes"))
        })
        .collect::<Result<_>>()?;
    ensure!(
        verify_inclusion(log_index, cp.size, &leaf, &hashes, &cp.root),
        "inclusion proof does not verify: the log did not commit to this anchor"
    );
    let time = match (&log.tsa, &r.timestamp) {
        (Some(trust), Some(token)) => {
            let token = B64.decode(token).context("receipt timestamp is not base64")?;
            Some(crate::tsa::verify_token(&token, &sig_bytes, trust).context("receipt timestamp")?)
        }
        _ => None,
    };
    Ok(Verified { anchor, log_index, tree_size: cp.size, time })
}

/// The signature a receipt logged (what its timestamp covers).
fn logged_signature(r: &Receipt) -> Result<Vec<u8>> {
    let tle: Tle = serde_json::from_value(r.transparency_log_entry.clone()).context("parsing log entry")?;
    let body: Body = serde_json::from_slice(&B64.decode(&tle.canonicalized_body).context("canonicalized body")?)
        .context("parsing canonicalized body")?;
    B64.decode(&body.spec.hashed_rekord_v002.signature.content).context("signature")
}

/// Get an RFC 3161 timestamp over the receipt's logged signature and store
/// it in the receipt. Returns the TSA's time.
pub fn add_timestamp(
    r: &mut Receipt,
    cfg: &crate::policy::TsaConfig,
    trust: &crate::tsa::TsaTrust,
) -> Result<chrono::DateTime<chrono::Utc>> {
    let sig = logged_signature(r)?;
    let (token, time) = crate::tsa::stamp(cfg, trust, &sig)?;
    r.timestamp = Some(B64.encode(token));
    Ok(time)
}

/// Log an anchor and return its receipt, verified before it is returned so
/// a misconfigured log or key fails the run instead of writing a useless
/// receipt.
pub fn publish(cfg: &RekorConfig, log: &LogKey, anchor: &Anchor, sk: &SigningKey) -> Result<Receipt> {
    let artifact = artifact_bytes(anchor);
    let sig = sign_ph(sk, &artifact);
    let request = serde_json::json!({
        "hashedRekordRequestV002": {
            "digest": B64.encode(Sha512::digest(&artifact)),
            "signature": {
                "content": B64.encode(sig.to_bytes()),
                "verifier": {
                    "publicKey": { "rawBytes": B64.encode(spki_der(&sk.verifying_key())) },
                    "keyDetails": KEY_DETAILS,
                },
            },
        },
    });
    let url = format!("{}/api/v2/log/entries", cfg.url.trim_end_matches('/'));
    let timeout = cfg.timeout.unwrap_or(Duration::from_secs(60));
    let agent = agent(timeout);
    let mut resp = agent.post(&url).send_json(&request).with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let body = resp.body_mut().read_to_vec().context("reading Rekor response")?;
    if !status.is_success() {
        let msg = String::from_utf8_lossy(&body);
        bail!("Rekor answered {status}: {}", msg.trim().chars().take(300).collect::<String>());
    }
    let entry: serde_json::Value = serde_json::from_slice(&body).context("Rekor response is not JSON")?;
    let receipt = Receipt {
        type_: RECEIPT_TYPE.into(),
        anchor: anchor.clone(),
        artifact: B64.encode(&artifact),
        log_url: cfg.url.clone(),
        transparency_log_entry: entry,
        timestamp: None,
    };
    verify_receipt(&receipt, &[sk.verifying_key()], log).context("the log's receipt does not verify")?;
    Ok(receipt)
}

pub(crate) fn agent(timeout: Duration) -> ureq::Agent {
    // ring has no post-quantum key exchange, which is why rustls deprecates
    // it. That does not matter here: everything sent to the log is public by
    // design, and a receipt is trusted because its signed checkpoint and
    // inclusion proof verify, not because of TLS. ring keeps the static
    // musl release builds free of a C/CMake crypto library.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(provider))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .user_agent(concat!("backdrill/", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent()
}

/// Path of the receipt for ledger entry `entry` (`<seq>-<run>.dsse.json`).
pub fn receipt_path(entry: &Path) -> PathBuf {
    let name = entry.file_name().unwrap_or_default().to_string_lossy();
    let stem = name.strip_suffix(".dsse.json").unwrap_or(&name);
    entry.with_file_name(format!("{stem}{RECEIPT_SUFFIX}"))
}

/// Write a receipt next to its ledger entry; never overwrites one.
pub fn write_receipt(entry: &Path, r: &Receipt) -> Result<PathBuf> {
    use std::io::Write;
    let path = receipt_path(entry);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("writing receipt {}", path.display()))?;
    f.write_all(&serde_json::to_vec_pretty(r)?)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(path)
}

/// Verify every receipt for `asset` in a ledger directory and return what
/// they establish, oldest first, ready for [`crate::anchor::check`].
pub fn verified_anchors(
    ledger_dir: &Path,
    asset: &str,
    runner_keys: &[VerifyingKey],
    log: &LogKey,
) -> Result<Vec<Verified>> {
    ensure!(is_safe_name(asset), "unsafe asset name {asset:?}");
    let dir = ledger_dir.join(asset);
    let mut out: Vec<Verified> = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with(RECEIPT_SUFFIX))
        .collect();
    paths.sort();
    for p in paths {
        let r: Receipt =
            serde_json::from_slice(&std::fs::read(&p)?).with_context(|| format!("parsing receipt {}", p.display()))?;
        let v = verify_receipt(&r, runner_keys, log).with_context(|| format!("receipt {}", p.display()))?;
        ensure!(v.anchor.asset == asset, "receipt {} is for asset {:?}", p.display(), v.anchor.asset);
        out.push(v);
    }
    out.sort_by_key(|v| v.anchor.sequence);
    // Later runs cannot carry earlier trusted times.
    let stamped: Vec<&Verified> = out.iter().filter(|v| v.time.is_some()).collect();
    for w in stamped.windows(2) {
        ensure!(
            w[1].time >= w[0].time,
            "receipt for sequence {} is timestamped before sequence {}'s",
            w[1].anchor.sequence,
            w[0].anchor.sequence
        );
    }
    for w in out.windows(2) {
        let ((a, ia), (b, ib)) = ((&w[0].anchor, w[0].log_index), (&w[1].anchor, w[1].log_index));
        ensure!(a.sequence != b.sequence, "two receipts for sequence {}", a.sequence);
        ensure!(
            ib > ia,
            "receipt for sequence {} has log index {ib}, not after sequence {}'s {ia}: receipts were reordered",
            b.sequence,
            a.sequence
        );
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::Verdict;
    use chrono::Utc;

    /// Reference Merkle tree (RFC 9162) for tests: root and inclusion path.
    fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => Sha256::digest([]).into(),
            1 => leaves[0],
            n => {
                let k = largest_pow2_below(n);
                node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
            }
        }
    }

    fn largest_pow2_below(n: usize) -> usize {
        let mut k = 1;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    fn path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if n <= 1 {
            return vec![];
        }
        let k = largest_pow2_below(n);
        if m < k {
            let mut p = path(m, &leaves[..k]);
            p.push(mth(&leaves[k..]));
            p
        } else {
            let mut p = path(m - k, &leaves[k..]);
            p.push(mth(&leaves[..k]));
            p
        }
    }

    #[test]
    fn inclusion_proofs_match_reference_tree() {
        for size in 1..=33usize {
            let leaves: Vec<[u8; 32]> = (0..size).map(|i| leaf_hash(&i.to_le_bytes())).collect();
            let root = mth(&leaves);
            for i in 0..size {
                let p = path(i, &leaves);
                assert!(verify_inclusion(i as u64, size as u64, &leaves[i], &p, &root), "size {size} index {i}");
                // Wrong index, wrong leaf, truncated proof: all rejected.
                if size > 1 {
                    let other = (i + 1) % size;
                    assert!(!verify_inclusion(other as u64, size as u64, &leaves[i], &p, &root));
                    assert!(!verify_inclusion(i as u64, size as u64, &leaves[other], &p, &root));
                    assert!(!verify_inclusion(i as u64, size as u64, &leaves[i], &p[..p.len() - 1], &root));
                }
            }
            assert!(!verify_inclusion(size as u64, size as u64, &leaves[0], &[], &root));
        }
    }

    /// A tiny in-memory Rekor log for tests: it signs checkpoints like the
    /// real one and returns TransparencyLogEntry JSON.
    pub(crate) struct FakeLog {
        pub key: SigningKey,
        pub origin: String,
        pub bodies: Vec<Vec<u8>>,
    }

    impl FakeLog {
        pub fn new() -> Self {
            FakeLog { key: crate::attest::generate_key(), origin: "rekor-test".into(), bodies: vec![] }
        }

        pub fn log_key(&self) -> LogKey {
            LogKey { origin: self.origin.clone(), key: self.key.verifying_key(), tsa: None }
        }

        pub fn checkpoint(&self, size: usize, root: &[u8; 32]) -> String {
            use ed25519_dalek::Signer;
            let text = format!("{}\n{size}\n{}\n", self.origin, B64.encode(root));
            let mut id_input = self.origin.as_bytes().to_vec();
            id_input.push(b'\n');
            id_input.push(0x01);
            id_input.extend_from_slice(self.key.verifying_key().as_bytes());
            let mut sig = Sha256::digest(&id_input)[..4].to_vec();
            sig.extend_from_slice(&self.key.sign(text.as_bytes()).to_bytes());
            format!("{text}\n\u{2014} {} {}\n", self.origin, B64.encode(sig))
        }

        /// Log an anchor signed by `sk`; returns the receipt.
        pub fn log(&mut self, anchor: &Anchor, sk: &SigningKey) -> Receipt {
            let artifact = artifact_bytes(anchor);
            let sig = sign_ph(sk, &artifact).to_bytes();
            let body = canonical_body(&Sha512::digest(&artifact), &sig, &spki_der(&sk.verifying_key()));
            Receipt {
                type_: RECEIPT_TYPE.into(),
                anchor: anchor.clone(),
                artifact: B64.encode(&artifact),
                log_url: "http://fake".into(),
                transparency_log_entry: self.append(body),
                timestamp: None,
            }
        }

        /// Append a canonical body; returns its TransparencyLogEntry JSON.
        pub fn append(&mut self, body: Vec<u8>) -> serde_json::Value {
            self.bodies.push(body.clone());
            let leaves: Vec<[u8; 32]> = self.bodies.iter().map(|b| leaf_hash(b)).collect();
            let idx = leaves.len() - 1;
            let root = mth(&leaves);
            let entry = serde_json::json!({
                "logIndex": idx.to_string(),
                "logId": {"keyId": "test"},
                "kindVersion": {"kind": KIND, "version": API_VERSION},
                "integratedTime": "0",
                "inclusionProof": {
                    "logIndex": idx.to_string(),
                    "rootHash": B64.encode(root),
                    "treeSize": leaves.len().to_string(),
                    "hashes": path(idx, &leaves).iter().map(|h| B64.encode(h)).collect::<Vec<_>>(),
                    "checkpoint": {"envelope": self.checkpoint(leaves.len(), &root)},
                },
                "canonicalizedBody": B64.encode(&body),
            });
            entry
        }
    }

    /// Serve one HTTP request on 127.0.0.1 with `respond(request_body)`,
    /// returning the base URL.
    fn serve_once(respond: impl FnOnce(&[u8]) -> (u16, String) + Send + 'static) -> String {
        serve_once_bytes(move |b| {
            let (s, t) = respond(b);
            (s, t.into_bytes())
        })
    }

    pub(crate) fn serve_once_bytes(respond: impl FnOnce(&[u8]) -> (u16, Vec<u8>) + Send + 'static) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let (status, data) = respond(&body);
            let mut w = stream;
            write!(
                w,
                "HTTP/1.1 {status} X\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            )
            .unwrap();
            w.write_all(&data).unwrap();
        });
        url
    }

    /// Rebuild the canonical body a real log would store from a request.
    fn body_from_request(req: &[u8]) -> Vec<u8> {
        let v: serde_json::Value = serde_json::from_slice(req).unwrap();
        let h = &v["hashedRekordRequestV002"];
        assert_eq!(h["signature"]["verifier"]["keyDetails"], KEY_DETAILS);
        let b = |x: &serde_json::Value| B64.decode(x.as_str().unwrap()).unwrap();
        canonical_body(
            &b(&h["digest"]),
            &b(&h["signature"]["content"]),
            &b(&h["signature"]["verifier"]["publicKey"]["rawBytes"]),
        )
    }

    fn cfg_for(url: String, log: &FakeLog, dir: &Path) -> RekorConfig {
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            B64.encode(spki_der(&log.key.verifying_key()))
        );
        let key = dir.join("log.pub");
        std::fs::write(&key, pem).unwrap();
        RekorConfig {
            url,
            log_public_key: key,
            origin: Some(log.origin.clone()),
            timeout: Some(Duration::from_secs(5)),
            tsa: None,
        }
    }

    #[test]
    fn receipts_carry_verified_timestamps() {
        use crate::tsa::tests::TestTsa;
        let d = tempfile::tempdir().unwrap();
        let tsa = std::sync::Arc::new(TestTsa::new(false, true));
        let trust = tsa.trust();
        let mut fake = FakeLog::new();
        let sk = crate::attest::generate_key();

        // Stamp over HTTP like a real run: the TSA answers with openssl.
        let mut stamped = Vec::new();
        for seq in 1..=2 {
            let mut r = fake.log(&anchor(seq), &sk);
            let responder = tsa.clone();
            let url = serve_once_bytes(move |req| (200, responder.reply(req)));
            let cfg = crate::policy::TsaConfig { url, cert_chain: tsa.chain.clone(), timeout: None };
            let t = add_timestamp(&mut r, &cfg, &trust).unwrap();
            assert!((Utc::now() - t).num_seconds().abs() < 120);
            stamped.push(r);
        }

        let mut log = fake.log_key();
        // Without a trusted chain, timestamps are ignored.
        assert_eq!(verify_receipt(&stamped[0], &[sk.verifying_key()], &log).unwrap().time, None);
        log.tsa = Some(trust.clone());
        let v = verify_receipt(&stamped[0], &[sk.verifying_key()], &log).unwrap();
        assert!(v.time.is_some());

        // A receipt whose timestamp covers another signature is refused.
        let mut swapped = stamped[0].clone();
        swapped.timestamp = stamped[1].timestamp.clone();
        let e = verify_receipt(&swapped, &[sk.verifying_key()], &log).unwrap_err();
        assert!(format!("{e:#}").contains("different message"), "{e:#}");
        // As is one from a TSA that is not pinned.
        let mut wrong = log.clone();
        wrong.tsa = Some(TestTsa::new(false, true).trust());
        assert!(verify_receipt(&stamped[0], &[sk.verifying_key()], &wrong).is_err());

        // verified_anchors reports the times.
        let asset_dir = d.path().join("db");
        std::fs::create_dir_all(&asset_dir).unwrap();
        for (i, r) in stamped.iter().enumerate() {
            write_receipt(&asset_dir.join(format!("{:08}-x.dsse.json", i + 1)), r).unwrap();
        }
        let v = verified_anchors(d.path(), "db", &[sk.verifying_key()], &log).unwrap();
        assert!(v.iter().all(|v| v.time.is_some()) && v[1].time >= v[0].time);

        // A TSA that is down: the error says so (the run keeps the receipt).
        let mut r = fake.log(&anchor(3), &sk);
        let url = serve_once_bytes(|_| (503, b"down".to_vec()));
        let cfg = crate::policy::TsaConfig { url, cert_chain: tsa.chain.clone(), timeout: None };
        let e = add_timestamp(&mut r, &cfg, &trust).unwrap_err();
        assert!(format!("{e:#}").contains("503"), "{e:#}");
        assert!(r.timestamp.is_none());
    }

    #[test]
    fn publish_over_http_and_reject_bad_logs() {
        let d = tempfile::tempdir().unwrap();
        let sk = crate::attest::generate_key();

        // An honest log: the receipt verifies and is written next to the entry.
        let log = std::sync::Arc::new(std::sync::Mutex::new(FakeLog::new()));
        let l2 = log.clone();
        let url = serve_once(move |req| {
            let entry = l2.lock().unwrap().append(body_from_request(req));
            (201, entry.to_string())
        });
        let cfg = cfg_for(url, &log.lock().unwrap(), d.path());
        let lk = LogKey::load(&cfg).unwrap();
        let r = publish(&cfg, &lk, &anchor(1), &sk).unwrap();
        let entry = d.path().join("00000001-abc.dsse.json");
        let p = write_receipt(&entry, &r).unwrap();
        assert!(p.to_string_lossy().ends_with("00000001-abc.rekor.json"));
        assert!(write_receipt(&entry, &r).is_err(), "receipts are never overwritten");

        // The log refuses the entry: its message reaches the operator.
        let url = serve_once(|_| (400, r#"{"code":3,"message":"unsupported key"}"#.into()));
        let cfg2 = cfg_for(url, &log.lock().unwrap(), d.path());
        let e = publish(&cfg2, &lk, &anchor(2), &sk).unwrap_err();
        assert!(format!("{e:#}").contains("400") && format!("{e:#}").contains("unsupported key"), "{e:#}");

        // The log answers with a receipt for something else: rejected.
        let l3 = log.clone();
        let url = serve_once(move |_| {
            let entry = l3.lock().unwrap().append(b"{\"other\":1}".to_vec());
            (201, entry.to_string())
        });
        let cfg3 = cfg_for(url, &log.lock().unwrap(), d.path());
        let e = publish(&cfg3, &lk, &anchor(3), &sk).unwrap_err();
        assert!(format!("{e:#}").contains("does not verify"), "{e:#}");
    }

    pub(crate) fn anchor(seq: u64) -> Anchor {
        Anchor {
            asset: "db".into(),
            sequence: seq,
            digest: format!("sha256:{:064x}", seq),
            finished_at: Utc::now(),
            verdict: Verdict::Fail,
            keyid: "k".into(),
        }
    }

    #[test]
    fn receipts_verify_and_tampering_is_caught() {
        let mut log = FakeLog::new();
        let sk = crate::attest::generate_key();
        let vk = sk.verifying_key();
        let mut receipts = vec![];
        for seq in 1..=5 {
            receipts.push(log.log(&anchor(seq), &sk));
        }
        // Older receipts carry older checkpoints; each verifies on its own.
        for (i, r) in receipts.iter().enumerate() {
            let v = verify_receipt(r, &[vk], &log.log_key()).unwrap();
            assert_eq!((v.anchor.sequence, v.log_index), (i as u64 + 1, i as u64));
        }
        let r = &receipts[2];

        // A different anchor under the same log entry.
        let mut t = r.clone();
        let mut a = anchor(3);
        a.verdict = Verdict::Pass;
        t.artifact = B64.encode(artifact_bytes(&a));
        t.anchor = a;
        assert!(verify_receipt(&t, &[vk], &log.log_key()).is_err());

        // Readable anchor edited, artifact untouched.
        let mut t = r.clone();
        t.anchor.verdict = Verdict::Pass;
        assert!(verify_receipt(&t, &[vk], &log.log_key()).unwrap_err().to_string().contains("differs"));

        // Untrusted runner key, wrong log key, wrong origin.
        let other = crate::attest::generate_key().verifying_key();
        assert!(verify_receipt(r, &[other], &log.log_key()).is_err());
        let mut lk = log.log_key();
        lk.key = other;
        assert!(verify_receipt(r, &[vk], &lk).is_err());
        let mut lk = log.log_key();
        lk.origin = "elsewhere".into();
        assert!(verify_receipt(r, &[vk], &lk).is_err());

        // Proof claims another log index.
        let mut t = r.clone();
        t.transparency_log_entry["logIndex"] = "1".into();
        t.transparency_log_entry["inclusionProof"]["logIndex"] = "1".into();
        assert!(verify_receipt(&t, &[vk], &log.log_key()).is_err());

        // Checkpoint text edited after signing.
        let mut t = r.clone();
        let env = t.transparency_log_entry["inclusionProof"]["checkpoint"]["envelope"].as_str().unwrap();
        let forged = env.replacen("\n3\n", "\n4\n", 1);
        t.transparency_log_entry["inclusionProof"]["checkpoint"]["envelope"] = forged.into();
        assert!(verify_receipt(&t, &[vk], &log.log_key()).is_err());
    }

    #[test]
    fn checkpoint_ignores_witness_lines_and_needs_the_log_signature() {
        let log = FakeLog::new();
        let root = [7u8; 32];
        let cp = log.checkpoint(9, &root);
        let with_witness = format!("{cp}\u{2014} witness.example AAAAAAAA\n");
        assert_eq!(verify_checkpoint(&with_witness, &log.log_key()).unwrap(), Checkpoint { size: 9, root });
        let unsigned = cp.split("\n\n").next().unwrap().to_string() + "\n\n";
        assert!(verify_checkpoint(&unsigned, &log.log_key()).is_err());
    }

    /// Against a real Rekor v2 log, when one is configured:
    /// BACKDRILL_REKOR_URL, BACKDRILL_REKOR_LOG_KEY (PEM) and
    /// BACKDRILL_REKOR_ORIGIN. The rekor-tiles POSIX docker compose gives
    /// http://localhost:3003, tests/testdata/pki/ed25519-pub-key.pem and
    /// `rekor-local`.
    #[test]
    fn publishes_to_a_live_log() {
        let Ok(url) = std::env::var("BACKDRILL_REKOR_URL") else {
            eprintln!("skipping: BACKDRILL_REKOR_URL not set");
            return;
        };
        let cfg = RekorConfig {
            url,
            log_public_key: std::env::var("BACKDRILL_REKOR_LOG_KEY").expect("BACKDRILL_REKOR_LOG_KEY").into(),
            origin: std::env::var("BACKDRILL_REKOR_ORIGIN").ok(),
            timeout: None,
            tsa: None,
        };
        let log = LogKey::load(&cfg).unwrap();
        let sk = crate::attest::generate_key();
        let r1 = publish(&cfg, &log, &anchor(1), &sk).unwrap();
        let r2 = publish(&cfg, &log, &anchor(2), &sk).unwrap();
        let (v1, v2) = (
            verify_receipt(&r1, &[sk.verifying_key()], &log).unwrap(),
            verify_receipt(&r2, &[sk.verifying_key()], &log).unwrap(),
        );
        assert!(v2.log_index > v1.log_index);
        // The body the log stored is byte-for-byte the one we rebuild.
        let stored = B64.decode(r2.transparency_log_entry["canonicalizedBody"].as_str().unwrap()).unwrap();
        let artifact = B64.decode(&r2.artifact).unwrap();
        let body: Body = serde_json::from_slice(&stored).unwrap();
        let sig = B64.decode(&body.spec.hashed_rekord_v002.signature.content).unwrap();
        let rebuilt = canonical_body(&Sha512::digest(&artifact), &sig, &spki_der(&sk.verifying_key()));
        assert_eq!(String::from_utf8_lossy(&stored), String::from_utf8_lossy(&rebuilt));
    }

    #[test]
    fn pem_and_urls() {
        let vk = crate::attest::generate_key().verifying_key();
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", B64.encode(spki_der(&vk)));
        assert_eq!(parse_ed25519_pem(&pem).unwrap(), vk);
        assert!(parse_ed25519_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----").is_err());
        assert_eq!(host_of("https://log2025-1.rekor.sigstore.dev/").unwrap(), "log2025-1.rekor.sigstore.dev");
        assert_eq!(host_of("http://localhost:3003").unwrap(), "localhost");
        for bad in ["ftp://x", "https://", "https://u:p@host", "https://h/?token=1", "log.example"] {
            assert!(validate_url(bad).is_err(), "{bad}");
        }
    }
}
