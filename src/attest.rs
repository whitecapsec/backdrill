//! Restore-drill evidence as an in-toto Statement v1, wrapped in a DSSE
//! envelope and signed with Ed25519. The format is open on purpose: any
//! in-toto/DSSE tooling can verify it, and other drill runners can emit it.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// A new Ed25519 signing key from 32 bytes of OS randomness (what
/// `SigningKey::generate` did before ed25519-dalek 3).
pub fn generate_key() -> SigningKey {
    use rand::RngCore;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    SigningKey::from_bytes(&seed)
}

/// in-toto predicate type of a signed restore-drill statement. New statements use it.
pub const PREDICATE_TYPE: &str = "https://whitecapsec.com/attestations/restore-drill/v1";

/// Earlier names of the same predicate, still accepted when verifying so that
/// evidence written before the move to whitecapsec.com keeps verifying.
pub const LEGACY_PREDICATE_TYPES: &[&str] =
    &["https://github.com/rootbid/fix-bt/blob/main/docs/predicate-restore-drill-v1.md"];

/// Whether `t` names the restore-drill predicate, current or legacy.
pub fn is_restore_drill_type(t: &str) -> bool {
    t == PREDICATE_TYPE || LEGACY_PREDICATE_TYPES.contains(&t)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Statement<P> {
    #[serde(rename = "_type")]
    pub type_: String,
    pub subject: Vec<Subject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: P,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Subject {
    pub name: String,
    pub digest: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub payload: String,
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub signatures: Vec<EnvSig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSig {
    pub keyid: String,
    pub sig: String,
}

/// DSSE pre-authentication encoding.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).into_bytes();
    v.extend_from_slice(payload);
    v
}

pub fn keyid(vk: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(vk.as_bytes())[..8])
}

pub fn sign(payload: &[u8], sk: &SigningKey) -> Envelope {
    let sig = sk.sign(&pae(PAYLOAD_TYPE, payload));
    Envelope {
        payload: B64.encode(payload),
        payload_type: PAYLOAD_TYPE.into(),
        signatures: vec![EnvSig { keyid: keyid(&sk.verifying_key()), sig: B64.encode(sig.to_bytes()) }],
    }
}

/// Verify an envelope against any of the trusted keys; returns the payload.
pub fn verify(env: &Envelope, trusted: &[VerifyingKey]) -> Result<Vec<u8>> {
    if env.payload_type != PAYLOAD_TYPE {
        bail!("unexpected payloadType {:?}", env.payload_type);
    }
    let payload = B64.decode(&env.payload).context("payload is not base64")?;
    let msg = pae(&env.payload_type, &payload);
    for s in &env.signatures {
        let Ok(raw) = B64.decode(&s.sig) else { continue };
        let Ok(sig) = Signature::from_slice(&raw) else { continue };
        if trusted.iter().any(|k| k.verify(&msg, &sig).is_ok()) {
            return Ok(payload);
        }
    }
    bail!("no valid signature from a trusted key")
}

pub fn digest_bytes(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(b)))
}

// ---- key files -------------------------------------------------------------

pub fn generate_keypair(secret_path: &Path) -> Result<VerifyingKey> {
    let sk = crate::attest::generate_key();
    write_private(secret_path, B64.encode(sk.to_bytes()).as_bytes())?;
    let pub_path = secret_path.with_extension("pub");
    std::fs::write(&pub_path, B64.encode(sk.verifying_key().as_bytes()) + "\n")
        .with_context(|| format!("writing {}", pub_path.display()))?;
    Ok(sk.verifying_key())
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {} (refusing to overwrite an existing key)", path.display()))?;
    f.write_all(data)?;
    f.write_all(b"\n")?;
    Ok(())
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).with_context(|| format!("reading signing key {}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        bail!("signing key {} is readable by group/others; chmod 600 it", path.display());
    }
    let raw = B64.decode(std::fs::read_to_string(path)?.trim()).context("signing key is not base64")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| anyhow!("signing key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let raw = B64
        .decode(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?.trim())
        .context("public key is not base64")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| anyhow!("public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_tamper() {
        let sk = crate::attest::generate_key();
        let other = crate::attest::generate_key();
        let env = sign(br#"{"a":1}"#, &sk);
        assert_eq!(verify(&env, &[sk.verifying_key()]).unwrap(), br#"{"a":1}"#);
        assert!(verify(&env, &[other.verifying_key()]).is_err());
        let mut bad = env.clone();
        bad.payload = B64.encode(br#"{"a":2}"#);
        assert!(verify(&bad, &[sk.verifying_key()]).is_err());
    }

    #[test]
    fn pae_matches_spec_example() {
        // From the DSSE spec: PAE("http://example.com/HelloWorld", "hello world")
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    #[test]
    fn key_files_roundtrip_and_refuse_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("runner.key");
        let vk = generate_keypair(&p).unwrap();
        assert_eq!(load_signing_key(&p).unwrap().verifying_key(), vk);
        assert_eq!(load_verifying_key(&p.with_extension("pub")).unwrap(), vk);
        assert!(generate_keypair(&p).is_err());
    }
}

#[cfg(test)]
mod type_name_tests {
    use super::*;

    #[test]
    fn accepts_current_and_legacy_restore_drill_types() {
        assert!(is_restore_drill_type(PREDICATE_TYPE));
        for t in LEGACY_PREDICATE_TYPES {
            assert!(is_restore_drill_type(t));
        }
        assert!(!is_restore_drill_type("https://example.com/other/v1"));
        assert!(PREDICATE_TYPE.starts_with("https://whitecapsec.com/attestations/"));
    }
}
