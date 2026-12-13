//! RFC 3161 trusted timestamps for Rekor receipts.
//!
//! Rekor v2 entries carry no time. A timestamp authority (TSA) signs
//! "this hash existed at time T"; backdrill asks for one over the signature
//! it logged, so a receipt also proves *when* the anchor existed. That bounds
//! backdating: a run cannot later be inserted with an earlier time.
//!
//! The token is verified offline against a pinned TSA certificate chain
//! (leaf first, root last), never against certificates the token carries:
//! the CMS signature over the signed attributes, the content-type and
//! message-digest attributes, the message imprint, the leaf's
//! `timeStamping` key usage, the chain's signatures, and that the time lies
//! within every certificate's validity. Revocation is not checked.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use cms::cert::x509::ext::pkix::{ExtendedKeyUsage, SubjectKeyIdentifier};
use cms::cert::x509::spki::AlgorithmIdentifier;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::{Int, OctetString};
use der::oid::ObjectIdentifier;
use der::{Any, Decode, Encode};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion, TstInfo};

use crate::policy::TsaConfig;

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const OID_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_SKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// A pinned TSA certificate chain, leaf first. Its internal signatures are
/// checked when it is loaded.
#[derive(Debug, Clone)]
pub struct TsaTrust {
    chain: Vec<Certificate>,
}

impl TsaTrust {
    pub fn load(path: &Path) -> Result<Self> {
        let pem = std::fs::read_to_string(path).with_context(|| format!("reading TSA chain {}", path.display()))?;
        Self::from_pem(&pem).with_context(|| format!("TSA chain {}", path.display()))
    }

    pub fn from_pem(pem: &str) -> Result<Self> {
        // x509-cert's chain parser underflows on empty input; refuse it here.
        ensure!(!pem.trim().is_empty(), "no certificates");
        let chain = Certificate::load_pem_chain(pem.as_bytes()).context("parsing PEM certificates")?;
        ensure!(!chain.is_empty(), "no certificates");
        for w in chain.windows(2) {
            let (cert, issuer) = (&w[0], &w[1]);
            ensure!(
                cert.tbs_certificate.issuer == issuer.tbs_certificate.subject,
                "certificate {} is not issued by the next one ({})",
                cert.tbs_certificate.subject,
                issuer.tbs_certificate.subject
            );
            let tbs = cert.tbs_certificate.to_der()?;
            verify_sig(issuer, &cert.signature_algorithm.oid, None, &tbs, cert.signature.raw_bytes())
                .with_context(|| format!("signature on {}", cert.tbs_certificate.subject))?;
        }
        let leaf = &chain[0];
        let eku = extension(leaf, OID_EKU)
            .map(ExtendedKeyUsage::from_der)
            .transpose()
            .context("parsing the leaf's extended key usage")?;
        ensure!(
            eku.is_some_and(|e| e.0.contains(&OID_KP_TIME_STAMPING)),
            "leaf certificate {} is not for time stamping (no timeStamping extended key usage)",
            leaf.tbs_certificate.subject
        );
        Ok(Self { chain })
    }

    fn leaf(&self) -> &Certificate {
        &self.chain[0]
    }
}

fn extension(cert: &Certificate, oid: ObjectIdentifier) -> Option<&[u8]> {
    cert.tbs_certificate.extensions.as_ref()?.iter().find(|e| e.extn_id == oid).map(|e| e.extn_value.as_bytes())
}

fn digest(alg: &ObjectIdentifier, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match *alg {
        OID_SHA256 => Sha256::digest(data).to_vec(),
        OID_SHA384 => Sha384::digest(data).to_vec(),
        OID_SHA512 => Sha512::digest(data).to_vec(),
        other => bail!("unsupported digest algorithm {other}"),
    })
}

/// Verify `sig` over `msg` with `signer`'s public key. `digest_alg` is
/// needed when `sig_alg` names only the key type (CMS allows that).
fn verify_sig(
    signer: &Certificate,
    sig_alg: &ObjectIdentifier,
    digest_alg: Option<&ObjectIdentifier>,
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    use ring::signature as rs;
    let spki = &signer.tbs_certificate.subject_public_key_info;
    let key = spki.subject_public_key.raw_bytes();
    let curve = || -> Result<ObjectIdentifier> {
        ensure!(spki.algorithm.oid == OID_EC_PUBLIC_KEY, "signature is ECDSA but the key is not an EC key");
        spki.algorithm.parameters.as_ref().context("EC key without a curve")?.decode_as().context("EC key curve")
    };
    let alg: &dyn rs::VerificationAlgorithm = match (*sig_alg, digest_alg.copied()) {
        (OID_ECDSA_SHA256, _) | (OID_EC_PUBLIC_KEY, Some(OID_SHA256)) => match curve()? {
            OID_P256 => &rs::ECDSA_P256_SHA256_ASN1,
            OID_P384 => &rs::ECDSA_P384_SHA256_ASN1,
            c => bail!("unsupported EC curve {c}"),
        },
        (OID_ECDSA_SHA384, _) | (OID_EC_PUBLIC_KEY, Some(OID_SHA384)) => match curve()? {
            OID_P256 => &rs::ECDSA_P256_SHA384_ASN1,
            OID_P384 => &rs::ECDSA_P384_SHA384_ASN1,
            c => bail!("unsupported EC curve {c}"),
        },
        (OID_RSA_SHA256, _) | (OID_RSA, Some(OID_SHA256)) => &rs::RSA_PKCS1_2048_8192_SHA256,
        (OID_RSA_SHA384, _) | (OID_RSA, Some(OID_SHA384)) => &rs::RSA_PKCS1_2048_8192_SHA384,
        (OID_RSA_SHA512, _) | (OID_RSA, Some(OID_SHA512)) => &rs::RSA_PKCS1_2048_8192_SHA512,
        (OID_ED25519, _) => &rs::ED25519,
        (a, d) => bail!("unsupported signature algorithm {a} (digest {d:?})"),
    };
    rs::UnparsedPublicKey::new(alg, key).verify(msg, sig).map_err(|_| anyhow::anyhow!("bad signature"))
}

fn to_utc(t: &x509_cert::time::Time) -> Result<DateTime<Utc>> {
    let d = t.to_unix_duration();
    DateTime::from_timestamp(d.as_secs() as i64, d.subsec_nanos()).context("time out of range")
}

/// Verify a DER `TimeStampToken` over `message` and return the TSA's time.
pub fn verify_token(token: &[u8], message: &[u8], trust: &TsaTrust) -> Result<DateTime<Utc>> {
    let tst = check_token(token, message, trust)?;
    let t = tst.gen_time.to_unix_duration();
    DateTime::from_timestamp(t.as_secs() as i64, t.subsec_nanos()).context("genTime out of range")
}

fn check_token(token: &[u8], message: &[u8], trust: &TsaTrust) -> Result<TstInfo> {
    let ci = ContentInfo::from_der(token).context("timestamp token is not a CMS ContentInfo")?;
    ensure!(ci.content_type == OID_SIGNED_DATA, "timestamp token is not CMS SignedData");
    let sd = SignedData::from_der(&ci.content.to_der()?).context("parsing SignedData")?;
    ensure!(sd.encap_content_info.econtent_type == OID_TST_INFO, "token content is not a TSTInfo");
    let econtent = sd.encap_content_info.econtent.as_ref().context("token has no TSTInfo")?;
    let tst_der = econtent.decode_as::<OctetString>().context("TSTInfo is not an OCTET STRING")?;
    let tst = TstInfo::from_der(tst_der.as_bytes()).context("parsing TSTInfo")?;

    ensure!(tst.message_imprint.hash_algorithm.oid == OID_SHA256, "message imprint is not SHA-256");
    ensure!(
        tst.message_imprint.hashed_message.as_bytes() == Sha256::digest(message).as_slice(),
        "timestamp is for a different message"
    );

    let signers: Vec<_> = sd.signer_infos.0.iter().collect();
    ensure!(signers.len() == 1, "token has {} signers, expected 1", signers.len());
    let si = signers[0];
    let leaf = trust.leaf();
    let ours = match &si.sid {
        SignerIdentifier::IssuerAndSerialNumber(i) => {
            i.issuer == leaf.tbs_certificate.issuer && i.serial_number == leaf.tbs_certificate.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(k) => extension(leaf, OID_SKI)
            .and_then(|v| SubjectKeyIdentifier::from_der(v).ok())
            .is_some_and(|ski| ski.0 == k.0),
    };
    ensure!(ours, "token was not signed by the pinned TSA certificate {}", leaf.tbs_certificate.subject);

    let attrs = si.signed_attrs.as_ref().context("token has no signed attributes")?;
    let attr = |oid: ObjectIdentifier| -> Result<&Any> {
        let a = attrs.iter().find(|a| a.oid == oid).with_context(|| format!("signed attribute {oid} missing"))?;
        ensure!(a.values.len() == 1, "signed attribute {oid} must have one value");
        Ok(a.values.iter().next().expect("one value"))
    };
    let ct: ObjectIdentifier = attr(OID_CONTENT_TYPE)?.decode_as().context("content-type attribute")?;
    ensure!(ct == OID_TST_INFO, "content-type attribute is {ct}, not TSTInfo");
    let md: OctetString = attr(OID_MESSAGE_DIGEST)?.decode_as().context("message-digest attribute")?;
    ensure!(
        md.as_bytes() == digest(&si.digest_alg.oid, tst_der.as_bytes())?.as_slice(),
        "message-digest attribute does not match the TSTInfo"
    );
    verify_sig(leaf, &si.signature_algorithm.oid, Some(&si.digest_alg.oid), &attrs.to_der()?, si.signature.as_bytes())
        .context("TSA signature does not verify")?;

    let t = tst.gen_time.to_unix_duration();
    let gen = DateTime::from_timestamp(t.as_secs() as i64, t.subsec_nanos()).context("genTime out of range")?;
    for c in &trust.chain {
        let v = &c.tbs_certificate.validity;
        ensure!(
            gen >= to_utc(&v.not_before)? && gen <= to_utc(&v.not_after)?,
            "timestamp {gen} is outside the validity of {}",
            c.tbs_certificate.subject
        );
    }
    Ok(tst)
}

/// A `TimeStampReq` (DER) over `message`, with this nonce.
pub fn request_der(message: &[u8], nonce: &[u8; 8]) -> Result<Vec<u8>> {
    // A positive INTEGER: clear the top bit, never all zero.
    let mut n = *nonce;
    n[0] = (n[0] & 0x7f) | 0x01;
    let req = TimeStampReq {
        version: TspVersion::V1,
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifier { oid: OID_SHA256, parameters: Some(Any::null()) },
            hashed_message: OctetString::new(Sha256::digest(message).to_vec())?,
        },
        req_policy: None,
        nonce: Some(Int::new(&n)?),
        // Tokens carry the TSA certificate, so third parties can check them
        // with standard tools; backdrill itself trusts only the pinned chain.
        cert_req: true,
        extensions: None,
    };
    Ok(req.to_der()?)
}

/// Pull the token out of a `TimeStampResp`, checking status, nonce and the
/// token itself. Returns the token (DER) and its time.
pub fn parse_response(resp: &[u8], req: &[u8], message: &[u8], trust: &TsaTrust) -> Result<(Vec<u8>, DateTime<Utc>)> {
    let req = TimeStampReq::from_der(req)?;
    let r = TimeStampResp::from_der(resp).context("TSA response is not a TimeStampResp")?;
    use cmpv2::status::PkiStatus;
    ensure!(
        matches!(r.status.status, PkiStatus::Accepted | PkiStatus::GrantedWithMods),
        "TSA refused the request ({:?})",
        r.status.status
    );
    let token = r.time_stamp_token.context("TSA granted the request but sent no token")?.to_der()?;
    let tst = check_token(&token, message, trust)?;
    ensure!(tst.nonce == req.nonce, "TSA answered with a different nonce");
    let t = tst.gen_time.to_unix_duration();
    let gen = DateTime::from_timestamp(t.as_secs() as i64, t.subsec_nanos()).context("genTime out of range")?;
    Ok((token, gen))
}

/// Ask the configured TSA for a token over `message`, verified before it is
/// returned.
pub fn stamp(cfg: &TsaConfig, trust: &TsaTrust, message: &[u8]) -> Result<(Vec<u8>, DateTime<Utc>)> {
    use rand::RngCore;
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let req = request_der(message, &nonce)?;
    let agent = crate::rekor::agent(cfg.timeout.unwrap_or(Duration::from_secs(30)));
    let mut resp = agent
        .post(&cfg.url)
        .header("Content-Type", "application/timestamp-query")
        .send(&req[..])
        .with_context(|| format!("POST {}", cfg.url))?;
    let status = resp.status();
    let body = resp.body_mut().read_to_vec().context("reading TSA response")?;
    if !status.is_success() {
        let msg = String::from_utf8_lossy(&body);
        bail!("TSA answered {status}: {}", msg.trim().chars().take(300).collect::<String>());
    }
    parse_response(&body, &req, message, trust)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    /// A throwaway PKI and an `openssl ts` responder: root CA, TSA leaf.
    pub(crate) struct TestTsa {
        pub dir: tempfile::TempDir,
        pub chain: PathBuf,
    }

    fn openssl(dir: &Path, args: &[&str]) {
        let out = Command::new("openssl").current_dir(dir).args(args).output().expect("openssl is needed");
        assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    impl TestTsa {
        /// `rsa`: an RSA TSA key instead of ECDSA P-256. `eku`: give the
        /// leaf the timeStamping usage.
        pub(crate) fn new(rsa: bool, eku: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path();
            openssl(d, &["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "root.key"]);
            openssl(
                d,
                &[
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    "root.key",
                    "-subj",
                    "/CN=Test Root",
                    "-days",
                    "30",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign",
                    "-out",
                    "root.pem",
                ],
            );
            if rsa {
                openssl(d, &["genrsa", "-out", "tsa.key", "2048"]);
            } else {
                openssl(d, &["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "tsa.key"]);
            }
            openssl(d, &["req", "-new", "-key", "tsa.key", "-subj", "/CN=Test TSA", "-out", "tsa.csr"]);
            let usage = if eku { "extendedKeyUsage=critical,timeStamping\n" } else { "" };
            std::fs::write(
                d.join("ext.cnf"),
                format!(
                    "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\n{usage}"
                ),
            )
            .unwrap();
            openssl(
                d,
                &[
                    "x509",
                    "-req",
                    "-in",
                    "tsa.csr",
                    "-CA",
                    "root.pem",
                    "-CAkey",
                    "root.key",
                    "-CAcreateserial",
                    "-days",
                    "7",
                    "-extfile",
                    "ext.cnf",
                    "-out",
                    "tsa.pem",
                ],
            );
            std::fs::write(
                d.join("ts.cnf"),
                "[tsa]\ndefault_tsa = t\n[t]\nserial = ./serial\nsigner_cert = ./tsa.pem\nsigner_key = ./tsa.key\n\
                 signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\ness_cert_id_alg = sha256\n\
                 ess_cert_id_chain = no\n",
            )
            .unwrap();
            std::fs::write(d.join("serial"), "01\n").unwrap();
            let chain = d.join("chain.pem");
            let pem = std::fs::read_to_string(d.join("tsa.pem")).unwrap()
                + &std::fs::read_to_string(d.join("root.pem")).unwrap();
            std::fs::write(&chain, pem).unwrap();
            Self { dir, chain }
        }

        /// The DER `TimeStampResp` openssl gives for a DER request.
        pub(crate) fn reply(&self, req: &[u8]) -> Vec<u8> {
            let d = self.dir.path();
            std::fs::write(d.join("q.tsq"), req).unwrap();
            openssl(d, &["ts", "-reply", "-config", "ts.cnf", "-queryfile", "q.tsq", "-out", "r.tsr"]);
            std::fs::read(d.join("r.tsr")).unwrap()
        }

        pub(crate) fn trust(&self) -> TsaTrust {
            TsaTrust::load(&self.chain).unwrap()
        }
    }

    #[test]
    fn tokens_verify_against_the_pinned_chain() {
        for rsa in [false, true] {
            let tsa = TestTsa::new(rsa, true);
            let trust = tsa.trust();
            let msg = b"logged signature bytes";
            let req = request_der(msg, &[7; 8]).unwrap();
            let resp = tsa.reply(&req);
            let (token, t) = parse_response(&resp, &req, msg, &trust).unwrap();
            assert!((Utc::now() - t).num_seconds().abs() < 120, "rsa={rsa}: {t}");
            assert_eq!(verify_token(&token, msg, &trust).unwrap(), t);

            // Another message, another nonce, a stranger's chain: refused.
            let e = verify_token(&token, b"other", &trust).unwrap_err();
            assert!(format!("{e:#}").contains("different message"), "{e:#}");
            let other_req = request_der(msg, &[9; 8]).unwrap();
            let e = parse_response(&resp, &other_req, msg, &trust).unwrap_err();
            assert!(format!("{e:#}").contains("nonce"), "{e:#}");
            let stranger = TestTsa::new(rsa, true).trust();
            let e = verify_token(&token, msg, &stranger).unwrap_err();
            assert!(format!("{e:#}").contains("pinned TSA certificate"), "{e:#}");
        }
    }

    #[test]
    fn tampered_tokens_fail() {
        let tsa = TestTsa::new(false, true);
        let trust = tsa.trust();
        let msg = b"m";
        let req = request_der(msg, &[1; 8]).unwrap();
        let (token, _) = parse_response(&tsa.reply(&req), &req, msg, &trust).unwrap();
        // Flip each byte of the TSTInfo's genTime in turn: parse or verify
        // must fail, never yield a different trusted time.
        let at = token.windows(2).position(|w| w == [0x18, 0x0f]).expect("GeneralizedTime in token");
        for i in at + 2..at + 17 {
            let mut bad = token.clone();
            bad[i] ^= 0x01;
            assert!(verify_token(&bad, msg, &trust).is_err(), "byte {i} flip accepted");
        }
    }

    #[test]
    fn chain_rules() {
        let no_eku = TestTsa::new(false, false);
        let e = TsaTrust::load(&no_eku.chain).unwrap_err();
        assert!(format!("{e:#}").contains("timeStamping"), "{e:#}");
        // A leaf followed by an unrelated root is refused.
        let a = TestTsa::new(false, true);
        let b = TestTsa::new(false, true);
        let pem = std::fs::read_to_string(a.dir.path().join("tsa.pem")).unwrap()
            + &std::fs::read_to_string(b.dir.path().join("root.pem")).unwrap();
        assert!(TsaTrust::from_pem(&pem).is_err(), "issuer mismatch or bad signature");
        assert!(TsaTrust::from_pem("").is_err());
    }
}
