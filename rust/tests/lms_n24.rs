//! SHA-256/192 LMS (RFC 9858) cross-check between `frame/lms.py` and the independent `hbs-lms`
//! crate. Test-only: specs/lms-sha256-192-measurement.md, ticket 1. The PQAA signer itself is
//! N32 only and is not touched.
//!
//! `hbs-lms` 0.1.1 computes SHA-256/192 as RFC 9858 §2.1 does (`src/hasher/sha256.rs:78`, the
//! first 24 bytes), but it encodes N24 keys and signatures with the N32 type codes
//! (`src/lm_ots/definitions.rs`, `lmots_sha256_n24_w4_parameter_test` expects type 3). The
//! RFC 9858 codes are LM-OTS 5..8 and LMS 10..14. These tests translate the codes at the
//! boundary (`to_hbs`, `from_hbs`). Everything else must agree byte for byte.
//!
//! Directions:
//! - RFC 9858 Appendix A and the Python vectors (`contracts/test/vectors/lms-n24-python.json`,
//!   from `frame/lms_n24_vectors.py`) verify under hbs-lms;
//! - hbs-lms signatures are deterministic for a fixed seed. With `PQAA_WRITE_VECTORS=1` this test
//!   writes them to `contracts/test/vectors/lms-n24-hbs.json`, which `frame/lms_n24_vectors.py`
//!   then verifies; without it, the test checks the committed file is reproduced exactly.

use std::path::PathBuf;

use hbs_lms::signature::SignerMut;
use hbs_lms::{HssParameter, LmotsAlgorithm, LmsAlgorithm, Seed, Sha256_192};

type H = Sha256_192;
const N: usize = 24;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../contracts/test/vectors")
}

/// RFC 9858 LM-OTS code -> (hbs-lms code, p).
fn ots_rfc(code: u32) -> Option<(u32, usize)> {
    match code {
        5 => Some((1, 200)),
        6 => Some((2, 101)),
        7 => Some((3, 51)),
        8 => Some((4, 26)),
        _ => None,
    }
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// Offsets of the two type fields in an L = 1 HSS signature: LM-OTS at 8, LMS after C and y.
fn sig_type_offsets(p: usize) -> (usize, usize) {
    (8, 12 + N * (p + 1))
}

/// Rewrite RFC 9858 type codes to hbs-lms's (LM-OTS 5..8 -> 1..4, LMS 10..14 -> 5..9), in the
/// public key and the signature. Returns None if the input does not carry RFC 9858 N24 codes.
fn to_hbs(pk: &[u8], sig: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (lms, ots) = (be32(pk, 4), be32(pk, 8));
    let (ots_h, p) = ots_rfc(ots)?;
    if !(10..=14).contains(&lms) {
        return None;
    }
    let (mut pk, mut sig) = (pk.to_vec(), sig.to_vec());
    put32(&mut pk, 4, lms - 5);
    put32(&mut pk, 8, ots_h);
    let (o, l) = sig_type_offsets(p);
    if sig.len() < l + 4 || be32(&sig, o) != ots || be32(&sig, l) != lms {
        return None;
    }
    put32(&mut sig, o, ots_h);
    put32(&mut sig, l, lms - 5);
    Some((pk, sig))
}

/// Inverse of `to_hbs`, for hbs-lms output.
fn from_hbs(pk: &[u8], sig: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (lms, ots) = (be32(pk, 4), be32(pk, 8));
    let p = ots_rfc(ots + 4).expect("hbs-lms N24 LM-OTS code").1;
    let (mut pk, mut sig) = (pk.to_vec(), sig.to_vec());
    put32(&mut pk, 4, lms + 5);
    put32(&mut pk, 8, ots + 4);
    let (o, l) = sig_type_offsets(p);
    assert_eq!((be32(&sig, o), be32(&sig, l)), (ots, lms));
    put32(&mut sig, o, ots + 4);
    put32(&mut sig, l, lms + 5);
    (pk, sig)
}

/// hbs-lms 0.1.1 panics on some malformed inputs; a panic counts as a rejection.
fn hbs_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    std::panic::catch_unwind(|| hbs_lms::verify::<H>(msg, sig, pk).is_ok()).unwrap_or(false)
}

/// Verify an RFC 9858-coded signature under hbs-lms; a signature whose type fields are not
/// RFC 9858 N24 codes is refused.
fn verify_rfc_coded(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match to_hbs(pk, sig) {
        Some((pk, sig)) => hbs_verify(&pk, msg, &sig),
        None => false,
    }
}

fn hex0x(v: &serde_json::Value, k: &str) -> Vec<u8> {
    let s = v[k].as_str().unwrap();
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).unwrap()
}

/// A valid signature verifies; every one-bit flip at a spread of offsets, a short signature and
/// another message are refused.
fn check(pk: &[u8], msg: &[u8], sig: &[u8], what: &str) {
    assert!(verify_rfc_coded(pk, msg, sig), "{what}: refused");
    let step = if sig.len() <= 1024 { 1 } else { 7 };
    for off in (0..sig.len()).step_by(step) {
        let mut bad = sig.to_vec();
        bad[off] ^= 1 << (off % 8);
        assert!(!verify_rfc_coded(pk, msg, &bad), "{what}: flip at {off} accepted");
    }
    assert!(!verify_rfc_coded(pk, msg, &sig[..sig.len() - 1]), "{what}: short accepted");
    // A trailing byte is NOT checked here: hbs-lms 0.1.1 accepts it (see
    // `hbs_lms_accepts_a_trailing_byte`). frame/lms.py and the PQAA verifiers refuse it.
    let mut other = msg.to_vec();
    other.push(0);
    assert!(!verify_rfc_coded(pk, &other, sig), "{what}: other message accepted");
}

fn python_doc() -> serde_json::Value {
    let p = vectors_dir().join("lms-n24-python.json");
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

/// RFC 9858 A.1 (M24_H5 / N24_W8) and A.4 (M24_H20 / N24_W4) verify under hbs-lms.
#[test]
fn rfc9858_appendix_a_verifies_under_hbs_lms() {
    let d = python_doc();
    let rfc = d["rfc9858"].as_array().unwrap();
    assert_eq!(rfc.len(), 2);
    for v in rfc {
        let what = format!("RFC 9858 {}", v["name"].as_str().unwrap());
        check(&hex0x(v, "pub"), &hex0x(v, "msg"), &hex0x(v, "sig"), &what);
    }
}

/// Every Python-signed vector (H5 and H10 x W2, W4 and W8) verifies under hbs-lms.
#[test]
fn python_vectors_verify_under_hbs_lms() {
    let d = python_doc();
    let vs = d["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 24, "6 parameter sets x 4 leaves");
    for v in vs {
        let what = format!("python {}/{} q={}", v["lmsType"], v["otsType"], v["q"]);
        check(&hex0x(v, "pub"), &hex0x(v, "msg"), &hex0x(v, "sig"), &what);
    }
}

/// An N32 signature is never accepted under N24 codes, and the translation refuses N32 codes.
#[test]
fn n32_codes_are_not_translated() {
    let d = python_doc();
    let v = &d["vectors"][0];
    let (mut pk, mut sig) = (hex0x(v, "pub"), hex0x(v, "sig"));
    let p = ots_rfc(be32(&pk, 8)).unwrap().1;
    let (o, l) = sig_type_offsets(p);
    // Relabel as N32 (LMS 5, LM-OTS 2): the translation must refuse it, not pass it through.
    put32(&mut pk, 4, 5);
    put32(&mut pk, 8, 2);
    put32(&mut sig, o, 2);
    put32(&mut sig, l, 5);
    assert!(to_hbs(&pk, &sig).is_none());
    assert!(!verify_rfc_coded(&pk, &hex0x(v, "msg"), &sig));
}

const HBS_CASES: [(LmsAlgorithm, LmotsAlgorithm, u32, u32); 4] = [
    (LmsAlgorithm::LmsH5, LmotsAlgorithm::LmotsW2, 10, 6),
    (LmsAlgorithm::LmsH5, LmotsAlgorithm::LmotsW4, 10, 7),
    (LmsAlgorithm::LmsH5, LmotsAlgorithm::LmotsW8, 10, 8),
    (LmsAlgorithm::LmsH10, LmotsAlgorithm::LmotsW4, 11, 7),
];
const HBS_SIGS_PER_CASE: u32 = 3;

fn hbs_vectors() -> serde_json::Value {
    let mut out = Vec::new();
    for (i, &(lms, ots, lms_rfc, ots_rfc_code)) in HBS_CASES.iter().enumerate() {
        let seed = Seed::<H>::from([0x60 + i as u8; 32]);
        let params = [HssParameter::<H>::new(ots, lms)];
        let (mut sk, vk) = hbs_lms::keygen::<H>(&params, &seed, None).unwrap();
        for index in 0..HBS_SIGS_PER_CASE {
            let msg = format!("pqaa n24 hbs-lms {lms_rfc}/{ots_rfc_code} #{index}");
            let sig = sk.try_sign(msg.as_bytes()).unwrap();
            assert!(hbs_verify(vk.as_slice(), msg.as_bytes(), sig.as_ref()));
            let (pk, sig) = from_hbs(vk.as_slice(), sig.as_ref());
            assert_eq!((be32(&pk, 4), be32(&pk, 8)), (lms_rfc, ots_rfc_code));
            out.push(serde_json::json!({
                "lmsType": lms_rfc, "otsType": ots_rfc_code, "index": index,
                "pub": format!("0x{}", hex::encode(&pk)),
                "msg": format!("0x{}", hex::encode(msg.as_bytes())),
                "sig": format!("0x{}", hex::encode(&sig)),
            }));
        }
    }
    serde_json::json!({
        "description": "SHA-256/192 LMS signatures from hbs-lms 0.1.1 (rust/tests/lms_n24.rs, \
            PQAA_WRITE_VECTORS=1), type codes rewritten to RFC 9858's. Deterministic. Test-only: \
            specs/lms-sha256-192-measurement.md.",
        "vectors": out,
    })
}

/// hbs-lms N24 signatures, translated to RFC 9858 codes, are reproduced exactly from the
/// committed file (or written to it with PQAA_WRITE_VECTORS=1), and verify under hbs-lms after
/// translating back. `frame/lms_n24_vectors.py` checks the same file against frame/lms.py.
#[test]
fn hbs_lms_vectors_are_reproduced() {
    let doc = hbs_vectors();
    let path = vectors_dir().join("lms-n24-hbs.json");
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    if std::env::var_os("PQAA_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let committed = std::fs::read_to_string(&path)
        .expect("lms-n24-hbs.json missing: run with PQAA_WRITE_VECTORS=1");
    assert_eq!(committed, text, "hbs-lms output changed");
    for v in doc["vectors"].as_array().unwrap() {
        let what = format!("hbs-lms {}/{} #{}", v["lmsType"], v["otsType"], v["index"]);
        check(&hex0x(v, "pub"), &hex0x(v, "msg"), &hex0x(v, "sig"), &what);
    }
}

/// Characterisation, not a requirement: hbs-lms 0.1.1 accepts an HSS signature with a trailing
/// byte, for N32 (RFC 8554 Appendix F) as for N24 (RFC 9858 A.1). RFC 8554 Algorithm 6a requires
/// the exact length, as `frame/lms.py`, `pqaa_signer::lms::hss_verify` and `LmsVerifier.sol` do,
/// so hbs-lms is not the reference for length checks. If this starts failing, hbs-lms changed.
#[test]
fn hbs_lms_accepts_a_trailing_byte() {
    let d: serde_json::Value =
        serde_json::from_str(include_str!("data/rfc8554_appendix_f.json")).unwrap();
    let f = |k: &str| hex::decode(d[k].as_str().unwrap()).unwrap();
    let (pk, msg, mut sig) = (f("tc1_pub"), f("tc1_msg"), f("tc1_sig"));
    sig.push(0);
    let n32 = std::panic::catch_unwind(|| {
        hbs_lms::verify::<hbs_lms::Sha256_256>(&msg, &sig, &pk).is_ok()
    })
    .unwrap_or(false);
    assert!(n32, "hbs-lms N32 now refuses a trailing byte");
    assert!(pqaa_signer::lms::hss_verify(&pk, &msg, &sig).is_err());

    let doc = python_doc();
    let v = &doc["rfc9858"][0];
    let mut sig = hex0x(v, "sig");
    sig.push(0);
    assert!(verify_rfc_coded(&hex0x(v, "pub"), &hex0x(v, "msg"), &sig));
}
