//! Strategy B: the fee-agnostic digest `D` (frame/STRATEGY_B.md) against the Python reference
//! (frame/strategy_b.py), and which fields it commits to. The on-chain encoder
//! (frame/yul/PqaaFrameAccountB.yul) is checked against the same reference on EELS by
//! frame/eels_strategy_b.py, and against this code end to end by frame/rust_signer_e2e.py.

use pqaa_signer::frame::{FrameError, FrameTx, SignatureBytes};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("data/frame_strategy_b.json")).expect("vectors")
}

#[test]
fn digest_matches_reference() {
    let v = vectors();
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 14);
    for c in cases {
        let tx = FrameTx::from_json(&c["tx"].to_string()).expect("parse");
        let got = format!("0x{}", hex::encode(tx.fee_agnostic_digest().expect("digest")));
        assert_eq!(got, c["digest"].as_str().unwrap(), "case {}", c["name"]);
    }
}

/// Entries the protocol would refuse are refused by the encoder too, with the reference's error.
#[test]
fn invalid_entries_are_refused() {
    let v = vectors();
    let refused = v["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 8);
    for c in refused {
        let tx = FrameTx::from_json(&c["tx"].to_string()).expect("parse");
        let i = c["entry"].as_u64().unwrap() as usize;
        let want = match c["error"].as_str().unwrap() {
            "BadSigner" => FrameError::BadSigner(i),
            "BadSignatureLength" => FrameError::BadSignatureLength(i),
            "UnknownScheme" => FrameError::UnknownScheme(i),
            "ZeroMsg" => FrameError::ZeroMsg(i),
            "ElisionMismatch" => FrameError::ElisionMismatch(i),
            e => panic!("unknown error {e}"),
        };
        assert_eq!(tx.fee_agnostic_digest(), Err(want), "{}", c["name"]);
    }
}

/// A protocol-validated entry commits its resolved signer and msg but not its bytes: the
/// sponsor re-signs each fee variant over the canonical hash, the LMS signature stays.
#[test]
fn protocol_validated_entry_commits_signer_not_bytes() {
    let v = vectors();
    let base =
        v["cases"].as_array().unwrap().iter().find(|c| c["name"] == "secp_explicit_msg").unwrap()
            ["tx"]
            .clone();
    let d = |t: &serde_json::Value| {
        FrameTx::from_json(&t.to_string()).unwrap().fee_agnostic_digest().unwrap()
    };
    let d0 = d(&base);
    let mut other_bytes = base.clone();
    other_bytes["signatures"][1]["signature"] = format!("0x{}", "02".repeat(65)).into();
    assert_eq!(d(&other_bytes), d0, "signature bytes are not in D");
    for (field, value) in
        [("signer", format!("0x{}", "e1".repeat(20))), ("msg", format!("0x{}", "23".repeat(32)))]
    {
        let mut t = base.clone();
        t["signatures"][1][field] = value.into();
        assert_ne!(d(&t), d0, "{field} is in D");
    }
    let mut p256 = base.clone();
    p256["signatures"][1]["scheme"] = 2.into();
    p256["signatures"][1]["signature"] = format!("0x{}", "01".repeat(128)).into();
    assert_ne!(d(&p256), d0, "the scheme is in D");
}

/// Fees are out of `D`; every other field is in it. Unlike the canonical hash, a different
/// `maxFee` or `maxPriorityFeePerGas` keeps the digest, so one leaf serves every fee variant.
#[test]
fn fees_out_everything_else_in() {
    let v = vectors();
    let base = FrameTx::from_json(&v["cases"][0]["tx"].to_string()).expect("parse");
    let d0 = base.fee_agnostic_digest().unwrap();
    assert_ne!(d0, base.sig_hash().unwrap());

    let mut t = base.clone();
    t.max_fee[31] ^= 1;
    t.max_priority_fee_per_gas[0] = 1;
    assert_eq!(t.fee_agnostic_digest().unwrap(), d0, "fees must not change D");
    assert_ne!(
        t.sig_hash().unwrap(),
        base.sig_hash().unwrap(),
        "but they change the canonical hash"
    );

    let mut variants: Vec<(&str, FrameTx)> = Vec::new();
    let mut m = |name, f: &dyn Fn(&mut FrameTx)| {
        let mut t = base.clone();
        f(&mut t);
        variants.push((name, t));
    };
    m("chain id", &|t| t.chain_id += 1);
    m("nonce", &|t| t.nonce += 1);
    m("sender", &|t| t.sender[19] ^= 1);
    m("verify mode", &|t| t.frames[0].mode = 2);
    m("verify flags", &|t| t.frames[0].flags = 2);
    m("verify target explicit other", &|t| t.frames[0].target = Some([7; 20]));
    m("verify execution gas", &|t| t.frames[0].execution_gas -= 1);
    m("verify state gas", &|t| t.frames[0].state_gas += 1);
    m("cap (verify data)", &|t| t.frames[0].data[31] ^= 1);
    m("sender frame value", &|t| t.frames[1].value[31] ^= 1);
    m("sender frame target", &|t| t.frames[1].target.as_mut().unwrap()[0] ^= 1);
    m("sender frame data appended", &|t| t.frames[1].data.push(0));
    m("frame appended", &|t| t.frames.push(t.frames[1].clone()));
    m("frame removed", &|t| {
        t.frames.pop();
    });
    m("frames swapped", &|t| t.frames.swap(0, 1));
    m("signature length", &|t| t.signatures[0].signature = SignatureBytes::Elided { length: 4465 });
    m("signature appended", &|t| t.signatures.push(t.signatures[0].clone()));
    m("blob appended", &|t| t.blob_versioned_hashes.push([1; 32]));
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(d0);
    for (name, t) in &variants {
        let d = t.fee_agnostic_digest().unwrap();
        assert!(seen.insert(d), "changing the {name} did not change D (or collided)");
    }
}

#[test]
fn fee_cap_is_the_verify_frame_data() {
    let v = vectors();
    let base = FrameTx::from_json(&v["cases"][0]["tx"].to_string()).expect("parse");
    let mut want = [0u8; 32];
    want[24..].copy_from_slice(&(100_000_000_000_000_000u64).to_be_bytes());
    assert_eq!(base.fee_cap(), Some(want));
    let mut t = base.clone();
    t.frames[0].data.pop();
    assert_eq!(t.fee_cap(), None);
}
