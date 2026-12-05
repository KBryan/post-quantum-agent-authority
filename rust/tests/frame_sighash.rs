//! Signature hash of EIP-8141 frame transactions against EELS
//! (`tests/data/frame_sighash.json`, written by `frame/sighash_vectors.py`).

use pqaa_signer::frame::FrameTx;

#[test]
fn sig_hash_matches_eels() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/frame_sighash.json")).expect("vectors");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 10);
    for c in cases {
        let tx = FrameTx::from_json(&c["tx"].to_string()).expect("parse");
        let got = format!("0x{}", hex::encode(tx.sig_hash().expect("hash")));
        assert_eq!(got, c["sigHash"].as_str().unwrap(), "case {}", c["name"]);
    }
}

#[test]
fn every_field_is_committed() {
    // Changing any field of the PQAA-shaped vector changes the hash; only the bytes of an
    // empty-msg signature (not modelled here: only its length is an input) do not.
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/frame_sighash.json")).expect("vectors");
    let base = FrameTx::from_json(&v["cases"][0]["tx"].to_string()).expect("parse");
    let h0 = base.sig_hash().unwrap();
    let mut variants: Vec<FrameTx> = Vec::new();
    let mut t = base.clone();
    t.chain_id += 1;
    variants.push(t);
    let mut t = base.clone();
    t.nonce += 1;
    variants.push(t);
    let mut t = base.clone();
    t.sender[19] ^= 1;
    variants.push(t);
    let mut t = base.clone();
    t.max_fee[31] ^= 1;
    variants.push(t);
    let mut t = base.clone();
    t.max_priority_fee_per_gas[31] ^= 1;
    variants.push(t);
    let mut t = base.clone();
    t.frames[1].execution_gas += 1;
    variants.push(t);
    let mut t = base.clone();
    t.frames[1].state_gas += 1;
    variants.push(t);
    let mut t = base.clone();
    t.frames[1].value[31] ^= 1;
    variants.push(t);
    let mut t = base.clone();
    t.frames[1].data.push(0);
    variants.push(t);
    let mut t = base.clone();
    t.frames[1].target = None;
    variants.push(t);
    let mut t = base.clone();
    t.frames[0].flags = 1;
    variants.push(t);
    let mut t = base.clone();
    t.frames[1].mode = 0;
    variants.push(t);
    let mut t = base.clone();
    t.signatures[0].signature = pqaa_signer::frame::SignatureBytes::Elided { length: 4465 };
    variants.push(t);
    let mut t = base.clone();
    t.blob_versioned_hashes.push([0; 32]);
    variants.push(t);
    for (i, t) in variants.iter().enumerate() {
        assert_ne!(t.sig_hash().unwrap(), h0, "variant {i} did not change the hash");
    }
}
