//! Deterministic test vectors for the Solidity side (`contracts/test/vectors/rust-lms.json`).
//!
//! Every value is derived from fixed seeds, so regenerating gives identical bytes. Hex is
//! `0x`-prefixed; `uint256` values are decimal strings; smaller integers are JSON numbers.

use crate::eip712::{self, key_id, parse_u256, u256, Address, Domain, Op, U256};
use crate::lms::{hss_verify, LmsError, LmsType, OtsType, PrivateKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Fixed `(SEED, I)` of the vector key for a parameter set.
pub fn vector_key(lms: LmsType, ots: OtsType) -> PrivateKey {
    let tag = [lms.code().to_be_bytes(), ots.code().to_be_bytes()].concat();
    let seed = sha(&[b"PQAA test vector SEED", &tag]);
    let id: [u8; 16] = sha(&[b"PQAA test vector I", &tag])[..16].try_into().expect("16");
    PrivateKey::new(lms, ots, seed, id)
}

/// The 32-byte message signed at leaf `q` in the vectors.
pub fn vector_message(q: u32) -> [u8; 32] {
    sha(&[b"PQAA test vector message", &q.to_be_bytes()])
}

fn err_name(e: LmsError) -> &'static str {
    match e {
        LmsError::Length => "Length",
        LmsError::UnknownType => "UnknownType",
        LmsError::TypeMismatch => "TypeMismatch",
        LmsError::Levels => "Levels",
        LmsError::IndexOutOfRange => "IndexOutOfRange",
        LmsError::Invalid => "Invalid",
        LmsError::TreeMismatch => "TreeMismatch",
    }
}

fn lms_vectors() -> Vec<Value> {
    let mut out = Vec::new();
    for lms in [LmsType::H5, LmsType::H10] {
        for ots in OtsType::ALL {
            let sk = vector_key(lms, ots);
            let tree = sk.build_tree(std::thread::available_parallelism().map_or(1, |n| n.get()));
            let pk = sk.public_key(&tree).to_hss_bytes();
            let last = lms.leaves() - 1;
            let mut qs = vec![0, 1, last];
            if lms == LmsType::H10 {
                qs.insert(2, 517);
            }
            let sigs: Vec<Value> = qs
                .into_iter()
                .map(|q| {
                    let m = vector_message(q);
                    let sig = sk.sign_hss(&tree, q, &m).expect("q in range");
                    assert!(hss_verify(&pk, &m, &sig).is_ok());
                    json!({"q": q, "message": hx(&m), "signature": hx(&sig)})
                })
                .collect();
            out.push(json!({
                "name": format!("{}/{}", lms.name(), ots.name()),
                "lmsType": lms.code(),
                "otsType": ots.code(),
                "h": lms.height(),
                "w": ots.w(),
                "seed": hx(sk.seed()),
                "identifier": hx(&sk.id),
                "publicKey": hx(&pk),
                "keyId": hx(&key_id(&pk)),
                "signatures": sigs,
            }));
        }
    }
    out
}

/// `(name, publicKey, message, signature)`.
type NegCase = (&'static str, Vec<u8>, Vec<u8>, Vec<u8>);

fn negative_vectors() -> Vec<Value> {
    let sk = vector_key(LmsType::H5, OtsType::W4);
    let tree = sk.build_tree(2);
    let pk = sk.public_key(&tree).to_hss_bytes();
    let q = 3u32;
    let m = vector_message(q);
    let sig = sk.sign_hss(&tree, q, &m).expect("q in range");
    // Offsets inside u32(0) ‖ u32(q) ‖ u32(otstype) ‖ C ‖ y[67] ‖ u32(lmstype) ‖ path[5].
    let off_q = 4;
    let off_ots = 8;
    let off_c = 12;
    let off_y = off_c + 32;
    let off_lms = off_y + 32 * OtsType::W4.p();
    let off_path = off_lms + 4;

    let set = |b: &[u8], at: usize, v: u32| {
        let mut b = b.to_vec();
        b[at..at + 4].copy_from_slice(&v.to_be_bytes());
        b
    };
    let flip = |b: &[u8], at: usize| {
        let mut b = b.to_vec();
        b[at] ^= 0x01;
        b
    };
    let mut cases: Vec<NegCase> = vec![
        ("wrong_message", pk.clone(), vector_message(q + 1).to_vec(), sig.clone()),
        ("flip_C", pk.clone(), m.to_vec(), flip(&sig, off_c + 5)),
        ("flip_y0", pk.clone(), m.to_vec(), flip(&sig, off_y)),
        ("flip_y_last", pk.clone(), m.to_vec(), flip(&sig, off_lms - 1)),
        ("flip_path0", pk.clone(), m.to_vec(), flip(&sig, off_path + 31)),
        ("flip_path_last", pk.clone(), m.to_vec(), flip(&sig, sig.len() - 1)),
        ("q_other_leaf", pk.clone(), m.to_vec(), set(&sig, off_q, q + 1)),
        ("q_out_of_range", pk.clone(), m.to_vec(), set(&sig, off_q, 32)),
        ("q_max_u32", pk.clone(), m.to_vec(), set(&sig, off_q, u32::MAX)),
        ("sig_trailing_byte", pk.clone(), m.to_vec(), [sig.as_slice(), &[0]].concat()),
        ("sig_truncated", pk.clone(), m.to_vec(), sig[..sig.len() - 1].to_vec()),
        ("sig_empty", pk.clone(), m.to_vec(), Vec::new()),
        ("sig_ots_type_mismatch", pk.clone(), m.to_vec(), set(&sig, off_ots, 4)),
        ("sig_ots_type_unknown", pk.clone(), m.to_vec(), set(&sig, off_ots, 5)),
        ("sig_lms_type_mismatch", pk.clone(), m.to_vec(), set(&sig, off_lms, 6)),
        ("sig_nspk_1", pk.clone(), m.to_vec(), set(&sig, 0, 1)),
        ("pk_levels_0", set(&pk, 0, 0), m.to_vec(), sig.clone()),
        ("pk_levels_2", set(&pk, 0, 2), m.to_vec(), sig.clone()),
        ("pk_levels_9", set(&pk, 0, 9), m.to_vec(), sig.clone()),
        ("pk_lms_type_unknown", set(&pk, 4, 10), m.to_vec(), sig.clone()),
        ("pk_ots_type_unknown", set(&pk, 8, 0), m.to_vec(), sig.clone()),
        ("pk_lms_type_other", set(&pk, 4, 6), m.to_vec(), sig.clone()),
        ("pk_flip_I", flip(&pk, 12), m.to_vec(), sig.clone()),
        ("pk_flip_root", flip(&pk, 59), m.to_vec(), sig.clone()),
        ("pk_truncated", pk[..59].to_vec(), m.to_vec(), sig.clone()),
        ("pk_trailing_byte", [pk.as_slice(), &[0]].concat(), m.to_vec(), sig.clone()),
    ];
    // A valid signature from a different key with the same parameters.
    let other = PrivateKey::new(LmsType::H5, OtsType::W4, [0xAB; 32], sk.id);
    let other_sig = other.sign_hss(&other.build_tree(2), q, &m).expect("q in range");
    cases.push(("other_key_same_I", pk.clone(), m.to_vec(), other_sig));

    cases
        .into_iter()
        .map(|(name, pk, msg, sig)| {
            let e = hss_verify(&pk, &msg, &sig).expect_err("negative vector must fail");
            json!({
                "name": name,
                "publicKey": hx(&pk),
                "message": hx(&msg),
                "signature": hx(&sig),
                "error": err_name(e),
            })
        })
        .collect()
}

fn addr(s: &str) -> Address {
    hex::decode(s).expect("hex").try_into().expect("20 bytes")
}

fn dec(x: &U256) -> String {
    // Minimal big-endian → decimal conversion.
    let mut n = *x;
    let mut digits = Vec::new();
    loop {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let cur = (rem << 8) | *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
        if n.iter().all(|&b| b == 0) {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).expect("ascii")
}

/// Fixed EIP-712 operations used for the known-answer tests.
pub fn kat_ops() -> Vec<(&'static str, Op)> {
    let k = |s: &[u8]| eip712::keccak256(s);
    let max = [0xFFu8; 32];
    let transfer_data = [
        &hex::decode("a9059cbb").expect("hex")[..],
        &[0u8; 12],
        &addr("2222222222222222222222222222222222222222"),
        &u256(5_000_000),
    ]
    .concat();
    vec![
        (
            "execute",
            Op::Execute {
                grant_id: u256(0),
                nonce: u256(7),
                target: addr("1111111111111111111111111111111111111111"),
                value: parse_u256("1000000000000000000").expect("u256"),
                data: transfer_data,
                call_gas: u256(100_000),
                deadline: 1_700_000_000,
            },
        ),
        (
            "executeEmptyDataMaxValues",
            Op::Execute {
                grant_id: max,
                nonce: max,
                target: addr("ffffffffffffffffffffffffffffffffffffffff"),
                value: max,
                data: Vec::new(),
                call_gas: max,
                deadline: u64::MAX,
            },
        ),
        (
            "approveTyped",
            Op::ApproveTyped {
                grant_id: u256(3),
                nonce: u256(1),
                domain_separator: k(b"counterparty domain"),
                type_hash: k(b"Order(uint256 id,uint256 amount)"),
                encoded_data: [u256(42), u256(1000)].concat(),
                approval_expiry: 1_700_003_600,
                deadline: 1_700_000_000,
            },
        ),
        (
            "grant",
            Op::Grant {
                grant_id: u256(0),
                nonce: u256(2),
                delegate_key_id: k(b"delegate key"),
                scope_root: k(b"scope root"),
                max_value_per_call: parse_u256("100000000000000000").expect("u256"),
                value_budget: parse_u256("1000000000000000000").expect("u256"),
                max_uses: 10,
                valid_after: 1_690_000_000,
                valid_until: 1_710_000_000,
                deadline: 1_700_000_000,
            },
        ),
        (
            "revoke",
            Op::Revoke {
                grant_id: u256(1),
                nonce: u256(4),
                target_grant_id: u256(2),
                deadline: 1_700_000_000,
            },
        ),
        (
            "rotate",
            Op::Rotate {
                grant_id: u256(0),
                nonce: u256(31),
                new_key_id: k(b"new master key"),
                deadline: 1_700_000_000,
            },
        ),
        (
            "invalidate",
            Op::Invalidate {
                grant_id: u256(1),
                nonce: u256(9),
                target_nonces: vec![u256(3), u256(5), u256(300)],
                deadline: 1_700_000_000,
            },
        ),
    ]
}

/// JSON form of an operation's fields (same names as the Solidity structs).
pub fn op_fields(op: &Op) -> Value {
    match op {
        Op::Execute { grant_id, nonce, target, value, data, call_gas, deadline } => json!({
            "grantId": dec(grant_id), "nonce": dec(nonce), "target": hx(target),
            "value": dec(value), "data": hx(data), "callGas": dec(call_gas), "deadline": deadline,
        }),
        Op::ApproveTyped {
            grant_id,
            nonce,
            domain_separator,
            type_hash,
            encoded_data,
            approval_expiry,
            deadline,
        } => json!({
            "grantId": dec(grant_id), "nonce": dec(nonce), "domainSeparator": hx(domain_separator),
            "typeHash": hx(type_hash), "encodedData": hx(encoded_data),
            "approvalExpiry": approval_expiry, "deadline": deadline,
            "approvalDigest": hx(&eip712::approval_digest(domain_separator, type_hash, encoded_data)),
        }),
        Op::Grant {
            grant_id,
            nonce,
            delegate_key_id,
            scope_root,
            max_value_per_call,
            value_budget,
            max_uses,
            valid_after,
            valid_until,
            deadline,
        } => json!({
            "grantId": dec(grant_id), "nonce": dec(nonce), "delegateKeyId": hx(delegate_key_id),
            "scopeRoot": hx(scope_root), "maxValuePerCall": dec(max_value_per_call),
            "valueBudget": dec(value_budget), "maxUses": max_uses, "validAfter": valid_after,
            "validUntil": valid_until, "deadline": deadline,
        }),
        Op::Revoke { grant_id, nonce, target_grant_id, deadline } => json!({
            "grantId": dec(grant_id), "nonce": dec(nonce),
            "targetGrantId": dec(target_grant_id), "deadline": deadline,
        }),
        Op::Rotate { grant_id, nonce, new_key_id, deadline } => json!({
            "grantId": dec(grant_id), "nonce": dec(nonce), "newKeyId": hx(new_key_id),
            "deadline": deadline,
        }),
        Op::Invalidate { grant_id, nonce, target_nonces, deadline } => json!({
            "grantId": dec(grant_id), "nonce": dec(nonce),
            "targetNonces": target_nonces.iter().map(dec).collect::<Vec<_>>(), "deadline": deadline,
        }),
    }
}

/// The two KAT domains (a local devnet and mainnet), to show digests are domain-bound.
pub fn kat_domains() -> Vec<(&'static str, Domain)> {
    vec![
        (
            "anvil",
            Domain {
                chain_id: u256(31337),
                verifying_contract: addr("5fbdb2315678afecb367f032d93f642f64180aa3"),
            },
        ),
        (
            "mainnet",
            Domain {
                chain_id: u256(1),
                verifying_contract: addr("00000000000000000000000000000000000000a1"),
            },
        ),
    ]
}

fn eip712_vectors() -> Value {
    let domains: Vec<Value> = kat_domains()
        .into_iter()
        .map(|(name, d)| {
            let ops: serde_json::Map<String, Value> = kat_ops()
                .into_iter()
                .map(|(opname, op)| {
                    let mut v = op_fields(&op);
                    v["primaryTypeHash"] = json!(hx(&op.type_hash()));
                    v["structHash"] = json!(hx(&op.struct_hash()));
                    v["digest"] = json!(hx(&op.digest(&d)));
                    (opname.to_string(), v)
                })
                .collect();
            json!({
                "name": name,
                "chainId": dec(&d.chain_id),
                "verifyingContract": hx(&d.verifying_contract),
                "domainSeparator": hx(&d.separator()),
                "ops": ops,
            })
        })
        .collect();
    let types: serde_json::Map<String, Value> = [
        ("Execute", eip712::EXECUTE_TYPE),
        ("ApproveTyped", eip712::APPROVE_TYPE),
        ("Grant", eip712::GRANT_TYPE),
        ("Revoke", eip712::REVOKE_TYPE),
        ("Rotate", eip712::ROTATE_TYPE),
        ("Invalidate", eip712::INVALIDATE_TYPE),
    ]
    .into_iter()
    .map(|(n, t)| {
        (n.to_string(), json!({"type": t, "typeHash": hx(&eip712::keccak256(t.as_bytes()))}))
    })
    .collect();
    json!({ "types": types, "domains": domains })
}

/// The full vector document.
pub fn generate() -> Value {
    json!({
        "description": "PQAA test vectors generated by `pqaa vectors` (rust/pqaa-signer). Deterministic: fixed seeds, deterministic LM-OTS randomiser (spec §3.3). Hex is 0x-prefixed; uint256 values are decimal strings.",
        "version": 1,
        "lms": lms_vectors(),
        "negative": negative_vectors(),
        "eip712": eip712_vectors(),
    })
}
