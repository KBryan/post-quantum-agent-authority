//! The operational signer of `PqaaClaimAccountR` (src/claim_operational.rs) and the frame
//! transactions it signs (src/claim_tx.rs). The transactions it signs are executed on EELS by
//! frame/claim_op_signer_eels.py.

use pqaa_signer::claim_operational::*;
use pqaa_signer::claim_recovery::{Block, ClaimSnapshot, Tree, RUNTIME};
use pqaa_signer::claim_tx::{ClaimFrame, ClaimTx, Rules, PROOF, VERIFY};
use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{KeyStore, KeygenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
use serde_json::Value;
use std::path::Path;

const NOW: u64 = 1_800_000_000;
const CHAIN: u64 = 99;
const ACCOUNT: [u8; 20] = [0xaa; 20];
const LMS_V: [u8; 20] = [0x9b; 20];
const RECIPIENT: [u8; 20] = [0x9a; 20];
const INIT: &str = include_str!("../../frame/out/PqaaClaimAccountR.hex");

fn hexd(s: &str) -> Vec<u8> {
    hex::decode(s.trim().trim_start_matches("0x")).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Transactions

#[test]
fn signature_hashes_match_txid() {
    let v: Vec<Value> = serde_json::from_str(include_str!("data/claim_tx_vectors.json")).unwrap();
    assert_eq!(v.len(), 60);
    let mut explicit = 0;
    for (i, x) in v.iter().enumerate() {
        let raw = hexd(x["raw"].as_str().unwrap());
        let tx = ClaimTx::decode(&raw).unwrap_or_else(|e| panic!("vector {i}: {e}"));
        assert_eq!(tx.encode(), raw, "vector {i}: round trip");
        let c1 = tx.sig_hash_40(Rules::C1f411a6).unwrap();
        assert_eq!(hex::encode(c1), x["c1f411a6"].as_str().unwrap()[2..], "vector {i}: c1f411a6");
        assert_eq!(tx.tx_hash(Rules::C1f411a6).unwrap()[..], c1[..32]);
        match x.get("1d62dd5e") {
            Some(want) => {
                explicit += 1;
                let d1 = tx.sig_hash_40(Rules::D1d62dd5e).unwrap();
                assert_eq!(hex::encode(d1), want.as_str().unwrap()[2..], "vector {i}: 1d62dd5e");
            }
            None if tx.frames.iter().any(|f| f.target.is_empty()) => {
                assert!(tx.sig_hash_40(Rules::D1d62dd5e).is_err(), "vector {i}: implicit target");
            }
            None => {}
        }
    }
    assert_eq!(explicit, 30);
}

/// Upstream's own vector (#12845 at 30041216, `two-blob-hashes`), not one from `txid.py`.
#[test]
fn upstream_two_blob_hashes_vector() {
    let v: Vec<Value> = serde_json::from_str(include_str!(
        "../../frame/upstream/eip-8141-pr12845-30041216-transaction-hash-vectors.json"
    ))
    .unwrap();
    let x = v.iter().find(|x| x["name"] == "two-blob-hashes").unwrap();
    let tx = ClaimTx::decode(&hexd(x["rawTransaction"].as_str().unwrap())).unwrap();
    assert_eq!(tx.blobs.len(), 2);
    let got = tx.sig_hash_40(Rules::D1d62dd5e).unwrap();
    assert_eq!(hex::encode(got), x["wideSigHash"].as_str().unwrap()[2..]);
}

#[test]
fn only_canonical_rlp_decodes() {
    let tx = signer_tx(3, 0, 10_000, &tree_of_bytes());
    let raw = tx.encode();
    assert_eq!(ClaimTx::decode(&raw).unwrap(), tx);
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(ClaimTx::decode(&trailing).is_err());
    let mut typed = raw.clone();
    typed[0] = 0x02;
    assert!(ClaimTx::decode(&typed).is_err());
    // The chain id 5 as [0x81, 0x05], and 0x0102 with a leading zero: the same transaction,
    // its outer list (0xf9 len len) one byte longer.
    let splice = |chain: u64, old: &[u8], new: &[u8]| {
        let mut t = tx.clone();
        t.chain_id = chain;
        let enc = t.encode();
        let head = match enc[1] {
            0xf8 => 3,
            0xf9 => 4,
            b => panic!("outer list header {b:#x}"),
        };
        assert_eq!(&enc[head..head + old.len()], old, "the chain id is the first field");
        let mut bad = enc[..head].to_vec();
        bad.extend(new);
        bad.extend(&enc[head + old.len()..]);
        let len =
            bad[2..head].iter().fold(0usize, |a, &x| a << 8 | x as usize) + new.len() - old.len();
        assert!(len < 256 || head == 4);
        let be = (len as u16).to_be_bytes();
        bad[2..head].copy_from_slice(&be[4 - head..]);
        assert!(ClaimTx::decode(&enc).is_ok());
        bad
    };
    assert!(ClaimTx::decode(&splice(5, &[0x05], &[0x81, 0x05])).is_err());
    assert!(
        ClaimTx::decode(&splice(0x0102, &[0x82, 0x01, 0x02], &[0x83, 0x00, 0x01, 0x02])).is_err()
    );
    // The same splice, canonical, decodes: the refusals above are for the encoding alone.
    assert!(ClaimTx::decode(&splice(0x0102, &[0x82, 0x01, 0x02], &[0x82, 0x01, 0x02])).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Gas

#[test]
fn proof_gas_gives_every_eels_row() {
    let csv = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../frame/results/eels-claim-z-c1f411a6/claim-key-frames.csv"),
    )
    .unwrap();
    let mut lines = csv.lines();
    let head: Vec<&str> = lines.next().unwrap().split(',').collect();
    let col = |n: &str| head.iter().position(|h| *h == n).unwrap();
    let (mut rows, mut types) = (0, std::collections::BTreeSet::new());
    for line in lines {
        let r: Vec<&str> = line.split(',').collect();
        if r[col("design")] != "D" || r[col("m")] != "32" {
            continue;
        }
        let lms = LmsType::parse(&format!("H{}", r[col("h")])).unwrap();
        let ots = OtsType::parse(&format!("W{}", r[col("w")])).unwrap();
        let q: u32 = r[col("q")].parse().unwrap();
        let hashes: u32 = r[col("chain_hashes")].parse().unwrap();
        let need: u64 = r[col("proof_limit_needed")].parse().unwrap();
        assert_eq!(proof_gas(lms, ots, q, hashes), Some(need), "{line}");
        // The checksum makes the total a multiple of 2^w - 1: needs are 267 (2^w - 1) apart.
        assert_eq!(hashes % ((1 << ots.w()) - 1), 0, "{line}");
        types.insert((lms.name(), ots.name()));
        rows += 1;
    }
    assert_eq!((rows, types.len()), (180, 8));
    for lms in [LmsType::H15, LmsType::H20, LmsType::H25] {
        assert_eq!(verifier_base(lms, OtsType::W4), None);
    }
}

// ---------------------------------------------------------------------------------------------
// The signer

fn runtime() -> Vec<u8> {
    let init = hexd(INIT);
    init.windows(RUNTIME.0).find(|w| hex::encode(keccak256(w)) == RUNTIME.1).unwrap().to_vec()
}

fn tree_of_bytes() -> Tree {
    let mut key = [0; 32];
    key[..4].copy_from_slice(&5u32.to_be_bytes());
    key[4..8].copy_from_slice(&3u32.to_be_bytes());
    key[8..24].fill(7);
    Tree { key, root: [7; 32] }
}

fn create(dir: &Path, mut o: KeygenOptions) -> KeyStore {
    o.witnesses = vec![dir.join("witness")];
    KeyStore::create_dir(&dir.join("key"), &o).unwrap()
}

fn tree(ks: &KeyStore) -> Tree {
    Tree::from_public_key(ks.public_key()).unwrap()
}

fn word(x: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The account holding `t` from `n0`, at `nonce`, in the head and the final block.
fn state(t: &Tree, n0: u64, nonce: u64) -> ClaimSnapshot {
    let mut code = runtime();
    code.extend(LMS_V);
    code.extend([0xa3; 20]);
    code.push(36);
    code.extend([9; 64]);
    let block = |number: u64, timestamp| Block {
        number,
        hash: [number as u8; 32],
        timestamp,
        nonce,
        slot0: t.key,
        slot1: t.root,
        slot2: word(n0),
        retired: [0; 32],
    };
    ClaimSnapshot {
        chain_id: CHAIN,
        account: ACCOUNT,
        code,
        retired_slot: t.retired_slot(),
        head: block(1000, NOW - 12),
        finalized: block(930, NOW - 900),
    }
}

fn claim(t: &Tree, window: u64) -> Vec<u8> {
    [&[64, 32][..], &claim_key(t, window), &[0; 32]].concat()
}

/// A transfer of 1 wei from the account at `nonce`, proved by `t` at window `nonce - n0`.
fn signer_tx(nonce: u64, n0: u64, limit: u64, t: &Tree) -> ClaimTx {
    let frame = |mode, flags, target: &[u8], exe, state, value: u8, data: Vec<u8>| ClaimFrame {
        mode,
        flags,
        target: target.to_vec(),
        execution_gas: exe,
        state_gas: state,
        value: word(value as u64),
        data,
    };
    ClaimTx {
        chain_id: CHAIN,
        nonce_keys: vec![],
        nonce,
        sender: ACCOUNT,
        frames: vec![
            frame(PROOF, 0, &LMS_V, limit, 0, 0, claim(t, nonce - n0)),
            frame(VERIFY, 3, &[], 10_000, 0, 0, vec![]),
            frame(2, 0, &RECIPIENT, 30_000, 400_000, 1, vec![]),
        ],
        max_fee: word(10u64.pow(17)),
        max_priority_fee: word(10u64.pow(9)),
        blobs: vec![],
    }
}

fn sign(ks: &KeyStore, tx: &ClaimTx, st: &ClaimSnapshot) -> Result<OpSigned, String> {
    sign_with(ks, tx, st, Rules::C1f411a6)
}

/// [`sign`], stating a skip of `skip_windows` whole windows.
fn sign_skipping(
    ks: &KeyStore,
    tx: &ClaimTx,
    st: &ClaimSnapshot,
    skip_windows: u32,
) -> Result<OpSigned, String> {
    let rules = Rules::C1f411a6;
    sign_operational(ks, &OpRequest { tx, state: st, rules, now: NOW, skip_windows })
}

fn sign_with(
    ks: &KeyStore,
    tx: &ClaimTx,
    st: &ClaimSnapshot,
    rules: Rules,
) -> Result<OpSigned, String> {
    sign_operational(ks, &OpRequest { tx, state: st, rules, now: NOW, skip_windows: 0 })
}

fn next(ks: &KeyStore) -> u32 {
    ks.status().unwrap().next
}

/// The signed transaction's proof verifies over its signature hash at the leaf it names, in the
/// nonce's window, and its limit covers what it needs.
fn verified(ks: &KeyStore, s: &OpSigned, rules: Rules) {
    let t = tree(ks);
    let f = &s.tx.frames[s.frame];
    let (c, proof) = f.claim_and_proof().unwrap();
    assert_eq!(c, claim(&t, s.window));
    let sh = s.tx.sig_hash_40(rules).unwrap();
    assert_eq!(sh, s.sig_hash);
    let pk = ks.lms_public_key();
    let v = lms::hss_verify(ks.public_key(), &sh[..32], proof).unwrap();
    assert_eq!(v.levels, [(s.leaf, pk.lms.height())]);
    assert_eq!(proof.len(), lms::hss1_sig_len(pk.lms, pk.ots));
    assert!(s.leaf / K == s.window as u32, "leaf {} outside window {}", s.leaf, s.window);
    assert_eq!(f.execution_gas, s.limit);
    assert!(s.need <= s.limit && s.limit >= s.given_limit);
    assert_eq!(s.limit, refit(ks, s, rules), "the fit, done again from the signature");
}

/// The proof frame's limit, fitted again as the signer does it, from the leaf and the randomiser
/// C in the signature: raise the limit to the need until it covers it, then take the first limit
/// from the lowest need seen that covers its own. Also checks that no limit in that range below
/// the signed one covers its need.
fn refit(ks: &KeyStore, s: &OpSigned, rules: Rules) -> u64 {
    let pk = ks.lms_public_key();
    let proof = s.tx.frames[s.frame].claim_and_proof().unwrap().1;
    let c: [u8; 32] = proof[12..44].try_into().unwrap();
    let mut t = s.tx.clone();
    let mut need = |limit: u64| {
        t.frames[s.frame].execution_gas = limit;
        let h = t.sig_hash_40(rules).unwrap();
        let hashes = lms::chain_hashes_at(&pk.id, pk.ots, s.leaf, &c, &h[..32]);
        proof_gas(pk.lms, pk.ots, s.leaf, hashes).unwrap()
    };
    let (mut limit, mut lowest) = (s.given_limit, u64::MAX);
    let found = loop {
        let n = need(limit);
        lowest = lowest.min(n);
        if n <= limit {
            break limit;
        }
        limit = n;
    };
    let start = lowest.max(s.given_limit);
    let got = (start..=found).find(|&l| need(l) <= l).unwrap();
    assert_eq!(need(got), s.need);
    got
}

/// The fit over 2,000 random randomisers C of one leaf, against the definition: the limit is
/// at least the given one and covers its own need, and no limit from the lowest need the raising
/// saw up to it covers its own.
#[test]
fn the_fit_is_the_first_limit_that_covers_its_need() {
    let t = tree_of_bytes();
    let mut blank = signer_tx(3, 0, 0, &t);
    blank.frames[0].data.extend(vec![0; lms::hss1_sig_len(LmsType::H5, OtsType::W4)]);
    let mut seed = [0u8; 32];
    for k in 0..2_000u32 {
        seed[..4].copy_from_slice(&k.to_be_bytes());
        let c = keccak256(&seed);
        let q = 12 + k % 4;
        let given = [0, 10_000, 150_000, 400_000][(k / 4 % 4) as usize];
        let mut tx = blank.clone();
        let need = |tx: &mut ClaimTx, l: u64| {
            tx.frames[0].execution_gas = l;
            let h = tx.sig_hash_40(Rules::C1f411a6).unwrap();
            let hashes = lms::chain_hashes_at(&t.id(), OtsType::W4, q, &c, &h[..32]);
            proof_gas(LmsType::H5, OtsType::W4, q, hashes).unwrap()
        };
        let (limit, sig_hash, n) = fit_proof_limit(&blank, 0, Rules::C1f411a6, given, |d| {
            let hashes = lms::chain_hashes_at(&t.id(), OtsType::W4, q, &c, d);
            proof_gas(LmsType::H5, OtsType::W4, q, hashes).unwrap()
        })
        .unwrap();
        assert!(limit >= given && n <= limit && need(&mut tx, limit) == n, "k = {k}");
        assert_eq!(tx.sig_hash_40(Rules::C1f411a6).unwrap(), sig_hash);
        // The definition: raise the limit to the need until it covers it, noting the lowest
        // need; the limit is the first from there (and from the given one) that covers its own.
        let (mut l, mut lowest) = (given, u64::MAX);
        let found = loop {
            let m = need(&mut tx, l);
            lowest = lowest.min(m);
            if m <= l {
                break l;
            }
            l = m;
        };
        let first = (lowest.max(given)..=found).find(|&l| need(&mut tx, l) <= l);
        assert_eq!(first, Some(limit), "k = {k}");
    }
}

#[test]
fn signs_fits_and_reuses() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 0));
    let t = tree(&ks);
    let st = state(&t, 0, 3);
    let tx = signer_tx(3, 0, 10_000, &t);
    let s = sign_skipping(&ks, &tx, &st, 3).unwrap();
    verified(&ks, &s, Rules::C1f411a6);
    assert_eq!((s.leaf, s.window, s.n0, s.reused), (12, 3, 0, false));
    assert!(s.limit > 100_000, "a W4 proof needs far more than 10,000: {}", s.limit);
    // The same transaction again: the same leaf and bytes, no new leaf.
    let again = sign(&ks, &tx, &st).unwrap();
    assert_eq!((again.leaf, again.reused, again.tx.encode()), (12, true, s.tx.encode()));
    // Signing the signed transaction (its proof as long as a signature) is the same request.
    let signed_input = sign(&ks, &s.tx, &st).unwrap();
    assert!(signed_input.reused);
    // A variant (another fee) takes the next leaf; the window has K = 4.
    let mut leaves = vec![12];
    for fee in 1..4u64 {
        let mut v = tx.clone();
        v.max_priority_fee = word(fee);
        let s = sign(&ks, &v, &st).unwrap();
        verified(&ks, &s, Rules::C1f411a6);
        leaves.push(s.leaf);
    }
    assert_eq!(leaves, [12, 13, 14, 15]);
    let mut fifth = tx.clone();
    fifth.max_priority_fee = word(99);
    let e = sign(&ks, &fifth, &st).unwrap_err();
    assert!(e.contains("every leaf of its window"), "{e}");
    assert_eq!(next(&ks), 16);
}

#[test]
fn a_limit_above_the_need_is_kept() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W8, 4, 0));
    let t = tree(&ks);
    let s = sign(&ks, &signer_tx(0, 0, 2_000_000, &t), &state(&t, 0, 0)).unwrap();
    verified(&ks, &s, Rules::C1f411a6);
    assert_eq!(s.limit, 2_000_000);
}

#[test]
fn rules_1d62dd5e() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 2));
    let t = tree(&ks);
    let st = state(&t, 2, 2);
    let tx = signer_tx(2, 2, 10_000, &t);
    let e = sign_with(&ks, &tx, &st, Rules::D1d62dd5e).unwrap_err();
    assert!(e.contains("no implicit target"), "{e}");
    assert_eq!(next(&ks), 0);
    let mut x = tx.clone();
    x.frames[1].target = ACCOUNT.to_vec();
    let s = sign_with(&ks, &x, &st, Rules::D1d62dd5e).unwrap();
    verified(&ks, &s, Rules::D1d62dd5e);
    assert_ne!(s.sig_hash, s.tx.sig_hash_40(Rules::C1f411a6).unwrap());
}

#[test]
fn every_refusal_uses_no_leaf() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 2));
    let t = tree(&ks);
    let other = {
        let d2 = tempfile::tempdir().unwrap();
        tree(&create(d2.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 2)))
    };
    let st = state(&t, 2, 5);
    let tx = signer_tx(5, 2, 10_000, &t);
    type Change = Box<dyn Fn(&mut ClaimTx, &mut ClaimSnapshot)>;
    let cases: Vec<(&str, Change)> = vec![
        ("another chain", Box::new(|x, _| x.chain_id += 1)),
        ("sender", Box::new(|x, _| x.sender = [0xbb; 20])),
        (
            "is used",
            Box::new(|x, s| {
                *x = signer_tx(4, 2, 10_000, &tree_of(s));
            }),
        ),
        ("not this key's for window", Box::new(|x, s| x.frames[0].data = claim(&tree_of(s), 2))),
        (
            "not this key's for window",
            Box::new(|x, _| {
                let n = x.frames[0].data.len();
                x.frames[0].data[n - 1] = 1; // a non-zero msg
            }),
        ),
        ("neither empty nor", Box::new(|x, _| x.frames[0].data.push(0))),
        ("0 proof frames", Box::new(|x, _| x.frames[0].target = [0x9c; 20].to_vec())),
        (
            "2 proof frames",
            Box::new(|x, _| {
                let f = x.frames[0].clone();
                x.frames.push(f);
            }),
        ),
        ("no VERIFY frame", Box::new(|x, _| x.frames[1].data = vec![1])),
        ("no VERIFY frame", Box::new(|x, _| x.frames[1].target = [0x01; 20].to_vec())),
        ("ELIDED_FLAG", Box::new(|x, _| x.frames[0].flags = 0x40)),
        (
            "more than an hour old",
            Box::new(|_, s| {
                s.head.timestamp = NOW - 3601;
                s.finalized.timestamp = NOW - 4000;
            }),
        ),
        ("from the future", Box::new(|_, s| s.head.timestamp = NOW + 61)),
        ("another tree", Box::new(|_, s| s.retired_slot = [1; 32])),
        (
            "not the account's tree",
            Box::new(move |_, s| {
                s.head.slot0 = other.key;
                s.head.slot1 = other.root;
            }),
        ),
        ("retired", Box::new(|_, s| s.head.retired = word(1))),
        (
            "n0 is 3",
            Box::new(|x, s| {
                s.head.slot2 = word(3);
                x.frames[0].data = claim(&tree_of(s), 2);
            }),
        ),
        ("not PqaaClaimAccountR", Box::new(|_, s| s.code[0] ^= 1)),
        (
            "not PqaaClaimAccountR",
            Box::new(|_, s| {
                s.code.pop();
            }),
        ),
        ("final block is after", Box::new(|_, s| s.finalized.number = 1001)),
        ("lower at the head", Box::new(|_, s| s.finalized.nonce = 6)),
        (
            "below the account's n0",
            Box::new(|x, s| {
                s.head.nonce = 1;
                s.finalized.nonce = 1;
                x.nonce = 1;
            }),
        ),
    ];
    for (want, change) in cases {
        let (mut x, mut s) = (tx.clone(), st.clone());
        change(&mut x, &mut s);
        let e = sign(&ks, &x, &s).unwrap_err();
        assert!(e.contains(want), "{want}: {e}");
        assert_eq!(next(&ks), 0, "{want}: a leaf was used");
    }
    // The unchanged request signs.
    let s = sign_skipping(&ks, &tx, &st, 3).unwrap();
    assert_eq!((s.leaf, s.window), (12, 3));
}

/// What EIP-8141 leaves for a later fork to define is refused before a leaf is used ("Forward
/// Compatibility", 3c628d52), and everything it defines today still signs.
#[test]
fn only_what_eip_8141_defines_is_signed() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 2));
    let t = tree(&ks);
    let st = state(&t, 2, 5);
    let tx = signer_tx(5, 2, 10_000, &t);
    let with = |mode, flags| {
        let mut x = tx.clone();
        x.frames.push(ClaimFrame { mode, flags, ..tx.frames[2].clone() });
        x
    };
    let frames = |n| {
        let mut x = tx.clone();
        x.frames.resize(n, tx.frames[2].clone());
        x
    };
    let mut refused: Vec<(&str, ClaimTx)> = vec![
        ("nonce keys", ClaimTx { nonce_keys: vec![word(7)], ..tx.clone() }),
        ("nonce keys", ClaimTx { nonce_keys: vec![word(0)], ..tx.clone() }),
        ("65 frames", frames(65)),
        ("unknown mode 4", with(4, 0)),
        ("unknown mode 255", with(255, 0)),
    ];
    for bit in 3..8 {
        for mode in 0..3 {
            refused.push(("not defined for mode", with(mode, 1 << bit)));
        }
    }
    for bit in (0..8).filter(|&b| b != 6) {
        let mut x = tx.clone();
        x.frames[0].flags = 1 << bit; // the account's own proof frame; bit 6 is ELIDED_FLAG
        refused.push(("not defined for mode 3", x));
    }
    for rules in [Rules::C1f411a6, Rules::D1d62dd5e] {
        for (want, x) in &refused {
            let mut x = x.clone();
            x.frames[1].target = ACCOUNT.to_vec(); // 1d62dd5e has no implicit target
            let e = sign_with(&ks, &x, &st, rules).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
            assert_eq!(next(&ks), 0, "{want}: a leaf was used");
        }
    }
    // Defined today: the most frames, and every defined flag bit and mode. One leaf each.
    for (i, x) in [frames(64), with(0, 1), with(2, 4), with(1, 2)].iter().enumerate() {
        // The first signature of the key skips windows 0 to 2.
        let s = sign_skipping(&ks, x, &st, if i == 0 { 3 } else { 0 }).unwrap();
        assert_eq!(s.leaf, 12 + i as u32);
        verified(&ks, &s, Rules::C1f411a6);
    }
}

fn tree_of(s: &ClaimSnapshot) -> Tree {
    Tree { key: s.head.slot0, root: s.head.slot1 }
}

#[test]
fn an_unbound_key_binds_n0_from_the_final_block() {
    let d = tempfile::tempdir().unwrap();
    let ks =
        create(d.path(), KeygenOptions::frame_n0_at_first_signature(LmsType::H5, OtsType::W4, 4));
    let t = tree(&ks);
    assert_eq!(ks.frame_start_nonce().unwrap(), None);
    let st = state(&t, 5, 6);
    let tx = signer_tx(6, 5, 10_000, &t);
    // The rotation that installed it is not final: the final block still has the old tree.
    let mut pending = st.clone();
    pending.finalized.slot0 = tree_of_bytes().key;
    let e = sign(&ks, &tx, &pending).unwrap_err();
    assert!(e.contains("not bound yet"), "{e}");
    let mut pending = st.clone();
    pending.finalized.slot2 = word(4);
    assert!(sign(&ks, &tx, &pending).unwrap_err().contains("not bound yet"));
    assert_eq!((ks.frame_start_nonce().unwrap(), next(&ks)), (None, 0));
    // Final, but nonce 5's window is unused: the skip must be stated, and a refusal leaves n0
    // unbound.
    for wrong in [0, 2] {
        let e = sign_skipping(&ks, &tx, &st, wrong).unwrap_err();
        assert!(e.contains("--skip-windows 1"), "{e}");
        assert_eq!((ks.frame_start_nonce().unwrap(), next(&ks)), (None, 0));
    }
    // It binds n0 = 5 with its first leaf, window 1.
    let s = sign_skipping(&ks, &tx, &st, 1).unwrap();
    verified(&ks, &s, Rules::C1f411a6);
    assert_eq!((s.n0, s.window, s.leaf), (5, 1, 4));
    assert_eq!(ks.frame_start_nonce().unwrap(), Some(5));
    // Bound: an account that says otherwise is refused.
    let mut moved = state(&t, 4, 6);
    moved.head.slot2 = word(4);
    let e = sign(&ks, &signer_tx(6, 4, 10_000, &t), &moved).unwrap_err();
    assert!(e.contains("this key's is 5"), "{e}");
}

#[test]
fn a_key_that_is_not_operational_is_refused() {
    let d = tempfile::tempdir().unwrap();
    for (i, o) in [
        KeygenOptions::frame(LmsType::H5, OtsType::W4, 2, 0),
        KeygenOptions::recovery(LmsType::H5, OtsType::W4),
    ]
    .into_iter()
    .enumerate()
    {
        let want = "keygen --frame-k 4";
        let sub = d.path().join(i.to_string());
        let ks = create(&sub, o);
        let t = tree(&ks);
        let e = sign(&ks, &signer_tx(1, 0, 10_000, &t), &state(&t, 0, 1)).unwrap_err();
        assert!(e.contains(want), "{e}");
    }
}

#[test]
fn a_height_whose_verifier_gas_was_not_measured_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H15, OtsType::W4, 4, 0));
    let t = tree(&ks);
    let e = sign(&ks, &signer_tx(1, 0, 10_000, &t), &state(&t, 0, 1)).unwrap_err();
    assert!(e.contains("only H5 and H10"), "{e}");
    assert_eq!(next(&ks), 0);
}

// ---------------------------------------------------------------------------------------------
// Skipped windows (review of 155b1ac)

/// The bytes of every file of the key and its witness.
fn files(dir: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut m = std::collections::BTreeMap::new();
    for sub in ["key", "witness"] {
        for f in std::fs::read_dir(dir.join(sub)).unwrap() {
            let p = f.unwrap().path();
            m.insert(p.clone(), std::fs::read(p).unwrap());
        }
    }
    m
}

/// Signing a nonce whose window is ahead burns every window before it, so it is refused unless
/// the skip is stated, whatever the state file says the account's nonce is.
#[test]
fn a_signature_that_skips_windows_is_refused_and_changes_nothing() {
    for (lms_t, far) in [(LmsType::H10, 255), (LmsType::H5, 7)] {
        let d = tempfile::tempdir().unwrap();
        let ks = create(d.path(), KeygenOptions::frame(lms_t, OtsType::W4, 4, 0));
        let t = tree(&ks);
        let far_tx = signer_tx(far as u64, 0, 10_000, &t);
        assert_eq!(next(&ks), 0);
        let before = files(d.path());
        // The head nonce exempts nothing: it comes from a node.
        for head in [0, far as u64] {
            for stated in [0, 1, far - 1, far + 1, u32::MAX] {
                let e = sign_skipping(&ks, &far_tx, &state(&t, 0, head), stated).unwrap_err();
                for part in [
                    format!("{far} whole windows"),
                    format!("{} leaves", 4 * far),
                    format!("--skip-windows {far}"),
                ] {
                    assert!(e.contains(&part), "{part}: {e}");
                }
                assert!(files(d.path()) == before, "a refusal wrote to the key store");
            }
        }
        // Nonce 0 still signs, with its first leaf. The rest of its window is not a whole window:
        // the skip to the last nonce is one window less, and burns three leaves more.
        let st = state(&t, 0, 0);
        assert_eq!(sign(&ks, &signer_tx(0, 0, 10_000, &t), &st).unwrap().leaf, 0);
        let e = sign(&ks, &far_tx, &st).unwrap_err();
        assert!(e.contains(&format!("{} whole windows", far - 1)), "{e}");
        assert!(e.contains(&format!("{} leaves", 4 * far - 1)), "{e}");
        // Stated, it signs.
        let s = sign_skipping(&ks, &far_tx, &st, far - 1).unwrap();
        verified(&ks, &s, Rules::C1f411a6);
        assert_eq!((s.leaf, s.reused, next(&ks)), (4 * far, false, 4 * far + 1));
    }
}

/// Consecutive nonces, several of them pending, need no skip, and stating one is refused. A
/// digest already bound signs again whatever skip is stated, and uses no leaf.
#[test]
fn consecutive_nonces_and_signing_again_need_no_skip() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 2));
    let t = tree(&ks);
    let st = state(&t, 2, 2); // the account stays at nonce 2: all later ones are pending
    let mut signed = vec![];
    for n in 2..6 {
        let tx = signer_tx(n, 2, 10_000, &t);
        assert!(sign_skipping(&ks, &tx, &st, 1).unwrap_err().contains("skip 0 whole windows"));
        let s = sign(&ks, &tx, &st).unwrap();
        assert_eq!(s.leaf, 4 * (n - 2) as u32);
        // A window used in full, or in part, is not skipped by the next nonce.
        for fee in 0..n - 2 {
            let mut v = tx.clone();
            v.max_priority_fee = word(fee);
            sign(&ks, &v, &st).unwrap();
        }
        signed.push((tx, s));
    }
    // Two nonces ahead skips one window. Refused, then stated, then asked again both ways.
    let ahead = signer_tx(7, 2, 10_000, &t);
    assert!(sign(&ks, &ahead, &st).unwrap_err().contains("--skip-windows 1"));
    let s = sign_skipping(&ks, &ahead, &st, 1).unwrap();
    assert_eq!(s.leaf, 20);
    signed.push((ahead, s));
    let before = files(d.path());
    for (tx, s) in &signed {
        for stated in [0, 1, 9] {
            let again = sign_skipping(&ks, tx, &st, stated).unwrap();
            assert_eq!((again.reused, again.tx.encode()), (true, s.tx.encode()));
        }
    }
    assert!(files(d.path()) == before, "signing again wrote to the key store");
}

/// The option through the CLI: the refusal names it, and the command it gives signs.
#[test]
fn cli_skip_windows() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 0));
    let t = tree(&ks);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut st = state(&t, 0, 5);
    (st.head.timestamp, st.finalized.timestamp) = (now - 12, now - 900);
    let path = |n: &str| d.path().join(n).to_str().unwrap().to_string();
    std::fs::write(path("state.json"), serde_json::to_string(&st).unwrap()).unwrap();
    let raw = hex::encode(signer_tx(5, 0, 10_000, &t).encode());
    std::fs::write(path("tx.hex"), format!("0x{raw}")).unwrap();
    drop(ks);
    let run = |extra: &[&str]| {
        let (dir, tx, state) = (path("key"), path("tx.hex"), path("state.json"));
        let args = ["claim-sign", "--dir", &dir, "--tx", &tx, "--state", &state];
        std::process::Command::new(env!("CARGO_BIN_EXE_pqaa"))
            .args(args)
            .args(extra)
            .output()
            .unwrap()
    };
    for extra in [&[][..], &["--skip-windows", "4"], &["--skip-windows", "x"]] {
        let o = run(extra);
        assert!(!o.status.success() && o.stdout.is_empty(), "{extra:?}: {o:?}");
    }
    let o = run(&[]);
    let err = String::from_utf8(o.stderr).unwrap();
    for part in ["5 whole windows", "20 leaves", "--skip-windows 5"] {
        assert!(err.contains(part), "{part}: {err}");
    }
    for reused in [false, true] {
        let o = run(&["--skip-windows", "5"]);
        assert!(o.status.success(), "{o:?}");
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!((&v["leaf"], &v["reused"]), (&Value::from(20), &Value::from(reused)));
    }
}

/// A network relaunched under the same chain ID, with the account back at nonce 0 and a lower
/// block number: the signer accepts the state, and only the store's `next` keeps leaves apart.
#[test]
fn a_relaunch_under_the_same_chain_id_reuses_no_leaf() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, 0));
    let t = tree(&ks);
    let first = sign(&ks, &signer_tx(0, 0, 10_000, &t), &state(&t, 0, 0)).unwrap();
    assert_eq!((first.leaf, next(&ks)), (0, 1));

    let mut st = state(&t, 0, 0);
    (st.head.number, st.finalized.number) = (20, 10);
    let mut tx = signer_tx(0, 0, 10_000, &t);
    tx.max_fee = word(2 * 10u64.pow(17)); // another transaction
    let second = sign(&ks, &tx, &st).unwrap();
    assert_eq!((second.leaf, second.reused), (1, false));
    verified(&ks, &second, Rules::C1f411a6);

    // Once network 1 went on to nonce 1, nonce 0 is refused.
    sign(&ks, &signer_tx(1, 0, 10_000, &t), &state(&t, 0, 1)).unwrap();
    tx.max_fee = word(3 * 10u64.pow(17));
    let e = sign(&ks, &tx, &st).unwrap_err();
    assert!(e.contains("every leaf of its window"), "{e}");
    assert_eq!(next(&ks), 5);
}
