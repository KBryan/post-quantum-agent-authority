//! Review finding R3 (Phase 8 stage 2 independent review; `docs/phase8-r3-design.md`, option A).
//! Before the fix, the first `frame-sign --n0 N` of a `--frame-n0-at-first-signature` key bound
//! `N` for good, checked against nothing. The easy mistake was the rotation's own nonce, since
//! `rotate` sets `n0 = nonce + 1`. The key then signed outside the account's window at every
//! nonce.
//!
//! Now an unbound key's `n0` comes from the `Rotated` log of the rotation that installed it
//! (`--rotated-log`, a log or a receipt). The signer checks the log's key word, root and account;
//! a bare `--n0` never binds. Every refusal comes before any leaf is used. On EELS:
//! `frame/phase8_r3_wrong_n0.py`.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const ACCOUNT: &str = "0x9a9a0000000000000000000000000000000000a3";
const OTHER: &str = "0x9a9a0000000000000000000000000000000000b4";
/// HSS signature length of an H5/W2 key (`lms::hss1_sig_len`), which the transaction commits to.
const SIG_LEN: u64 = 4464;

fn pqaa(args: &[&str]) -> (i32, Value) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let text = if o.stdout.is_empty() { o.stderr } else { o.stdout };
    (o.status.code().unwrap(), serde_json::from_slice(&text).unwrap())
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

struct Key {
    dir: PathBuf,
    wit: PathBuf,
    word: [u8; 32],
    root: [u8; 32],
    tmp: tempfile::TempDir,
}

impl Key {
    fn new() -> Key {
        let tmp = tempfile::tempdir().unwrap();
        let (dir, wit) = (tmp.path().join("t1"), tmp.path().join("w"));
        let (rc, info) = pqaa(&[
            "keygen",
            "--dir",
            dir.to_str().unwrap(),
            "--witness",
            wit.to_str().unwrap(),
            "--lms",
            "H5",
            "--ots",
            "W2",
            "--frame-k",
            "4",
            "--frame-n0-at-first-signature",
        ]);
        assert_eq!(rc, 0, "{info}");
        let pk = hex::decode(&info["publicKey"].as_str().unwrap()[2..]).unwrap();
        let mut word = [0u8; 32];
        word[..24].copy_from_slice(&pk[4..28]);
        Key { dir, wit, word, root: pk[28..60].try_into().unwrap(), tmp }
    }

    fn file(&self, name: &str, v: &Value) -> String {
        let p = self.tmp.path().join(name);
        std::fs::write(&p, v.to_string()).unwrap();
        p.to_str().unwrap().to_string()
    }

    /// An operational transaction at `nonce` from `ACCOUNT`; `tip` varies its digest.
    fn tx(&self, nonce: u64, tip: u64) -> String {
        let tx = json!({"chainId": 1, "nonce": nonce, "sender": ACCOUNT,
            "frames": [
                {"mode": 1, "flags": 3, "target": null, "executionGas": 290000, "stateGas": 0,
                 "value": "0x0", "data": "0x"},
                {"mode": 2, "flags": 0, "target": OTHER, "executionGas": 50000, "stateGas": 0,
                 "value": "0x1", "data": "0x"}],
            "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": SIG_LEN}],
            "maxFee": "0x16345785d8a0000", "maxPriorityFeePerGas": format!("{tip:#x}"),
            "blobVersionedHashes": []});
        self.file(&format!("tx-{nonce}-{tip}.json"), &tx)
    }

    fn sign(&self, extra: &[&str]) -> (i32, Value) {
        let mut a = vec![
            "frame-sign",
            "--dir",
            self.dir.to_str().unwrap(),
            "--witness",
            self.wit.to_str().unwrap(),
        ];
        a.extend_from_slice(extra);
        pqaa(&a)
    }

    /// `n0` as the account's `Rotated` log has it.
    fn log(&self, address: &str, n0: u64) -> Value {
        let mut t = [0u8; 32];
        t[24..].copy_from_slice(&n0.to_be_bytes());
        let topic = pqaa_signer::frame::rotated_topic();
        json!({"address": address, "topics": [h(&topic), h(&t), h(&[0u8; 32])],
               "data": h(&[self.word, self.root].concat()), "removed": false,
               "blockNumber": "0x64", "blockHash": h(&[0xbb; 32])})
    }

    /// `sign` with a log from a final block (review finding R14, `phase8_r14_r17.rs`).
    fn sign_final(&self, extra: &[&str]) -> (i32, Value) {
        let b = self.file("block.json", &json!({"number": "0x64", "hash": h(&[0xbb; 32])}));
        let mut a = extra.to_vec();
        a.extend_from_slice(&["--rotation-block", &b, "--finalized-block", "100"]);
        self.sign(&a)
    }
}

fn refused(r: (i32, Value), what: &str) {
    assert_ne!(r.0, 0, "{what}: {}", r.1);
    let e = r.1["error"].as_str().unwrap_or_default().to_string();
    assert!(e.contains(what), "expected {what:?} in {e:?}");
}

/// The rotation landed at nonce 5, so the chain's n0 is 6. `--n0 5` (or 6) no longer binds;
/// the log does, and the key signs nonce 6 at leaf 0, which the account accepts.
#[test]
fn r3_n0_never_binds_the_log_does() {
    let k = Key::new();
    let tx6 = k.tx(6, 1);
    refused(k.sign(&["--tx", &tx6, "--n0", "5"]), "--n0 does not bind");
    refused(k.sign(&["--tx", &tx6, "--n0", "6"]), "--n0 does not bind");
    refused(
        k.sign(&["--nonce", "6", "--sig-hash", &h(&[1; 32]), "--n0", "6"]),
        "--n0 does not bind",
    );
    let log = k.file("log.json", &k.log(ACCOUNT, 6));
    let (rc, v) = k.sign_final(&["--tx", &tx6, "--rotated-log", &log]);
    assert_eq!((rc, v["n0"].as_u64(), v["leaf"].as_u64()), (0, Some(6), Some(0)), "{v}");
    // Bound: --n0 is a check again, and so is the log.
    refused(k.sign(&["--tx", &k.tx(7, 1), "--n0", "5"]), "n0 mismatch");
    let (rc, v) = k.sign(&["--tx", &k.tx(7, 1), "--n0", "6"]);
    assert_eq!((rc, v["leaf"].as_u64()), (0, Some(4)), "{v}");
    let other = k.file("log7.json", &k.log(ACCOUNT, 7));
    refused(k.sign(&["--tx", &k.tx(8, 1), "--rotated-log", &other]), "n0 mismatch");
    let (rc, v) = k.sign(&["--tx", &k.tx(8, 1), "--rotated-log", &log]);
    assert_eq!((rc, v["leaf"].as_u64()), (0, Some(8)), "{v}");
}

/// A receipt (`eth_getTransactionReceipt`) binds as its log does; other logs in it are skipped.
#[test]
fn r3_a_receipt_binds() {
    let k = Key::new();
    let unrelated = json!({"address": ACCOUNT, "topics": [h(&[7; 32])], "data": "0x"});
    let receipt = json!({"status": "0x1", "logs": [unrelated, k.log(ACCOUNT, 3)]});
    let r = k.file("receipt.json", &receipt);
    let (rc, v) = k.sign_final(&["--tx", &k.tx(3, 1), "--rotated-log", &r]);
    assert_eq!((rc, v["n0"].as_u64(), v["leaf"].as_u64()), (0, Some(3), Some(0)), "{v}");
}

/// Every log that does not establish this key's n0 on this account is refused, and no leaf is
/// used: the control at the end binds and signs leaf 0.
#[test]
fn r3_rotated_log_refusals_use_no_leaf() {
    let k = Key::new();
    let tx = k.tx(6, 1);
    let good = k.log(ACCOUNT, 6);
    let with = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        v
    };
    let mut other_key = k.word;
    other_key[10] ^= 1;
    let cases: Vec<(&str, Value)> = vec![
        ("another key", with(&|v| v["data"] = json!(h(&[other_key, k.root].concat())))),
        ("another root", with(&|v| v["data"] = json!(h(&[k.word, [9; 32]].concat())))),
        ("another account", with(&|v| v["address"] = json!(OTHER))),
        ("another event", with(&|v| v["topics"][0] = json!(h(&[7; 32])))),
        ("removed", with(&|v| v["removed"] = json!(true))),
        ("n0 above 64 bits", with(&|v| v["topics"][1] = json!(h(&[1; 32])))),
        ("two logs", json!({"status": "0x1", "logs": [good.clone(), k.log(ACCOUNT, 7)]})),
        ("failed receipt", json!({"status": "0x0", "logs": [good.clone()]})),
        ("not a log", json!({"n0": 6})),
    ];
    let want = [
        "no Rotated log names this key",
        "no Rotated log names this key",
        "not the transaction's sender",
        "no Rotated log names this key",
        "reorganised out",
        "does not fit in 64 bits",
        "more than one Rotated log",
        "status is 0",
        "not a log",
    ];
    for ((name, v), what) in cases.iter().zip(want) {
        let f = k.file(&format!("{}.json", name.replace(' ', "-")), v);
        let r = k.sign(&["--tx", &tx, "--rotated-log", &f]);
        assert_eq!(r.0, 1, "{name}: {}", r.1);
        assert!(r.1["error"].as_str().unwrap().contains(what), "{name}: {}", r.1);
    }
    let f = k.file("good.json", &good);
    refused(k.sign(&["--tx", &tx, "--rotated-log", "/nonexistent/log.json"]), "--rotated-log");
    refused(
        k.sign(&["--nonce", "6", "--sig-hash", &h(&[1; 32]), "--rotated-log", &f]),
        "--rotated-log needs --tx",
    );
    refused(k.sign(&["--tx", &tx, "--rotated-log", &f, "--n0", "6"]), "not both");
    // Without either, an unbound key refuses and names --rotated-log.
    refused(k.sign(&["--tx", &tx]), "--rotated-log");
    let (rc, v) = k.sign_final(&["--tx", &tx, "--rotated-log", &f]);
    assert_eq!((rc, v["n0"].as_u64(), v["leaf"].as_u64()), (0, Some(6), Some(0)), "{v}");
}

/// `rotated_topic` is the account's: the value `frame/eels_rotation.py` checks on EELS.
#[test]
fn r3_rotated_topic_is_the_accounts() {
    let yul = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../frame/yul/PqaaFrameAccountR.yul"),
    )
    .unwrap();
    let t = hex::encode(pqaa_signer::frame::rotated_topic());
    assert!(yul.contains(&format!("log3(0, 64, 0x{t}, n0, floor)")), "{t}");
}
