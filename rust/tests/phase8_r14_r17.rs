//! Review findings R14 to R17 (Phase 8 stage 2, second independent review, 2026-12-07 at
//! `a89995a`; `docs/phase5-review-findings.md`). Not fixed: each test asserts today's behaviour,
//! and a fix flips it.
//!
//! * R14: `--rotated-log` does not check that the log's block is final. The log of a rotation
//!   that a reorg removed binds a wrong `n0` for good.
//! * R15: warnings are printed only when a command succeeds. A command that fails after the
//!   open has already rewritten the replica, so `BurntLeafBound` (R8) is lost.
//! * R16: `check_rotation` misses two protocol rules, so a recovery leaf is spent on a
//!   transaction that is invalid before execution (`frame/phase8_r16_cases.py` on EELS).
//! * R17: `frame-rotate-data` builds the rotation to a key whose `n0` was fixed at keygen,
//!   without a warning. `rotate` sets the account's `n0` to at least 1.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const ACCOUNT: &str = "0x9a9a0000000000000000000000000000000000a3";

fn pqaa(args: &[&str]) -> (i32, Value) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let text = if o.stdout.is_empty() { o.stderr } else { o.stdout };
    (o.status.code().unwrap(), serde_json::from_slice(&text).unwrap())
}

struct Key {
    tmp: tempfile::TempDir,
    info: Value,
}

impl Key {
    fn new(kind: &[&str]) -> Key {
        let tmp = tempfile::tempdir().unwrap();
        let (d, w) = (tmp.path().join("k"), tmp.path().join("w"));
        let mut a = vec!["keygen", "--dir", d.to_str().unwrap(), "--witness", w.to_str().unwrap()];
        a.extend_from_slice(&["--lms", "H5", "--ots", "W2"]);
        a.extend_from_slice(kind);
        let (rc, info) = pqaa(&a);
        assert_eq!(rc, 0, "{info}");
        Key { tmp, info }
    }
    fn run(&self, cmd: &str, extra: &[&str]) -> (i32, Value) {
        let (d, w) = (self.tmp.path().join("k"), self.tmp.path().join("w"));
        let mut a = vec![cmd, "--dir", d.to_str().unwrap(), "--witness", w.to_str().unwrap()];
        a.extend_from_slice(extra);
        pqaa(&a)
    }
    fn file(&self, name: &str, v: &Value) -> String {
        let p = self.tmp.path().join(name);
        std::fs::write(&p, v.to_string()).unwrap();
        p.to_str().unwrap().to_string()
    }
    fn state(&self, replica: &str) -> PathBuf {
        let id = self.run("status", &[]).1["keyId"].as_str().unwrap()[2..].to_string();
        self.tmp.path().join(replica).join(format!("state-{id}.bin"))
    }
    fn next(&self) -> u64 {
        self.run("status", &[]).1["next"].as_u64().unwrap()
    }
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// R14 (asserts the wrong, permanent binding; flipped by a fix).
#[test]
fn r14_a_log_from_an_orphaned_block_binds_n0_for_good() {
    let k = Key::new(&["--frame-k", "4", "--frame-n0-at-first-signature"]);
    let pk = hex::decode(&k.info["publicKey"].as_str().unwrap()[2..]).unwrap();
    let mut data = [0u8; 64]; // the key word (types and I, zero-padded), then the root
    data[..24].copy_from_slice(&pk[4..28]);
    data[32..].copy_from_slice(&pk[28..60]);
    let log = |n0: u64| {
        let mut t = [0u8; 32];
        t[24..].copy_from_slice(&n0.to_be_bytes());
        let topics = [h(&pqaa_signer::frame::rotated_topic()), h(&t), h(&[0; 32])];
        json!({"address": ACCOUNT, "topics": topics, "data": h(&data), "removed": false})
    };
    let tx = k.file(
        "tx.json",
        &json!({"chainId": 1, "nonce": 6, "sender": ACCOUNT,
            "frames": [
                {"mode": 1, "flags": 3, "target": null, "executionGas": 290000, "stateGas": 0,
                 "value": "0x0", "data": "0x"},
                {"mode": 2, "flags": 0, "target": "0x9a9a0000000000000000000000000000000000b4",
                 "executionGas": 50000, "stateGas": 0, "value": "0x1", "data": "0x"}],
            "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": 4464}],
            "maxFee": "0x1", "maxPriorityFeePerGas": "0x1", "blobVersionedHashes": []}),
    );
    // The rotation landed at nonce 1 (n0 = 2), was reorganised out, and landed again at nonce 5.
    let (orphan, last) = (k.file("orphan.json", &log(2)), k.file("final.json", &log(6)));
    let (rc, v) = k.run("frame-sign", &["--tx", &tx, "--rotated-log", &orphan]);
    // The account's window at nonce 6 with n0 = 6 is leaves 0..4: leaf 16 is outside it.
    assert_eq!((rc, v["n0"].as_u64(), v["leaf"].as_u64()), (0, Some(2), Some(16)), "{v}");
    let (rc, v) = k.run("frame-sign", &["--tx", &tx, "--rotated-log", &last]);
    assert_eq!(rc, 1);
    assert!(v["error"].as_str().unwrap().contains("n0 mismatch"), "{v}");
}

/// A store whose leaf 0 was burnt for two digests, and whose primary binds it again.
fn with_a_returning_replica() -> Key {
    let k = Key::new(&[]);
    assert_eq!(k.run("reserve", &[]).1["leaf"], 0);
    let (p, w) = (k.state("k"), k.state("w"));
    let read = |f: &Path| std::fs::read(f).unwrap();
    let (p0, w0) = (read(&p), read(&w));
    let sign = |b: u8| k.run("sign", &["--leaf", "0", "--digest", &h(&[b; 32])]);
    assert_eq!(sign(1).0, 0);
    let p1 = read(&p);
    std::fs::write(&p, &p0).unwrap();
    std::fs::write(&w, &w0).unwrap();
    assert_eq!(sign(2).0, 0);
    std::fs::write(&p, &p1).unwrap();
    let (rc, v) = k.run("status", &["--burn-equivocating-leaves"]);
    assert_eq!((rc, &v["burnt"]), (0, &json!(1)), "{v}");
    std::fs::write(&p, &p1).unwrap();
    k
}

fn names_the_digest(v: &Value) -> bool {
    v.to_string().contains(&h(&[1; 32]))
}

/// R15 (asserts the loss; flipped by a fix).
#[test]
fn r15_the_burnt_leaf_warning_is_lost_when_the_command_fails() {
    let k = with_a_returning_replica();
    let (_, v) = k.run("status", &[]);
    assert!(names_the_digest(&v), "control: a command that succeeds names it: {v}");

    let k = with_a_returning_replica();
    let (rc, v) = k.run("sign", &["--leaf", "0", "--digest", &h(&[3; 32])]);
    assert_eq!(rc, 1, "the leaf is burnt: {v}");
    assert!(!names_the_digest(&v), "R15: the failed command does not name it: {v}");
    let (_, v) = k.run("status", &[]);
    assert!(!names_the_digest(&v), "R15: and the replica no longer holds it: {v}");
}

/// R16 (asserts the spent leaf; flipped by a fix). EELS rejects both: "approve execution frame
/// must target sender", and "Derived execution gas limit exceeds TX_MAX_GAS_LIMIT".
#[test]
fn r16_a_leaf_is_spent_on_a_transaction_the_protocol_rejects() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/phase8_r1_rotations.json");
    let cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let case = |n: &str| cases.iter().find(|c| c["name"] == n).unwrap().clone();
    let mut sponsor = case("control_sponsored");
    sponsor["tx"]["frames"][1]["flags"] = json!(3);
    let mut gas = case("control");
    gas["tx"]["frames"][1]["executionGas"] = json!(16_777_217);
    for (what, c) in [("sponsor flags 3", sponsor), ("rotate gas above the cap", gas)] {
        let k = Key::new(&["--recovery"]);
        let tx = k.file("tx.json", &c["tx"]);
        let retiring = c["retiringKey"].as_str().unwrap();
        let (rc, v) = k
            .run("frame-sign", &["--tx", &tx, "--recovery-floor", "0", "--retiring-key", retiring]);
        assert_eq!((rc, k.next()), (0, 1), "R16: {what}: signed, one leaf spent: {v}");
    }
}

/// R17 (asserts the silence; flipped by a fix).
#[test]
fn r17_rotate_data_is_built_for_a_key_the_account_can_never_use() {
    let k = Key::new(&["--frame-k", "4"]);
    let (rc, v) = k.run("frame-rotate-data", &[]);
    assert_eq!((rc, &v["startNonce"], &v["n0AtFirstSignature"]), (0, &json!(0), &json!(false)));
    assert!(v.get("warnings").is_none(), "R17: no warning: {v}");
}
