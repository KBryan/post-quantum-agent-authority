//! Review findings R14 to R17 (Phase 8 stage 2, second independent review, 2026-12-07 at
//! `a89995a`; `docs/phase5-review-findings.md`). Fixed; each test asserted the unsafe behaviour
//! before its fix.
//!
//! * R14: the log of a rotation that a reorg removed bound a wrong `n0` for good. Now a log
//!   binds only with the chain's block at its height (`--rotation-block`, the hash must match)
//!   and a finalized block number at or above it (`--finalized-block`).
//! * R15: a command that failed after the open had already rewritten the replica, so the digest
//!   bound to a burnt leaf (R8) was lost. Now it is recorded on every replica before the
//!   rewrite, `status` names it from then on, and a failing command prints its warnings.
//! * R16: a recovery leaf was spent on a transaction that the protocol rejects before execution.
//!   Now `check_rotation` applies those rules (the fixture's static-rule cases, run on EELS by
//!   `frame/phase8_r1_cases.py`; their reasons, `frame/phase8_r16_cases.py`).
//! * R17: `frame-rotate-data` built the rotation to a key whose `n0` was fixed at 0. Now it
//!   refuses, and it warns for any other `n0` fixed at keygen.

use pqaa_signer::frame::{FrameTx, RotationContext};
use pqaa_signer::keystore::KeyStore;
use pqaa_signer::vfs::{Dir, LockGuard, RealFs, Vfs};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const ACCOUNT: &str = "0x9a9a0000000000000000000000000000000000a3";

fn pqaa(args: &[&str]) -> (i32, Value) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let text = if o.stdout.is_empty() { o.stderr } else { o.stdout };
    (o.status.code().unwrap(), serde_json::from_slice(&text).unwrap())
}

struct Key {
    tmp: tempfile::TempDir,
    info: Value,
    /// The primary's state that binds the burnt leaf (`with_a_returning_replica`).
    returning: Vec<u8>,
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
        Key { tmp, info, returning: Vec::new() }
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

/// R14. The rotation landed at nonce 1 (n0 = 2), was reorganised out, and landed again at nonce
/// 5 (n0 = 6), at the same height.
#[test]
fn r14_only_a_log_in_a_final_canonical_block_binds_n0() {
    let k = Key::new(&["--frame-k", "4", "--frame-n0-at-first-signature"]);
    let pk = hex::decode(&k.info["publicKey"].as_str().unwrap()[2..]).unwrap();
    let mut data = [0u8; 64]; // the key word (types and I, zero-padded), then the root
    data[..24].copy_from_slice(&pk[4..28]);
    data[32..].copy_from_slice(&pk[28..60]);
    let log = |n0: u64, block: u8| {
        let mut t = [0u8; 32];
        t[24..].copy_from_slice(&n0.to_be_bytes());
        let topics = [h(&pqaa_signer::frame::rotated_topic()), h(&t), h(&[0; 32])];
        json!({"address": ACCOUNT, "topics": topics, "data": h(&data), "removed": false,
               "blockNumber": "0x64", "blockHash": h(&[block; 32])})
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
    let (orphan, good) = (k.file("orphan.json", &log(2, 0xaa)), k.file("good.json", &log(6, 0xbb)));
    let mut no_block = log(6, 0xbb);
    no_block.as_object_mut().unwrap().remove("blockHash");
    let no_block = k.file("no-block.json", &no_block);
    let block =
        |name: &str, number: &str| k.file(name, &json!({"number": number, "hash": h(&[0xbb; 32])}));
    let (chain, other) = (block("chain.json", "0x64"), block("other.json", "0x65"));
    let sign = |log: &str, extra: &[&str]| {
        let mut a = vec!["--tx", tx.as_str(), "--rotated-log", log];
        a.extend_from_slice(extra);
        k.run("frame-sign", &a)
    };
    for (log, extra, rc, what) in [
        (
            &orphan,
            vec!["--rotation-block", &chain, "--finalized-block", "200"],
            1,
            "reorganised out",
        ),
        (&good, vec!["--rotation-block", &chain, "--finalized-block", "99"], 1, "is not final"),
        (
            &good,
            vec!["--rotation-block", &other, "--finalized-block", "200"],
            1,
            "is from block 100",
        ),
        (&no_block, vec!["--rotation-block", &chain, "--finalized-block", "200"], 1, "blockHash"),
        (&good, vec!["--rotation-block", &good, "--finalized-block", "200"], 1, "no \"number\""),
        (&good, vec![], 1, "--finalized-block"),
        (&good, vec!["--rotation-block", &chain], 2, "go together"),
        (&good, vec!["--finalized-block", "200"], 2, "go together"),
    ] {
        let (got, v) = sign(log, &extra);
        assert_eq!(got, rc, "{what}: {v}");
        assert!(v["error"].as_str().unwrap().contains(what), "{what}: {v}");
    }
    // Nothing above used a leaf or bound n0. At exactly the finalized height, the log binds.
    let (rc, v) = sign(&good, &["--rotation-block", &chain, "--finalized-block", "100"]);
    assert_eq!((rc, v["n0"].as_u64(), v["leaf"].as_u64()), (0, Some(6), Some(0)), "{v}");
}

/// A store whose leaf 0 was burnt for two digests, and whose primary binds it again.
fn with_a_returning_replica() -> Key {
    let mut k = Key::new(&[]);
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
    k.returning = p1;
    k
}

fn names_the_digest(v: &Value, field: &str) -> bool {
    v[field].to_string().contains(&h(&[1; 32]))
}

/// R15.
#[test]
fn r15_a_failing_command_keeps_and_names_the_burnt_leafs_digest() {
    let k = with_a_returning_replica();
    let (rc, v) = k.run("sign", &["--leaf", "0", "--digest", &h(&[3; 32])]);
    assert_eq!(rc, 1, "the leaf is burnt: {v}");
    assert!(names_the_digest(&v, "warnings"), "the failing command names it: {v}");
    for _ in 0..2 {
        let (_, v) = k.run("status", &[]);
        assert!(v.get("warnings").is_none(), "the replica was rewritten: {v}");
        assert!(names_the_digest(&v, "burntLeafDigests"), "status still names it: {v}");
    }
    // The pair that the burn named, and the binding that came back with its replica.
    let (_, v) = k.run("status", &[]);
    assert_eq!(v["burntLeafDigests"].as_array().unwrap().len(), 3, "{v}");
    // A store that never burnt an equivocating leaf has no such field.
    assert!(Key::new(&[]).run("status", &[]).1.get("burntLeafDigests").is_none());
}

/// The real file system, except that writing a state file fails.
struct NoStateWrites;
impl Vfs for NoStateWrites {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        RealFs.read(path)
    }
    fn write_file(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        if path.file_name().unwrap().to_string_lossy().starts_with("state-") {
            return Err(io::Error::other("stopped before the state file"));
        }
        RealFs.write_file(path, data, mode)
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        RealFs.sync_file(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        RealFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        RealFs.sync_dir(dir)
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        RealFs.create_dir_all(dir)
    }
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        RealFs.canonicalize(path)
    }
    fn lock(&self, path: &Path) -> io::Result<LockGuard> {
        RealFs.lock(path)
    }
    fn open_dir(&self, dir: &Path) -> io::Result<Box<dyn Dir + '_>> {
        RealFs.open_dir(dir)
    }
}

/// R15: the record is durable on every replica before the first state file is rewritten, so a
/// kill or a write error at any later point cannot lose it.
#[test]
fn r15_the_digest_is_recorded_before_any_replica_is_rewritten() {
    let k = with_a_returning_replica();
    let dir = k.tmp.path().join("k");
    // The burn recorded its own pair: start from nothing.
    let files = ["k", "w"].map(|r| {
        let name = k.state(r).file_name().unwrap().to_string_lossy().into_owned();
        k.tmp.path().join(r).join(name.replace("state-", "burnt-").replace(".bin", ".jsonl"))
    });
    // `state` opened the store, which rewrote the replica: bring it back.
    let bound = k.returning.clone();
    std::fs::write(k.state("k"), &bound).unwrap();
    for f in &files {
        std::fs::remove_file(f).unwrap();
    }
    let Err(e) = KeyStore::open(Arc::new(NoStateWrites), &dir, &[]) else {
        panic!("the write fails")
    };
    assert!(e.to_string().contains("stopped before the state file"), "{e}");
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        assert!(text.contains(&h(&[1; 32])), "{}: {text}", f.display());
    }
}

fn fixture(name: &str) -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/phase8_r1_rotations.json");
    let cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    cases.into_iter().find(|c| c["name"] == name).unwrap()
}

/// R16, through the CLI: the rules themselves are checked over the fixture by
/// `r1_check_rotation_refuses_what_the_account_rejects`.
#[test]
fn r16_no_leaf_is_spent_on_a_transaction_the_protocol_rejects() {
    let k = Key::new(&["--recovery"]);
    let sign = |c: &Value| {
        let tx = k.file("tx.json", &c["tx"]);
        let retiring = c["retiringKey"].as_str().unwrap();
        k.run("frame-sign", &["--tx", &tx, "--recovery-floor", "0", "--retiring-key", retiring])
    };
    for (name, what) in [
        ("sponsor_flags_3", "only a frame on the sender may approve execution"),
        ("sponsor_is_expiry_verifier", "expiry verifier"),
        ("recovery_frame_value", "carries value"),
        ("blobs_7", "more than 6 blob hashes"),
        ("blob_version_2", "version is not 1"),
        ("state_gas_total_64_bits", "does not fit in 64 bits"),
        ("gas_cap_plus_1", "16777217 is above"),
    ] {
        let (rc, v) = sign(&fixture(name));
        assert_eq!(rc, 1, "{name}: {v}");
        assert!(v["error"].as_str().unwrap().contains(what), "{name}: {v}");
    }
    assert_eq!(k.next(), 0, "no leaf used");
    assert_eq!(sign(&fixture("gas_cap")).1["leaf"], 0);
    // --rotated-log has no meaning here: a usage error, as --n0 is (R6).
    let (rc, _) = k.run(
        "frame-sign",
        &["--tx", "x", "--recovery-floor", "0", "--retiring-key", "0x00", "--rotated-log", "x"],
    );
    assert_eq!(rc, 2);
}

/// `EOA_SPONSOR` of `frame/eels_rotation.py`.
const SECP_SIGNER: &str = "0xf52b978d064a638e263ad7b397172e414c20ba84";

/// R16: the gas cap with a protocol signature, and where the calldata floor decides. EELS
/// accepts and rejects at the same boundaries (`frame/phase8_r16_cases.py`).
#[test]
fn r16_the_gas_cap_counts_signatures_and_the_calldata_floor() {
    let check = |c: &Value| {
        let word = |f: &str| -> [u8; 32] {
            hex::decode(&c[f].as_str().unwrap()[2..]).unwrap().try_into().unwrap()
        };
        let ctx = RotationContext {
            retiring_key: word("retiringKey"),
            recovery_floor: 0,
            recovery_id: word("recoveryKey")[8..24].try_into().unwrap(),
        };
        FrameTx::from_json(&c["tx"].to_string()).unwrap().check_rotation(&ctx)
    };
    let above = |r: Result<(), String>| r.unwrap_err().contains("above the protocol's cap");
    let mut c = fixture("control_sponsored");
    c["tx"]["frames"][1]["target"] = json!(SECP_SIGNER);
    let entry = json!({"scheme": 1, "signer": SECP_SIGNER, "msg": "0x", "signatureLength": 65});
    c["tx"]["signatures"].as_array_mut().unwrap().push(entry);
    c["tx"]["frames"][2]["executionGas"] = json!(16_386_475);
    assert_eq!(check(&c), Ok(()));
    c["tx"]["frames"][2]["executionGas"] = json!(16_386_476);
    assert!(above(check(&c)));

    let mut c = fixture("control_sponsored");
    c["tx"]["frames"][1]["data"] = json!(h(&vec![0; 257_336]));
    assert_eq!(check(&c), Ok(()));
    c["tx"]["frames"][1]["data"] = json!(h(&vec![0; 257_337]));
    assert!(above(check(&c)));
}

/// R17.
#[test]
fn r17_rotate_data_needs_a_key_the_account_can_use() {
    let (rc, v) = Key::new(&["--frame-k", "4"]).run("frame-rotate-data", &[]);
    assert_eq!(rc, 1, "{v}");
    assert!(v["error"].as_str().unwrap().contains("--frame-n0-at-first-signature"), "{v}");
    // Any other fixed n0 works at one nonce only.
    let (rc, v) = Key::new(&["--frame-k", "4", "--frame-n0", "3"]).run("frame-rotate-data", &[]);
    assert_eq!((rc, &v["startNonce"]), (0, &json!(3)));
    assert!(v["warnings"].to_string().contains("lands at nonce 2"), "{v}");
    let k = Key::new(&["--frame-k", "4", "--frame-n0-at-first-signature"]);
    let (rc, v) = k.run("frame-rotate-data", &[]);
    assert_eq!((rc, v.get("warnings")), (0, None), "{v}");
}
