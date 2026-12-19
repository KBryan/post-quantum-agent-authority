//! A key store needs a witness (spec §7.2: "a primary and at least one witness on an
//! independent medium"). Keygen and every way of opening a store refuse a replica set with
//! no witness, unless the caller opts in with `insecure_no_witness` /
//! `--insecure-no-witness` for that call. The opt-in is never stored and is always reported.
//!
//! Only the replica count is enforced. Nothing here shows that a witness is on an
//! independent medium: these tests put every replica in one temporary directory.

use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use pqaa_signer::vfs::RealFs;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

fn opts() -> KeygenOptions {
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.seed = Some(([21; 32], [22; 16]));
    o
}

fn insecure() -> OpenOptions {
    OpenOptions { insecure_no_witness: true, ..OpenOptions::default() }
}

/// Every file under `dir`, with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd {
            let p = e.unwrap().path();
            if p.is_file() {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// A single-replica key, made with the opt-in, without its tree cache, so that an open that
/// got past the check would write one.
fn single_replica_key(dir: &Path) {
    let mut o = opts();
    o.insecure_no_witness = true;
    let ks = KeyStore::create_dir(dir, &o).unwrap();
    assert!(ks.insecure_no_witness());
    drop(ks);
    std::fs::remove_file(dir.join("tree.cache")).unwrap();
}

#[test]
fn keygen_without_a_witness_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    assert!(matches!(KeyStore::create_dir(&dir, &opts()), Err(Error::NoWitness)));
    assert!(!dir.exists(), "nothing created");
    for o in [
        KeygenOptions::frame(LmsType::H5, OtsType::W2, 4, 0),
        KeygenOptions::recovery(LmsType::H5, OtsType::W2),
    ] {
        assert!(matches!(KeyStore::create_dir(&dir, &o), Err(Error::NoWitness)));
        assert!(!dir.exists(), "nothing created");
    }
}

#[test]
fn every_library_open_refuses_a_witnessless_store() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    single_replica_key(&dir);
    let before = snapshot(&dir);
    let fs = || Arc::new(RealFs);
    let results = [
        KeyStore::open(fs(), &dir, &[]).map(drop),
        KeyStore::open_with(fs(), &dir, &[], &OpenOptions::default()).map(drop),
        KeyStore::open_dir(&dir, &[]).map(drop),
        KeyStore::open_dir_with(&dir, &[], &OpenOptions::default()).map(drop),
    ];
    for (i, r) in results.into_iter().enumerate() {
        assert!(matches!(r, Err(Error::NoWitness)), "entry point {i}: {r:?}");
    }
    assert_eq!(snapshot(&dir), before, "nothing written, not even the tree cache");
}

#[test]
fn the_opt_in_opens_for_that_call_only_and_is_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    single_replica_key(&dir);
    let ks = KeyStore::open_dir_with(&dir, &[], &insecure()).unwrap();
    assert!(ks.insecure_no_witness());
    assert_eq!(ks.reserve().unwrap(), 0);
    drop(ks);
    // The next open is refused again: the opt-in is not persisted.
    assert!(matches!(KeyStore::open_dir(&dir, &[]), Err(Error::NoWitness)));
    let meta = std::fs::read_to_string(dir.join("key.json")).unwrap();
    assert!(!meta.contains("insecure"), "{meta}");
}

#[test]
fn a_store_with_a_witness_is_not_insecure() {
    let tmp = tempfile::tempdir().unwrap();
    let mut o = opts();
    o.witnesses = vec![tmp.path().join("w")];
    let ks = KeyStore::create_dir(&tmp.path().join("p"), &o).unwrap();
    assert!(!ks.insecure_no_witness());
    drop(ks);
    // The opt-in changes nothing when a witness is present.
    let ks = KeyStore::open_dir_with(&tmp.path().join("p"), &[], &insecure()).unwrap();
    assert!(!ks.insecure_no_witness());
}

/// Migration (spec §5.1 item 4 of the research mandate): an existing single-replica key gets
/// a witness with `--witness W` and `--repair-missing-replica W` once, without the opt-in.
/// From then on the state files record the witness, so leaving it off is refused even with
/// the opt-in. `key.json` is not updated: the witness must be passed on every call.
#[test]
fn a_single_replica_key_can_be_given_a_witness() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, w) = (tmp.path().join("p"), tmp.path().join("w"));
    single_replica_key(&dir);
    let ks = KeyStore::open_dir_with(&dir, &[], &insecure()).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0);
    drop(ks);
    std::fs::create_dir(&w).unwrap();
    let repair_w =
        OpenOptions { repair_missing_replicas: vec![w.clone()], ..OpenOptions::default() };
    let ks = KeyStore::open_dir_with(&dir, std::slice::from_ref(&w), &repair_w).unwrap();
    assert!(!ks.insecure_no_witness());
    drop(ks);
    // The witness now holds the state and is required.
    let ks = KeyStore::open_dir(&dir, std::slice::from_ref(&w)).unwrap();
    assert_eq!(ks.reserve().unwrap(), 1, "the witness carries next forward");
    drop(ks);
    let r = KeyStore::open_dir_with(&dir, &[], &insecure());
    assert!(matches!(r, Err(Error::ReplicaDropped { .. })), "{r:?}");
    let meta: Value =
        serde_json::from_slice(&std::fs::read(dir.join("key.json")).unwrap()).unwrap();
    assert_eq!(meta["witnesses"], serde_json::json!([]), "key.json is not updated");
}

// ---------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------

fn pqaa(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

const DIGEST: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn cli_keygen_without_a_witness_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("p");
    let ds = d.to_str().unwrap();
    for extra in [&[][..], &["--frame-k", "4"], &["--recovery"]] {
        let mut args = vec!["keygen", "--dir", ds, "--lms", "H5", "--ots", "W2"];
        args.extend_from_slice(extra);
        let out = pqaa(&args);
        assert_eq!(out.status.code(), Some(1), "{extra:?}");
        let err = stderr(&out);
        assert!(
            err.contains("no witness replica") && err.contains("--insecure-no-witness"),
            "{err}"
        );
        assert!(!d.exists(), "nothing created");
    }
}

/// A rotation (frame/recovery_digest_vectors.py, case "rotation") for `frame-sign
/// --recovery-floor`, written to `dir`; its entry 0 commits an H5/W2 signature's length.
fn rotation_file(dir: &Path) -> String {
    let v: Value =
        serde_json::from_str(include_str!("data/frame_recovery_digest.json")).expect("vectors");
    let c = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == "rotation").unwrap();
    let p = dir.join("rotation.json");
    std::fs::write(&p, c["tx"].to_string()).unwrap();
    p.to_str().unwrap().to_string()
}

const RETIRING: &str = "0x0000000500000002010101010101010101010101010101010000000000000000";

/// Every subcommand that opens a key, with the arguments it needs to reach the open.
fn opening_commands<'a>(
    plain: &'a str,
    frame: &'a str,
    rec: &'a str,
    rot: &'a str,
) -> Vec<Vec<&'a str>> {
    vec![
        vec!["pubkey", "--dir", plain],
        vec!["status", "--dir", plain],
        vec!["reserve", "--dir", plain],
        vec!["sign", "--dir", plain, "--leaf", "0", "--digest", DIGEST],
        vec!["sync", "--dir", plain, "--max-used-nonce", "0"],
        vec!["frame-sign", "--dir", frame, "--nonce", "1", "--sig-hash", DIGEST],
        vec![
            "frame-sign",
            "--dir",
            rec,
            "--recovery-floor",
            "0",
            "--retiring-key",
            RETIRING,
            "--tx",
            rot,
        ],
        vec!["frame-sync", "--dir", frame, "--account-nonce", "1"],
        vec!["frame-rotate-data", "--dir", frame],
    ]
}

#[test]
fn cli_every_opening_command_refuses_then_accepts_the_opt_in() {
    let tmp = tempfile::tempdir().unwrap();
    let (plain, frame, rec) = (tmp.path().join("p"), tmp.path().join("f"), tmp.path().join("r"));
    let (ps, fs, rs) = (plain.to_str().unwrap(), frame.to_str().unwrap(), rec.to_str().unwrap());
    let rot = rotation_file(tmp.path());
    for (d, extra) in
        [(ps, &[][..]), (fs, &["--frame-k", "4", "--frame-n0", "1"]), (rs, &["--recovery"])]
    {
        let mut args = vec!["keygen", "--dir", d, "--lms", "H5", "--ots", "W2"];
        args.extend_from_slice(extra);
        args.push("--insecure-no-witness");
        let out = pqaa(&args);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(stderr(&out).contains("INSECURE"), "keygen warns");
    }
    // A reserved leaf, for `sign` below.
    assert!(pqaa(&["reserve", "--dir", ps, "--insecure-no-witness"]).status.success());
    let dirs = [&plain, &frame, &rec];
    for cmd in opening_commands(ps, fs, rs, &rot) {
        let before: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();
        let out = pqaa(&cmd);
        assert_eq!(out.status.code(), Some(1), "{cmd:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("no witness replica"), "{cmd:?}: {}", stderr(&out));
        let after: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();
        assert_eq!(after, before, "{cmd:?} wrote nothing");
    }
    for mut cmd in opening_commands(ps, fs, rs, &rot) {
        cmd.push("--insecure-no-witness");
        let out = pqaa(&cmd);
        assert!(out.status.success(), "{cmd:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("INSECURE"), "{cmd:?} warns on every use");
    }
}

#[test]
fn cli_status_reports_the_opt_in() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, w) = (tmp.path().join("p"), tmp.path().join("w"));
    let (ds, ws) = (d.to_str().unwrap(), w.to_str().unwrap());
    let status = |args: &[&str]| -> Value {
        let out = pqaa(args);
        assert!(out.status.success(), "{}", stderr(&out));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    assert!(pqaa(&["keygen", "--dir", ds, "--lms", "H5", "--insecure-no-witness"])
        .status
        .success());
    let s = status(&["status", "--dir", ds, "--insecure-no-witness"]);
    assert_eq!(s["insecure_no_witness"], Value::Bool(true));
    // Given a witness once, the same key is no longer insecure; no warning either.
    let args = ["status", "--dir", ds, "--witness", ws, "--repair-missing-replica", ws];
    std::fs::create_dir(&w).unwrap();
    let out = pqaa(&args);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("INSECURE"));
    let s: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(s["insecure_no_witness"], Value::Bool(false));
}
