//! G2 and G2b regression tests (Phase 8 R2). Until R2, the "Missing state files" repair let a
//! store whose witness had lost its state file continue from the primary alone. The documented
//! guard compared the primary's `next` with the on-chain nonce, and the chain shows only
//! signatures that were included. A released signature that was not (yet) included was
//! invisible to it, for every key kind:
//!
//! * a recovery leaf lost in a race (G2, `tests/phase5_open_findings.rs`);
//! * a frame key's fee variant for a nonce that has not advanced (G2b);
//! * an ERC-1271 signature handed to a relayer and not yet executed (G2b).
//!
//! Each `h_g2b_*` test restores the primary to a backup taken before such a signature and wipes
//! the witness, the sequence that once let the same leaf sign a second digest. The store now
//! refuses with `NoSurvivingWitness`, with and without the repair option, and writes nothing.
//!
//! The `repair_from_a_surviving_witness_*` tests show the other side of the rule: a replica that
//! lost its state file while a recorded witness kept its own is repaired from the witness, and
//! every binding survives (retries return identical bytes, other digests are refused).

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use std::path::{Path, PathBuf};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}
fn sp(dir: &Path, ks: &KeyStore) -> PathBuf {
    dir.join(format!("state-{}.bin", hex::encode(ks.key_id())))
}
fn repair(dirs: &[&Path]) -> OpenOptions {
    OpenOptions {
        repair_missing_replicas: dirs.iter().map(|p| p.to_path_buf()).collect(),
        ..Default::default()
    }
}
/// Expects `NoSurvivingWitness` naming `lost`; returns the `next` of each replica present.
fn expect_no_witness<T: std::fmt::Debug>(r: Result<T, Error>, lost: &[&Path]) -> Vec<u32> {
    match r {
        Err(Error::NoSurvivingWitness { lost: l, present }) => {
            let want: Vec<PathBuf> =
                lost.iter().map(|p| std::fs::canonicalize(p).unwrap()).collect();
            assert_eq!(l, want);
            present.into_iter().map(|(_, n)| n).collect()
        }
        other => panic!("expected NoSurvivingWitness, got {other:?}"),
    }
}
/// After a refusal: the primary is byte-identical and the wiped witness was not rewritten.
fn assert_untouched(pp: &Path, primary_bytes: &[u8], wp: &Path) {
    assert_eq!(std::fs::read(pp).unwrap(), primary_bytes, "nothing written to the primary");
    assert!(!wp.exists(), "nothing written to the witness");
}

/// Frame key, K = 4, n0 = 0. Nonces 0 and 1 are signed and included (chain nonce 2, window
/// [8, 12)). After a backup of the primary, nonce 2 signs at leaf 8 and a fee bump at leaf 9;
/// neither is included. The primary is restored and the witness wiped: the open is refused
/// with the primary's stale `next` (5) in the error, and the repair option does not help.
#[test]
fn h_g2b_frame_fee_variant_is_invisible_to_the_nonce_check() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::frame(LmsType::H5, OtsType::W2, 4, 0);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    assert_eq!(ks.frame_sign(0, &dg(0)).unwrap().0, 0);
    assert_eq!(ks.frame_sign(1, &dg(1)).unwrap().0, 4);
    let backup = std::fs::read(&pp).unwrap();
    assert_eq!(ks.frame_sign(2, &dg(10)).unwrap().0, 8); // released, not included
    assert_eq!(ks.frame_sign(2, &dg(11)).unwrap().0, 9); // fee bump, not included
    drop(ks);

    std::fs::write(&pp, &backup).unwrap(); // primary restored to the backup
    std::fs::remove_file(&wp).unwrap(); // witness wiped
    assert_eq!(expect_no_witness(KeyStore::open_dir(&p, &[]), &[&w]), [5]);
    expect_no_witness(KeyStore::open_dir_with(&p, &[], &repair(&[&w])), &[&w]);
    assert_untouched(&pp, &backup, &wp);
}

/// ERC-1271 key (leaf = account nonce). Leaf 0 is signed and executed (chain nonce 1). After a
/// backup of the primary, leaf 1 signs a digest handed to a relayer that has not executed it.
/// The primary is restored and the witness wiped: the error's `next` equals the chain nonce,
/// which the old documented check accepted. The open is refused, with or without the repair.
#[test]
fn h_g2b_erc1271_unexecuted_signature_is_invisible_to_the_nonce_check() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(0)).unwrap(); // executed: chain nonce is now 1
    let backup = std::fs::read(&pp).unwrap();
    let n1 = ks.reserve().unwrap();
    ks.bind_and_sign(n1, &dg(20)).unwrap(); // handed to a relayer, not executed
    drop(ks);

    std::fs::write(&pp, &backup).unwrap();
    std::fs::remove_file(&wp).unwrap();
    assert_eq!(expect_no_witness(KeyStore::open_dir(&p, &[]), &[&w]), [1]);
    expect_no_witness(KeyStore::open_dir_with(&p, &[], &repair(&[&w])), &[&w]);
    assert_untouched(&pp, &backup, &wp);
}

/// A handle that is already open sees the witness lose its state file and refuses every
/// operation from then on; a retry of an earlier signature is refused too.
#[test]
fn an_open_handle_refuses_once_the_witness_is_lost() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(1)).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    std::fs::remove_file(&wp).unwrap();
    let before = std::fs::read(&pp).unwrap();
    expect_no_witness(ks.reserve(), &[&w]);
    expect_no_witness(ks.sign(n, &dg(1)), &[&w]);
    expect_no_witness(ks.status(), &[&w]);
    assert_untouched(&pp, &before, &wp);
}

/// Frame key: the primary loses its state file and the witness keeps its own. The repair
/// rewrites the primary from the witness. Both released signatures for nonce 2 survive: a
/// retry of either returns the same leaf and identical bytes, and a new digest for nonce 2
/// takes a fresh leaf of the window (10), never 8 or 9.
#[test]
fn repair_from_a_surviving_witness_keeps_frame_bindings() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::frame(LmsType::H5, OtsType::W2, 4, 0);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let pp = sp(&p, &ks);
    ks.frame_sign(0, &dg(0)).unwrap();
    ks.frame_sign(1, &dg(1)).unwrap();
    let (l1, s1, _) = ks.frame_sign(2, &dg(10)).unwrap();
    let (l2, s2, _) = ks.frame_sign(2, &dg(11)).unwrap();
    drop(ks);

    std::fs::remove_file(&pp).unwrap(); // primary's state file lost
    let r = KeyStore::open_dir(&p, &[]);
    assert!(matches!(r, Err(Error::ReplicaStateMissing { .. })), "{r:?}");
    let ks = KeyStore::open_dir_with(&p, &[], &repair(&[&p])).unwrap();
    assert!(pp.exists(), "primary rewritten from the witness");
    assert_eq!(ks.frame_sign(2, &dg(10)).unwrap(), (l1, s1, true));
    assert_eq!(ks.frame_sign(2, &dg(11)).unwrap(), (l2, s2, true));
    assert_eq!(ks.frame_sign(2, &dg(12)).unwrap().0, 10);
}

/// ERC-1271 key with two witnesses. The primary is restored to an old backup and witness 1 is
/// wiped; witness 2 survives. The repair rewrites witness 1 from the merge, which includes
/// witness 2's binding of leaf 1: re-signing it returns identical bytes, binding it to another
/// digest is refused, and the next reservation is leaf 2.
#[test]
fn repair_from_a_surviving_witness_keeps_erc1271_bindings() {
    let t = tempfile::tempdir().unwrap();
    let (p, w1, w2) = (t.path().join("p"), t.path().join("w1"), t.path().join("w2"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w1.clone(), w2.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, w1p) = (sp(&p, &ks), sp(&w1, &ks));
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(0)).unwrap();
    let backup = std::fs::read(&pp).unwrap();
    let n1 = ks.reserve().unwrap();
    let s1 = ks.bind_and_sign(n1, &dg(20)).unwrap();
    drop(ks);

    std::fs::write(&pp, &backup).unwrap();
    std::fs::remove_file(&w1p).unwrap();
    let r = KeyStore::open_dir(&p, &[]);
    assert!(matches!(r, Err(Error::ReplicaStateMissing { .. })), "{r:?}");
    let ks = KeyStore::open_dir_with(&p, &[], &repair(&[&w1])).unwrap();
    assert!(w1p.exists(), "witness 1 rewritten");
    assert_eq!(ks.sign(n1, &dg(20)).unwrap(), s1);
    assert!(matches!(ks.bind(n1, &dg(21)), Err(Error::NotReserved { .. })));
    assert_eq!(ks.reserve().unwrap(), 2);
}

/// Residual (documented in rust/README.md "Missing state files"): a key given its first witness
/// after keygen. A backup of the primary taken before that migration does not record the
/// witness, so when it is restored and the witness is lost, the witness looks newly added and
/// the repair initialises it from the stale primary: leaf 1, already signed, is handed out
/// again. This test pins today's behaviour; the key had no witness before the migration, so
/// A-MONO never covered that backup.
#[test]
fn residual_backup_from_before_the_first_witness_is_not_detected() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.insecure_no_witness = true;
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(0)).unwrap();
    let pp = sp(&p, &ks);
    let backup = std::fs::read(&pp).unwrap(); // records only the primary
    drop(ks);

    std::fs::create_dir(&w).unwrap();
    let ks = KeyStore::open_dir_with(&p, std::slice::from_ref(&w), &repair(&[&w])).unwrap();
    assert_eq!(ks.reserve().unwrap(), 1);
    ks.bind_and_sign(1, &dg(1)).unwrap();
    let wp = sp(&w, &ks);
    drop(ks);

    std::fs::write(&pp, &backup).unwrap();
    std::fs::remove_file(&wp).unwrap();
    let ks = KeyStore::open_dir_with(&p, std::slice::from_ref(&w), &repair(&[&w])).unwrap();
    assert_eq!(ks.reserve().unwrap(), 1, "leaf 1 handed out again");
}

fn rec(w: &Path) -> KeygenOptions {
    let mut o = KeygenOptions::recovery(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.to_path_buf()];
    o
}
fn set_witnesses(primary: &Path, ws: &[&Path]) {
    let p = primary.join("key.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    m["witnesses"] = ws
        .iter()
        .map(|w| std::fs::canonicalize(w).unwrap().to_str().unwrap().to_string())
        .collect();
    std::fs::write(&p, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
}
fn expect_no_witness_any<T: std::fmt::Debug>(r: Result<T, Error>) {
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());
}

/// Phase 8 independent review F1 (variant A): after the G2 setup (primary restored, witness
/// lost), the operator replaces the lost witness: `key.json` names a new witness `w2`, and the
/// open retires `w` and repairs `w2`. `w2` is not recorded, so it is no evidence; retiring `w`
/// would leave only the primary. Refused; nothing written.
#[test]
fn review_f1_retire_and_replace_the_lost_witness_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, w2) = (t.path().join("p"), t.path().join("w"), t.path().join("w2"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let backup0 = std::fs::read(&pp).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    std::fs::write(&pp, &backup0).unwrap();
    std::fs::remove_file(&wp).unwrap();
    std::fs::create_dir(&w2).unwrap();
    set_witnesses(&p, &[&w2]);
    let opts = OpenOptions {
        retire_replicas: vec![w.clone()],
        repair_missing_replicas: vec![w2.clone()],
        ..Default::default()
    };
    expect_no_witness_any(KeyStore::open_dir_with(&p, &[], &opts));
    assert_eq!(std::fs::read(&pp).unwrap(), backup0);
    let state_in_w2 = std::fs::read_dir(&w2)
        .unwrap()
        .any(|e| e.unwrap().file_name().to_str().unwrap().starts_with("state-"));
    assert!(!state_in_w2, "w2 not written");
}

/// Review F1 (variant B): the lost witness's directory is gone, `key.json` lists no witness,
/// and `w2` is passed for the call. Refused.
#[test]
fn review_f1_retire_a_deleted_witness_and_add_one_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, w2) = (t.path().join("p"), t.path().join("w"), t.path().join("w2"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    let pp = sp(&p, &ks);
    let backup0 = std::fs::read(&pp).unwrap();
    ks.recovery_sign(0, &dg(1)).unwrap();
    drop(ks);
    std::fs::write(&pp, &backup0).unwrap();
    let wc = std::fs::canonicalize(&w).unwrap();
    std::fs::remove_dir_all(&w).unwrap();
    set_witnesses(&p, &[]);
    std::fs::create_dir(&w2).unwrap();
    let opts = OpenOptions {
        retire_replicas: vec![wc.clone()],
        repair_missing_replicas: vec![w2.clone()],
        ..Default::default()
    };
    // G3 option A: the deleted witness cannot be marked, so the retire is refused first.
    let r = KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &opts);
    assert!(matches!(&r, Err(Error::RetireUnreachable { .. })), "{:?}", r.err());
    assert_eq!(std::fs::read(&pp).unwrap(), backup0);
    // An empty directory at its path (its medium destroyed): R2 still refuses (F1).
    std::fs::create_dir(&wc).unwrap();
    expect_no_witness_any(KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &opts));
    assert_eq!(std::fs::read(&pp).unwrap(), backup0);
    assert_eq!(
        std::fs::read_dir(&wc)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_str().unwrap().starts_with("state-"))
            .count(),
        0,
        "no state file or tombstone written"
    );
}

/// Review F2: a witness `w2` retired earlier keeps its old state file (never rolled back, it
/// just stopped receiving writes). After the G2 setup, it is configured again to vouch for the
/// repair of `w` from the stale primary. The retirement marked it (R3a), so it is refused.
#[test]
fn review_f2_a_retired_witness_cannot_vouch_for_a_repair() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, w2) = (t.path().join("p"), t.path().join("w"), t.path().join("w2"));
    drop(KeyStore::create_dir(&p, &rec(&w)).unwrap());
    std::fs::create_dir(&w2).unwrap();
    drop(KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &repair(&[&w2])).unwrap());
    let ks = KeyStore::open_dir(&p, std::slice::from_ref(&w2)).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let backup = std::fs::read(&pp).unwrap(); // records {p, w, w2}
    drop(ks);
    let ret = OpenOptions { retire_replicas: vec![w2.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &ret).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    std::fs::write(&pp, &backup).unwrap();
    std::fs::remove_file(&wp).unwrap();
    let r = KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &repair(&[&w]));
    assert!(matches!(r, Err(Error::ReplicaRetired { .. })), "{:?}", r.err());
    assert_eq!(std::fs::read(&pp).unwrap(), backup);
    assert!(!wp.exists());
}
