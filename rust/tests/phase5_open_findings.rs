//! Phase 5 findings (docs/phase5-review-findings.md, G1-G4), as found by the recovery and
//! governance review. Each test of an open finding reproduces it and asserts the CURRENT, UNSAFE
//! or unwanted behaviour, so that it passes today. When a finding is fixed, its test fails and is
//! inverted into a regression test, as G1's, G2's and G3's were (Phase 8: G1-a, R2 and R3a).

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, LeafState, OpenOptions, Warning};
use pqaa_signer::lms::{self, LmsType, OtsType};
use std::path::{Path, PathBuf};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}
fn sp(dir: &Path, ks: &KeyStore) -> PathBuf {
    dir.join(format!("state-{}.bin", hex::encode(ks.key_id())))
}
fn leaf(ks: &KeyStore, d: &[u8; 32], s: &[u8]) -> u32 {
    lms::hss_verify(ks.public_key(), d, s).unwrap().levels[0].0
}
fn rec(w: &Path) -> KeygenOptions {
    let mut o = KeygenOptions::recovery(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.to_path_buf()];
    o
}
fn copy_dir(a: &Path, b: &Path) {
    std::fs::create_dir_all(b).unwrap();
    for e in std::fs::read_dir(a).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), b.join(e.file_name())).unwrap();
        }
    }
}

/// G1 (fixed in Phase 8 by G1-a; regression test, inverted from
/// `g1_recovery_equivocation_disables_recovery_for_good`): equivocation in a RECOVERY store
/// (witness never rolled back) used to refuse every operation for good, and the recovery
/// tree cannot be replaced on chain. Now:
/// * a plain open still refuses (the burn is opt-in);
/// * an open with `burn_equivocating_leaves` burns leaf 0 on every replica, reports both
///   digests, and the store signs again at leaf 1;
/// * the burn is sticky: when the primary backup that binds leaf 0 to the first digest comes
///   back again, a plain open works, leaf 0 stays burnt, and that digest gets a new leaf
///   (`tla/KeyStoreG1.tla` `G1_Bug_BurnNotSticky_C3` is this sequence without the rule).
#[test]
fn g1_recovery_equivocation_repaired_by_burning_the_leaf() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let backup0 = std::fs::read(&pp).unwrap();
    let w0 = std::fs::read(&wp).unwrap();
    ks.recovery_sign(0, &dg(1)).unwrap(); // rotation attempt 1 (leaf 0)
    drop(ks);
    std::fs::write(&wp, &w0).unwrap(); // the witness write was lost (crash)
    let with_d1 = std::fs::read(&pp).unwrap(); // a later backup of the primary
    std::fs::write(&pp, &backup0).unwrap(); // primary restored to an earlier backup
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    assert!(ks.take_warnings().is_empty(), "rollback invisible");
    let (l, ..) = ks.recovery_sign(0, &dg(2)).unwrap();
    assert_eq!(l, 0);
    drop(ks);
    std::fs::write(&pp, &with_d1).unwrap(); // later backup comes back
    assert!(matches!(KeyStore::open_dir(&p, &[]), Err(Error::Equivocation { leaf: 0, .. })));
    let r = KeyStore::open_dir_with(&p, &[], &OpenOptions::default());
    assert!(matches!(r, Err(Error::Equivocation { .. })), "opt-in only: {r:?}");

    let burn = OpenOptions { burn_equivocating_leaves: true, ..OpenOptions::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &burn).unwrap();
    let w = ks.take_warnings();
    assert!(
        w.iter().any(|w| matches!(w, Warning::EquivocatingLeavesBurnt { leaves }
            if leaves.len() == 1 && leaves[0].0 == 0
                && [leaves[0].1, leaves[0].2].contains(&dg(1))
                && [leaves[0].1, leaves[0].2].contains(&dg(2)))),
        "{w:?}"
    );
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Burnt);
    for (r, st) in ks.replica_states().unwrap() {
        let st = st.unwrap();
        assert_eq!(st.burnt, vec![0], "{}", r.display());
        assert!(!st.bound.contains_key(&0), "{}", r.display());
    }
    // Neither digest gets leaf 0 again: the second one, retried, takes a new leaf.
    let (l, sig, _) = ks.recovery_sign(0, &dg(2)).unwrap();
    assert_eq!(l, 1);
    assert_eq!(leaf(&ks, &dg(2), &sig), 1);
    drop(ks);

    // Rule 2: the backup binding leaf 0 to dg(1) comes back once more.
    std::fs::write(&pp, &with_d1).unwrap();
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Burnt);
    let (l, sig, _) = ks.recovery_sign(0, &dg(1)).unwrap();
    assert_eq!(l, 2, "dg(1) is never signed with leaf 0");
    assert_eq!(leaf(&ks, &dg(1), &sig), 2);
}

/// G3 (fixed in Phase 8 by R2 and R3a; regression test): a copied key directory plus a copied
/// witness, with the witness list edited (ADV-OP) and the originals retired while they still
/// exist, used to yield two live stores of one seed. Now:
/// * retiring both originals from the copy is refused: no recorded witness would remain
///   (`NoSurvivingWitness`), since the copied witness is not recorded;
/// * keeping the original witness for one call lets the copy retire the original primary, and
///   that retirement marks it: the original is then refused (`ReplicaRetired`), so the two
///   stores never both sign.
#[test]
fn g3_copy_and_retire_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    ks.recovery_sign(0, &dg(1)).unwrap(); // leaf 0
    drop(ks);
    let (p2, w2) = (t.path().join("p2"), t.path().join("w2"));
    copy_dir(&p, &p2);
    copy_dir(&w, &w2);
    let kj = p2.join("key.json");
    let orig = std::fs::read_to_string(&kj).unwrap();
    let wc = std::fs::canonicalize(&w).unwrap();
    let w2c = std::fs::canonicalize(&w2).unwrap();
    std::fs::write(&kj, orig.replace(wc.to_str().unwrap(), w2c.to_str().unwrap())).unwrap();
    assert!(matches!(KeyStore::open_dir(&p2, &[]), Err(Error::ReplicaDropped { .. })));
    let opts = OpenOptions { retire_replicas: vec![p.clone(), w.clone()], ..Default::default() };
    let r = KeyStore::open_dir_with(&p2, &[], &opts);
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());

    // The copy keeps the original witness for one call and retires only the original primary.
    std::fs::write(&kj, &orig).unwrap();
    let opts = OpenOptions { retire_replicas: vec![p.clone()], ..Default::default() };
    let b = KeyStore::open_dir_with(&p2, &[], &opts).expect("retire with a surviving witness");
    let r = KeyStore::open_dir(&p, &[]);
    assert!(matches!(r, Err(Error::ReplicaRetired { .. })), "{:?}", r.err());
    let (lb, sb, _) = b.recovery_sign(0, &dg(20)).unwrap();
    assert_eq!((lb, leaf(&b, &dg(20), &sb)), (1, 1), "the copy continues after leaf 0");
}

/// G2 (fixed in Phase 8, R2; regression test): "Missing state files" procedure for a recovery
/// key. Leaves 0..3 were published in four lost races (floor stays 0 on chain). The primary is
/// restored from a backup taken before them and the witness is wiped. The error's `next` (0)
/// equals what the chain shows (floor 0), which the old documented comparison accepted, and the
/// repair then let leaf 0 sign a second digest. Now no recorded witness survives, so the open is
/// refused with or without the repair option, and nothing is written.
#[test]
fn g2_repair_from_a_rolled_back_primary_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    let pp = sp(&p, &ks);
    let wp = sp(&w, &ks);
    let backup0 = std::fs::read(&pp).unwrap();
    for i in 0..4 {
        assert_eq!(ks.recovery_sign(0, &dg(i)).unwrap().0, i); // published, nonce taken
    }
    drop(ks);
    std::fs::write(&pp, &backup0).unwrap();
    std::fs::remove_file(&wp).unwrap();
    let opts = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    for o in [OpenOptions::default(), opts] {
        match KeyStore::open_dir_with(&p, &[], &o) {
            Err(Error::NoSurvivingWitness { present, .. }) => {
                assert_eq!(present.iter().map(|x| x.1).collect::<Vec<_>>(), [0]);
            }
            other => panic!("expected NoSurvivingWitness, got {:?}", other.err()),
        }
    }
    assert_eq!(std::fs::read(&pp).unwrap(), backup0, "primary untouched");
    assert!(!wp.exists(), "witness not rewritten");
}

/// G4: the rotation lands one nonce later than planned (lost race, re-signed with the same new
/// key). The new key's window for the chain's current nonce is then permanently unavailable,
/// even after correcting n0 in key.json once a leaf was used.
#[test]
fn g4_wrong_n0_cannot_be_corrected_after_first_signature() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::frame(LmsType::H5, OtsType::W2, 4, 6); // planned rotation nonce 5
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    // rotation actually landed at nonce 6: chain n0 = 7, chain window for nonce 7 is [0,4)
    let (l, ..) = ks.frame_sign(7, &dg(1)).unwrap();
    assert_eq!(l, 4, "store window [4,8) is rejected on chain");
    drop(ks);
    let kj = p.join("key.json");
    let s = std::fs::read_to_string(&kj).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&s).unwrap();
    v["frame"]["startNonce"] = serde_json::json!(7);
    std::fs::write(&kj, v.to_string()).unwrap();
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    let r = ks.frame_sign(7, &dg(2));
    assert!(matches!(r, Err(Error::NonceWindowExhausted { .. })), "{r:?}");
}
