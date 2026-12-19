//! Phase 8 third independent review: regression tests. A former primary configured as a
//! witness used to count as the surviving witness (finding 1); a retired witness whose marker
//! file was deleted used to count again (finding 2). State files now record every replica ever
//! recorded as the primary (format v3), and retiring overwrites the retired replica's state
//! file with a tombstone.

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
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}
fn set_witnesses(p: &Path, ws: &[&Path]) {
    let kj = p.join("key.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&kj).unwrap()).unwrap();
    m["witnesses"] =
        serde_json::json!(ws.iter().map(|w| std::fs::canonicalize(w).unwrap()).collect::<Vec<_>>());
    std::fs::write(&kj, serde_json::to_vec(&m).unwrap()).unwrap();
}
fn expect_no_witness<T: std::fmt::Debug>(r: Result<T, Error>) {
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());
}

/// Key {p, w}; leaf 0 signed. The primary p is restored to its backup (never a witness, so
/// permitted), copied to a new primary p2 whose `key.json` lists p as a witness.
fn former_primary_setup(t: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, Vec<u8>) {
    let (p, w, p2) = (t.join("p"), t.join("w"), t.join("p2"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let backup_p = std::fs::read(&pp).unwrap();
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(1)).unwrap();
    drop(ks);
    std::fs::write(&pp, &backup_p).unwrap();
    copy_dir(&p, &p2);
    (p, w, p2, wp, backup_p)
}

/// Finding 1, repair: w loses its state file; p2 opens with witnesses [w, p] and repairs w.
/// p is recorded as the primary, so it is no witness: refused, nothing written.
#[test]
fn review3_former_primary_cannot_vouch_for_a_repair() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, p2, wp, backup_p) = former_primary_setup(t.path());
    set_witnesses(&p2, &[&w, &p]);
    std::fs::remove_file(&wp).unwrap();
    let o = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    expect_no_witness(KeyStore::open_dir_with(&p2, &[], &o));
    assert_eq!(std::fs::read(t.path().join("p").join(wp.file_name().unwrap())).unwrap(), backup_p);
    assert!(!wp.exists());
}

/// Finding 1, retire: w disappears; p2 opens with witnesses [p] and retires w. Refused.
#[test]
fn review3_former_primary_cannot_vouch_for_a_retire() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, p2, _, _) = former_primary_setup(t.path());
    let wc = std::fs::canonicalize(&w).unwrap();
    std::fs::remove_dir_all(&w).unwrap();
    set_witnesses(&p2, &[&p]);
    let o = OpenOptions { retire_replicas: vec![wc.clone()], ..Default::default() };
    // G3 option A: the deleted witness cannot be marked, so the retire is refused first.
    let r = KeyStore::open_dir_with(&p2, &[], &o);
    assert!(matches!(&r, Err(Error::RetireUnreachable { .. })), "{:?}", r.err());
    // An empty directory at its path (its medium destroyed): the former primary still cannot
    // vouch (the third review).
    std::fs::create_dir(&wc).unwrap();
    expect_no_witness(KeyStore::open_dir_with(&p2, &[], &o));
}

/// Finding 2: x is retired while reachable, so its state file becomes a tombstone. Deleting the
/// tombstone makes x a lost replica, not a witness: with the primary restored and w lost,
/// configuring x again cannot vouch for the repair of w, even if x is named for repair too.
#[test]
fn review3_deleting_a_tombstone_leaves_a_lost_replica() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, x) = (t.path().join("p"), t.path().join("w"), t.path().join("x"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.clone(), x.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, wp, xp) = (sp(&p, &ks), sp(&w, &ks), sp(&x, &ks));
    drop(ks);
    let backup_p = std::fs::read(&pp).unwrap();
    set_witnesses(&p, &[&w]);
    let ret = OpenOptions { retire_replicas: vec![x.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &ret).unwrap();
    assert_eq!(&std::fs::read(&xp).unwrap()[..8], b"PQAARTRD");
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(1)).unwrap();
    drop(ks);
    std::fs::remove_file(&xp).unwrap();
    std::fs::write(&pp, &backup_p).unwrap();
    std::fs::remove_file(&wp).unwrap();
    set_witnesses(&p, &[&w, &x]);
    for names in [vec![w.clone()], vec![w.clone(), x.clone()]] {
        let o = OpenOptions { repair_missing_replicas: names, ..Default::default() };
        expect_no_witness(KeyStore::open_dir_with(&p, &[], &o));
    }
    assert_eq!(std::fs::read(&pp).unwrap(), backup_p);
}

/// A store whose files are v2 (replica set, no recorded roles) cannot show that a witness was
/// never the primary, so a repair from it is refused until the files are rewritten as v3 by an
/// ordinary open; after that the same repair is accepted.
#[test]
fn review3_v2_files_count_no_witness_until_rewritten() {
    use sha2::{Digest, Sha256};
    let t = tempfile::tempdir().unwrap();
    let (p, w1, w2) = (t.path().join("p"), t.path().join("w1"), t.path().join("w2"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w1.clone(), w2.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let paths = [sp(&p, &ks), sp(&w1, &ks), sp(&w2, &ks)];
    drop(ks);
    // The primaries section, the empty burnt set (v4) and the unbound n0 (v5, one byte).
    let primaries = 4 + 4 + std::fs::canonicalize(&p).unwrap().to_str().unwrap().len() + 4 + 1;
    // And the three identity records (v6): path, count and one inode each.
    let len = |d: &PathBuf| 4 + std::fs::canonicalize(d).unwrap().to_str().unwrap().len() + 12;
    let primaries = primaries + 4 + len(&p) + len(&w1) + len(&w2);
    let to_v2 = |f: &Path| {
        let b = std::fs::read(f).unwrap();
        assert_eq!(&b[..8], b"PQAAST06");
        let mut v2 = b[..b.len() - 32 - primaries].to_vec();
        v2[..8].copy_from_slice(b"PQAAST02");
        let sum: [u8; 32] = Sha256::digest(&v2).into();
        v2.extend_from_slice(&sum);
        std::fs::write(f, v2).unwrap();
    };
    paths.iter().for_each(|f| to_v2(f));
    std::fs::remove_file(&paths[1]).unwrap(); // w1 lost; w2 (v2) present
    let o = OpenOptions { repair_missing_replicas: vec![w1.clone()], ..Default::default() };
    expect_no_witness(KeyStore::open_dir_with(&p, &[], &o));

    // Rewritten as v6 by an open with nothing missing, the same loss is repairable.
    std::fs::copy(&paths[2], &paths[1]).unwrap();
    drop(KeyStore::open_dir(&p, &[]).unwrap());
    assert_eq!(&std::fs::read(&paths[2]).unwrap()[..8], b"PQAAST06");
    std::fs::remove_file(&paths[1]).unwrap();
    KeyStore::open_dir_with(&p, &[], &o).unwrap();
}
