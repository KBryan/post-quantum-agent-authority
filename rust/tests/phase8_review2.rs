//! Phase 8 second independent review (of the R2 + R3a commits): regression tests for its
//! findings A2-A4, and A1 pinned as a residual. Each sequence used to sign one leaf for two
//! digests (A1-A3) or hang (A4).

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
fn kg(ws: &[&Path]) -> KeygenOptions {
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = ws.iter().map(|p| p.to_path_buf()).collect();
    o
}
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}
fn set_witnesses(p: &Path, ws: &[&Path]) {
    let kj = p.join("key.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&kj).unwrap()).unwrap();
    m["witnesses"] =
        serde_json::json!(ws.iter().map(|w| std::fs::canonicalize(w).unwrap()).collect::<Vec<_>>());
    std::fs::write(&kj, serde_json::to_vec(&m).unwrap()).unwrap();
}

/// Retires w2 (marked), signs leaf 0 with w; then w2's directory is replaced by a copy taken
/// while it was a witness (no marker), and the primary is restored to its backup.
fn retired_witness_restored(t: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, Vec<u8>) {
    let (p, w, w2) = (t.join("p"), t.join("w"), t.join("w2"));
    let ks = KeyStore::create_dir(&p, &kg(&[&w, &w2])).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    drop(ks);
    let backup_p = std::fs::read(&pp).unwrap();
    let w2_backup = t.join("w2.bak");
    copy_dir(&w2, &w2_backup);
    set_witnesses(&p, &[&w]);
    let ret = OpenOptions { retire_replicas: vec![w2.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &ret).unwrap();
    let n = ks.reserve().unwrap();
    assert_eq!(n, 0);
    let s0 = ks.bind_and_sign(n, &dg(1)).unwrap();
    drop(ks);
    std::fs::remove_dir_all(&w2).unwrap();
    std::fs::rename(&w2_backup, &w2).unwrap();
    std::fs::write(&pp, &backup_p).unwrap();
    (p, w, w2, wp, s0)
}

/// A2: no state file is lost; the operator retires the intact witness w while the restored
/// former witness w2 is configured. The retiring open reads and merges w's state, so leaf 0
/// stays bound: a retry returns identical bytes, another digest is refused, and the next
/// reservation is leaf 1.
#[test]
fn review2_a2_retiring_an_intact_witness_merges_its_state() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, w2, _, s0) = retired_witness_restored(t.path());
    set_witnesses(&p, &[&w2]);
    let ret = OpenOptions { retire_replicas: vec![w.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &ret).unwrap();
    assert_eq!(ks.sign(0, &dg(1)).unwrap(), s0);
    assert!(matches!(ks.bind(0, &dg(2)), Err(Error::NotReserved { .. })));
    assert_eq!(ks.reserve().unwrap(), 1);
}

/// A1 (A-MONO violation, pinned; asserts today's UNSAFE behaviour): A-MONO as widened in Phase 8
/// says a former witness's directory is never restored from a backup; this test shows what
/// happens if it is. as A2, but w loses its state file,
/// and the restored former witness w2 vouches for the repair of w from the stale primary. Leaf 0
/// is handed out again. Every replica present is stale, and the former witness's directory was
/// restored from a backup taken while it was a witness, so nothing local can tell. See
/// rust/README.md (residuals) and protocol-spec.md §7.3 "Assumption A-MONO".
#[test]
fn review2_a1_residual_restored_former_witness_vouches_for_a_repair() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, w2, wp, _) = retired_witness_restored(t.path());
    std::fs::remove_file(&wp).unwrap(); // w loses its state file
    let rep = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &rep).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0, "leaf 0 handed out again");
}

/// A3: v1 state files.
#[test]
fn review2_a3_v1_files_never_count_a_witness_as_surviving() {
    use sha2::{Digest, Sha256};
    let t = tempfile::tempdir().unwrap();
    let (p, w, w3) = (t.path().join("p"), t.path().join("w"), t.path().join("w3"));
    let ks = KeyStore::create_dir(&p, &kg(&[&w])).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    drop(ks);
    let canon_len = |d: &Path| std::fs::canonicalize(d).unwrap().to_str().unwrap().len();
    // The replica section, the primaries section (the primary only), the empty burnt set (v4)
    // and the unbound n0 (v5, one byte).
    let section: usize = 4 + 4 + canon_len(&p) + 4 + canon_len(&w) + 4 + 4 + canon_len(&p) + 4 + 1;
    // And the two identity records (v6): path, count and one inode each.
    let section = section + 4 + (4 + canon_len(&p) + 12) + (4 + canon_len(&w) + 12);
    for f in [&pp, &wp] {
        let b = std::fs::read(f).unwrap();
        let mut v1 = b[..b.len() - 32 - section].to_vec();
        v1[..8].copy_from_slice(b"PQAAST01");
        let sum: [u8; 32] = Sha256::digest(&v1).into();
        v1.extend_from_slice(&sum);
        std::fs::write(f, v1).unwrap();
    }
    let backup_p = std::fs::read(&pp).unwrap(); // v1, next 0
    copy_dir(&p, &w3); // a copy of the v1 primary directory
    let ks = KeyStore::open_dir(&p, &[]).unwrap(); // upgrades to v2
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &dg(1)).unwrap();
    drop(ks);
    std::fs::write(&pp, &backup_p).unwrap(); // primary rolled back (to v1)
    std::fs::remove_file(&wp).unwrap(); // witness lost
                                        // Without w3 this is refused:
    let rep = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    assert!(matches!(
        KeyStore::open_dir_with(&p, &[], &rep),
        Err(Error::NoSurvivingWitness { .. })
    ));
    let rep = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    // With w3 (a copy of the v1 primary, never a witness) it is refused too: v1 files record
    // no replica set, so no witness counts as surviving.
    let r = KeyStore::open_dir_with(&p, std::slice::from_ref(&w3), &rep);
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());
    assert_eq!(std::fs::read(&pp).unwrap(), backup_p, "nothing written");
}

/// A4: two keys share witness directories; one retires a directory the other uses. The
/// retiring open used to lock the retired directory after the sorted pass and could deadlock.
#[test]
fn review2_a4_retire_takes_locks_in_sorted_order() {
    for it in 0..50 {
        let t = tempfile::tempdir().unwrap();
        let (a, b, c, d) =
            (t.path().join("a"), t.path().join("b"), t.path().join("c"), t.path().join("d"));
        drop(KeyStore::create_dir(&b, &kg(&[&c, &a])).unwrap());
        let k2 = KeyStore::create_dir(&d, &kg(&[&a, &c])).unwrap();
        let kj = b.join("key.json");
        let mut m: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&kj).unwrap()).unwrap();
        m["witnesses"] = serde_json::json!([std::fs::canonicalize(&c).unwrap()]);
        std::fs::write(&kj, serde_json::to_vec(&m).unwrap()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let tx2 = tx.clone();
        std::thread::spawn(move || {
            for _ in 0..50 {
                let _ = k2.leaf_state(0);
            }
            let _ = tx2.send(());
        });
        std::thread::spawn(move || {
            let ret = OpenOptions { retire_replicas: vec![a.clone()], ..Default::default() };
            let _ = KeyStore::open_dir_with(&b, &[], &ret);
            let _ = tx.send(());
        });
        for _ in 0..2 {
            if rx.recv_timeout(std::time::Duration::from_secs(10)).is_err() {
                panic!("DEADLOCK at iteration {it}");
            }
        }
        std::mem::forget(t);
    }
}
