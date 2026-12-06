//! Bounds of Phase 5 G3 (`tests/phase5_open_findings.rs` `g3_copy_and_retire_forks_the_store`):
//! what the replica checks stop, and what no local check can stop.
//!
//! * A copy of the key directory that keeps the original witness (an honest copy instead of a
//!   move) is fenced by that shared witness: whichever store is used, the other fails closed,
//!   even after `--retire-replica` names the original. G3's fork needs the witness copied too
//!   and the copy's `key.json` edited.
//! * A clone of the primary and the witness at the same paths (a whole-host clone) cannot be
//!   told apart from the original by anything the store reads. Run in turn at the same paths,
//!   original and clone each open without a warning and sign the same leaf for different
//!   digests. This is AP1's boundary (every replica rolled back), here reached by copying.
//!
//! The first test asserts the current SAFE behaviour and must stay green. The second asserts
//! the current UNSAFE behaviour, which no local fix can change: it documents the limit.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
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
/// Every regular file of `dirs`, by path.
fn snapshot(dirs: &[&PathBuf]) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut m = BTreeMap::new();
    for d in dirs {
        for e in std::fs::read_dir(d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                m.insert(e.path(), std::fs::read(e.path()).unwrap());
            }
        }
    }
    m
}
/// Makes `dirs` hold exactly the files of `snap`.
fn restore(dirs: &[&PathBuf], snap: &BTreeMap<PathBuf, Vec<u8>>) {
    for d in dirs {
        for e in std::fs::read_dir(d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::remove_file(e.path()).unwrap();
            }
        }
    }
    for (p, b) in snap {
        std::fs::write(p, b).unwrap();
    }
}

/// The primary directory is copied, not moved; both copies keep the original witness `w`. The
/// copy is refused until the original is retired from it. After that retirement, the original
/// is refused (the shared witness records the copy), and the copy continues from the witness's
/// `next`: no leaf is handed out twice.
#[test]
fn copy_instead_of_move_with_shared_witness_fails_closed() {
    let t = tempfile::tempdir().unwrap();
    let (p, w, p2) = (t.path().join("p"), t.path().join("w"), t.path().join("p2"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    copy_dir(&p, &p2);

    // The copy records the original primary, which it does not configure: refused.
    let e = KeyStore::open_dir(&p2, &[]).err().unwrap();
    assert!(matches!(e, Error::ReplicaDropped { .. }), "{e:?}");

    // Before any retirement, the original still works and the copy stays refused.
    let a = KeyStore::open_dir(&p, &[]).unwrap();
    assert_eq!(a.recovery_sign(0, &dg(2)).unwrap().0, 1);
    drop(a);

    // The operator retires the original from the copy, although it still exists.
    let opts = OpenOptions { retire_replicas: vec![p.clone()], ..Default::default() };
    let b = KeyStore::open_dir_with(&p2, &[], &opts).expect("retire accepted");
    let (lb, sb, _) = b.recovery_sign(0, &dg(3)).unwrap();
    assert_eq!((lb, leaf(&b, &dg(3), &sb)), (2, 2), "the copy continues after the witness");
    drop(b);

    // The original now meets the shared witness, which records the copy: refused.
    let e = KeyStore::open_dir(&p, &[]).err().unwrap();
    assert!(matches!(e, Error::ReplicaDropped { .. }), "{e:?}");
}

/// A whole-host clone: the primary and the witness are copied, then the original and the clone
/// run in turn at the same paths. Neither sees anything of the other. Both open without a
/// warning, and both sign leaf 1, for different digests.
#[test]
fn whole_host_clone_is_indistinguishable_locally() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    let dirs = [&p, &w];
    let clone = snapshot(&dirs); // host B: an exact copy of host A's replicas

    // Host A signs.
    let a = KeyStore::open_dir(&p, &[]).unwrap();
    assert!(a.take_warnings().is_empty());
    let (la, sa, _) = a.recovery_sign(0, &dg(10)).unwrap();
    let pk = a.public_key().to_vec();
    drop(a);
    let host_a = snapshot(&dirs);

    // Host B runs at the same paths, from the clone.
    restore(&dirs, &clone);
    let b = KeyStore::open_dir(&p, &[]).unwrap();
    assert!(b.take_warnings().is_empty(), "the clone sees nothing");
    let (lb, sb, reused) = b.recovery_sign(0, &dg(20)).unwrap();
    assert_eq!(b.public_key(), &pk[..], "one key");
    assert_eq!((la, lb, reused), (1, 1, false));
    assert_eq!((leaf(&b, &dg(10), &sa), leaf(&b, &dg(20), &sb)), (1, 1), "leaf 1 signed twice");
    drop(b);

    // And host A, back at its own files, still sees nothing either.
    restore(&dirs, &host_a);
    let a = KeyStore::open_dir(&p, &[]).unwrap();
    assert!(a.take_warnings().is_empty());
}
