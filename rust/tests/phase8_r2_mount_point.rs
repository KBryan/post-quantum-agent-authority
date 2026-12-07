//! Review finding R2 (Phase 8 stage 2 independent review; `docs/phase8-r2-design.md`): G3 option A
//! accepts any directory that exists at a retired replica's path. On Linux an unmounted disk
//! usually leaves its mount point behind as an empty directory, so the retire succeeds with no
//! warning, marks the empty mount point, and the original, mounted again, is unmarked: the fork of
//! `phase8_g3_unreachable.rs` again, with no deliberate act by the operator.
//!
//! Here an "unmounted disk" is a directory moved away with an empty directory left at its path;
//! mounting it again removes that directory and moves the original back. The test asserts the
//! current UNSAFE behaviour. A fix must flip it.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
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
/// Makes `dirs` unreachable (moved under `away`), as an unmounted disk or another host.
fn detach(dirs: &[&PathBuf], away: &Path) {
    for d in dirs {
        std::fs::rename(d, away.join(d.file_name().unwrap())).unwrap();
    }
}
fn attach(dirs: &[&PathBuf], away: &Path) {
    for d in dirs {
        std::fs::rename(away.join(d.file_name().unwrap()), d).unwrap();
    }
}
fn retire(v: &[&PathBuf]) -> OpenOptions {
    OpenOptions {
        retire_replicas: v.iter().map(|p| p.to_path_buf()).collect(),
        ..Default::default()
    }
}

/// Unmount `d`: its medium goes away and an empty mount point stays at the path.
fn unmount(d: &PathBuf, away: &Path) {
    detach(&[d], away);
    std::fs::create_dir(d).unwrap();
}
/// Mount `d` again over its mount point. Whatever was written into the mount point (here the
/// retire's tombstone) is hidden by the mount; the test discards it.
fn mount(d: &PathBuf, away: &Path) {
    std::fs::remove_dir_all(d).unwrap();
    attach(&[d], away);
}

#[test]
fn r2_retiring_an_empty_mount_point_forks_the_store() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap();
    let t = t.as_path();
    let away = t.join("away");
    std::fs::create_dir(&away).unwrap();
    let (p, w) = (t.join("p"), t.join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    let (p2, w2) = (t.join("p2"), t.join("w2"));
    copy_dir(&p, &p2);
    copy_dir(&w, &w2);

    // The copy retires p and then w while their disks are unmounted: the empty mount points are
    // accepted and marked; the media themselves are not.
    unmount(&p, &away);
    drop(
        KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]))
            .expect("retire p's mount point"),
    );
    let kj = p2.join("key.json");
    let wc = std::fs::canonicalize(&w).unwrap();
    let w2c = std::fs::canonicalize(&w2).unwrap();
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(wc.to_str().unwrap(), w2c.to_str().unwrap())).unwrap();
    unmount(&w, &away);
    drop(KeyStore::open_dir_with(&p2, &[], &retire(&[&w])).expect("retire w's mount point"));

    // The original disks are mounted again and the copy's are unmounted: the original retires the
    // copy's mount points the same way and signs.
    mount(&p, &away);
    mount(&w, &away);
    unmount(&p2, &away);
    unmount(&w2, &away);
    let a = KeyStore::open_dir_with(&p, &[], &retire(&[&p2, &w2]))
        .expect("retire the copy's mount points");
    let (la, sa, _) = a.recovery_sign(0, &dg(100)).unwrap();
    drop(a);
    mount(&p2, &away);
    mount(&w2, &away);
    unmount(&p, &away);
    unmount(&w, &away);
    let b = KeyStore::open_dir(&p2, &[]).expect("copy opens");
    let (lb, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    assert_eq!((la, lb), (1, 1), "UNSAFE (R2, open): both stores hand out leaf 1");
    assert_eq!(leaf(&b, &dg(100), &sa), 1);
    assert_eq!(leaf(&b, &dg(200), &sb), 1);
}
