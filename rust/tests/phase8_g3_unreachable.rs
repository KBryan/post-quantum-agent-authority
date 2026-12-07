//! The open part of Phase 5 G3 (`docs/phase5-review-findings.md` G3, "Not closed: originals that
//! cannot be reached when they are retired"): a reproduction, for `docs/phase8-g3-design.md`.
//!
//! R2 and R3a close G3 when the retired originals are reachable: a retire needs a surviving
//! recorded witness, and a retired replica that still exists is overwritten with a tombstone.
//! A replica that cannot be reached when it is retired (an unmounted disk, another host) gets
//! no tombstone. `--retire-replica` then amounts to the operator's word that it is gone.
//!
//! Here the key and its witness are copied (p, w -> p2, w2). The copy retires each original
//! while that original cannot be reached (simulated by moving its directory away and back), and
//! the originals later retire the copies the same way. Every open satisfies every current rule,
//! and the two stores then hand out the same leaf for different digests.
//!
//! The test asserts the current UNSAFE behaviour. A fix must flip it (the design names how).

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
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

#[test]
fn g3u_retiring_unreachable_originals_forks_the_store() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap(); // retired paths are named as recorded
    let t = t.as_path();
    let away = t.join("away");
    std::fs::create_dir(&away).unwrap();
    let (p, w) = (t.join("p"), t.join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0); // leaf 0
    drop(ks);

    // The copy: p2 (key.json still names w) and w2.
    let (p2, w2) = (t.join("p2"), t.join("w2"));
    copy_dir(&p, &p2);
    copy_dir(&w, &w2);

    // 1. The copy adds w2 and retires p while p cannot be reached: w (recorded, never the
    //    primary) survives, so R2 allows it; p is absent, so R3a marks nothing.
    detach(&[&p], &away);
    drop(
        KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]))
            .expect("copy: retire unreachable p"),
    );
    // 2. The copy drops w the same way: w2 is now recorded and survives.
    let kj = p2.join("key.json");
    let wc = std::fs::canonicalize(&w).unwrap();
    let w2c = std::fs::canonicalize(&w2).unwrap();
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(wc.to_str().unwrap(), w2c.to_str().unwrap())).unwrap();
    detach(&[&w], &away);
    drop(KeyStore::open_dir_with(&p2, &[], &retire(&[&w])).expect("copy: retire unreachable w"));

    // 3. The originals come back while the copy is away. w records p2 and w2, so the original
    //    is refused until it retires them, and they cannot be reached: nothing is marked.
    attach(&[&p, &w], &away);
    detach(&[&p2, &w2], &away);
    assert!(matches!(KeyStore::open_dir(&p, &[]), Err(Error::ReplicaDropped { .. })));
    let a = KeyStore::open_dir_with(&p, &[], &retire(&[&p2, &w2]))
        .expect("original: retire unreachable copies");
    let (la, sa, _) = a.recovery_sign(0, &dg(100)).unwrap();
    drop(a);

    // 4. The copy runs again: it signs the same leaf for another digest.
    detach(&[&p, &w], &away);
    attach(&[&p2, &w2], &away);
    let b = KeyStore::open_dir(&p2, &[]).expect("copy opens");
    let (lb, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    assert_eq!((la, lb), (1, 1), "UNSAFE (G3, open): both stores hand out leaf 1");
    assert_eq!(leaf(&b, &dg(100), &sa), 1);
    assert_eq!(leaf(&b, &dg(200), &sb), 1);
}
