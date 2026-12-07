//! The open part of Phase 5 G3 (`docs/phase5-review-findings.md` G3, "Not closed: originals that
//! cannot be reached when they are retired"), fixed by option A of `docs/phase8-g3-design.md`:
//! a retire must mark every retired replica, so one that cannot be reached is refused
//! (`Error::RetireUnreachable`).
//!
//! R2 and R3a close G3 when the retired originals are reachable: a retire needs a surviving
//! recorded witness, and a retired replica that still exists is overwritten with a tombstone.
//! A replica that cannot be reached when it is retired (an unmounted disk, another host) gets
//! no tombstone. `--retire-replica` then amounts to the operator's word that it is gone.
//!
//! The key and its witness are copied (p, w -> p2, w2). Before the fix, the copy retired each
//! original while that original could not be reached (simulated by moving its directory away
//! and back), the originals later retired the copies the same way, and the two stores handed
//! out the same leaf for different digests. Now:
//!
//! * `g3u_retiring_unreachable_originals_is_refused`: the first such retire is refused and
//!   nothing is written; with the original reachable, it is marked, and the move completes
//!   with no leaf handed out twice. Run against the code before the fix, it fails: that is the
//!   negative control (`results/`).
//! * `g3u_recreated_path_is_the_documented_limit`: an empty directory at a detached path is
//!   not the replica, so a plain retire of it is refused (`Error::RetireNoEvidence`, review
//!   finding R2, `docs/phase8-r2-design.md`). Retired with `retire_destroyed_replicas` (the
//!   operator's statement that the medium is destroyed), it is marked; if the original
//!   survives and comes back over it, the store forks. This asserts the UNSAFE behaviour that
//!   no local rule can change (A-ONESTORE), as `whole_host_clone_is_indistinguishable_locally`
//!   does.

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
fn retire_destroyed(v: &[&PathBuf]) -> OpenOptions {
    OpenOptions {
        retire_destroyed_replicas: v.iter().map(|p| p.to_path_buf()).collect(),
        ..Default::default()
    }
}

/// Every regular file of `dirs`, by path.
fn snapshot(dirs: &[&PathBuf]) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut m = std::collections::BTreeMap::new();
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

#[test]
fn g3u_retiring_unreachable_originals_is_refused() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap(); // retired paths are named as recorded
    let t = t.as_path();
    let away = t.join("away");
    std::fs::create_dir(&away).unwrap();
    let (p, w) = (t.join("p"), t.join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0); // leaf 0
    drop(ks);
    let (p2, w2) = (t.join("p2"), t.join("w2"));
    copy_dir(&p, &p2);
    copy_dir(&w, &w2);

    // 1. The copy adds w2 and retires p while p cannot be reached: refused, nothing written.
    detach(&[&p], &away);
    let before = snapshot(&[&p2, &w, &w2]);
    let r = KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]));
    assert!(
        matches!(&r, Err(Error::RetireUnreachable { replica }) if *replica == p),
        "{:?}",
        r.err()
    );
    assert_eq!(snapshot(&[&p2, &w, &w2]), before, "nothing written");

    // 2. With p reachable, the retire marks it: the original is refused from then on.
    attach(&[&p], &away);
    drop(
        KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p])).expect("retire p"),
    );
    assert!(matches!(KeyStore::open_dir(&p, &[]), Err(Error::ReplicaRetired { .. })));
    // 3. The copy drops w the same way (w2 survives), and w is marked too.
    let kj = p2.join("key.json");
    let wc = std::fs::canonicalize(&w).unwrap();
    let w2c = std::fs::canonicalize(&w2).unwrap();
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(wc.to_str().unwrap(), w2c.to_str().unwrap())).unwrap();
    detach(&[&w], &away);
    let r = KeyStore::open_dir_with(&p2, &[], &retire(&[&w]));
    assert!(matches!(&r, Err(Error::RetireUnreachable { .. })), "{:?}", r.err());
    attach(&[&w], &away);
    drop(KeyStore::open_dir_with(&p2, &[], &retire(&[&w])).expect("retire w"));

    // 4. The move is complete: the copy hands out leaf 1, and the original cannot sign.
    let b = KeyStore::open_dir(&p2, &[]).expect("copy opens");
    let (lb, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    assert_eq!((lb, leaf(&b, &dg(200), &sb)), (1, 1));
    assert!(matches!(KeyStore::open_dir(&p, &[]), Err(Error::ReplicaRetired { .. })));
}

#[test]
fn g3u_recreated_path_is_the_documented_limit() {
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
    // An empty directory at a detached path; `remount` puts the original back over it.
    let recreate = |d: &PathBuf| {
        detach(&[d], &away);
        std::fs::create_dir(d).unwrap();
    };
    let remount = |d: &PathBuf| {
        std::fs::remove_dir_all(d).unwrap();
        attach(&[d], &away);
    };

    // The copy retires p and then w, each through a new empty directory at its path. A plain
    // retire finds nothing of the replica there and is refused (R2); the operator states that
    // the medium is destroyed.
    recreate(&p);
    let r = KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]));
    assert!(matches!(&r, Err(Error::RetireNoEvidence { .. })), "{:?}", r.err());
    drop(
        KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire_destroyed(&[&p]))
            .expect("retire new p as destroyed"),
    );
    let kj = p2.join("key.json");
    let wc = std::fs::canonicalize(&w).unwrap();
    let w2c = std::fs::canonicalize(&w2).unwrap();
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(wc.to_str().unwrap(), w2c.to_str().unwrap())).unwrap();
    recreate(&w);
    drop(KeyStore::open_dir_with(&p2, &[], &retire_destroyed(&[&w])).expect("retire new w"));
    // The originals survived and come back; the copy is away, and its paths are recreated too.
    remount(&p);
    remount(&w);
    recreate(&p2);
    recreate(&w2);
    let a = KeyStore::open_dir_with(&p, &[], &retire_destroyed(&[&p2, &w2]))
        .expect("original retires new copies");
    let (la, sa, _) = a.recovery_sign(0, &dg(100)).unwrap();
    drop(a);
    remount(&p2);
    remount(&w2);
    detach(&[&p, &w], &away);
    let b = KeyStore::open_dir(&p2, &[]).expect("copy opens");
    let (lb, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    assert_eq!((la, lb), (1, 1), "UNSAFE (A-ONESTORE boundary, a surviving medium retired as destroyed): both stores hand out leaf 1");
    assert_eq!(leaf(&b, &dg(100), &sa), 1);
    assert_eq!(leaf(&b, &dg(200), &sb), 1);
}
