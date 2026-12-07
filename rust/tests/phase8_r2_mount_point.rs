//! Review finding R2 (Phase 8 stage 2 independent review; `docs/phase8-r2-design.md`): G3 option A
//! accepts any directory that exists at a retired replica's path. On Linux an unmounted disk
//! usually leaves its mount point behind as an empty directory, so the retire succeeds with no
//! warning, marks the empty mount point, and the original, mounted again, is unmarked: the fork of
//! `phase8_g3_unreachable.rs` again, with no deliberate act by the operator.
//!
//! Fixed by option B: a plain retire needs this key's state file or its tombstone in the
//! directory (`Error::RetireNoEvidence`), and an empty directory is retired only with
//! `OpenOptions::retire_destroyed_replicas` (`--retire-destroyed-replica`), the operator's
//! statement that the medium is destroyed.
//!
//! Here an "unmounted disk" is a directory moved away with an empty directory left at its path;
//! mounting it again discards whatever was written into the mount point (a mount hides it) and
//! moves the original back.
//!
//! * `r2_retiring_an_empty_mount_point_is_refused` (was
//!   `r2_retiring_an_empty_mount_point_forks_the_store`, which asserted the fork): the retire of
//!   an empty mount point is refused and writes no state file; with the disk mounted, the
//!   replica itself is marked, and the move completes with no leaf handed out twice. Run
//!   against the code before the fix, it fails: that is the negative control (`results/`).
//! * `r2_retire_as_destroyed_needs_an_empty_directory`: the destroyed retire refuses a
//!   directory holding this key's state file or tombstone, and a path named both ways.
//! * `r2_cli_retire_destroyed_replica`: the CLI flag.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions, Warning};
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
/// The `state-*` files of `d` and their contents (the lock file is not one).
fn states(d: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_name().to_string_lossy().starts_with("state-"))
        .map(|e| (e.file_name(), std::fs::read(e.path()).unwrap()))
        .collect();
    v.sort();
    v
}
fn destroyed(v: &[&PathBuf]) -> OpenOptions {
    OpenOptions {
        retire_destroyed_replicas: v.iter().map(|p| p.to_path_buf()).collect(),
        ..Default::default()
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
fn r2_retiring_an_empty_mount_point_is_refused() {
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

    // The copy retires p while its disk is unmounted: the empty mount point is not the replica.
    unmount(&p, &away);
    let before = (states(&p), states(&p2), states(&w2));
    let r = KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]));
    assert!(
        matches!(&r, Err(Error::RetireNoEvidence { replica }) if *replica == p),
        "{:?}",
        r.err()
    );
    assert_eq!((states(&p), states(&p2), states(&w2)), before, "no state file written");
    // Mounted again, the replica itself is retired and marked.
    mount(&p, &away);
    drop(
        KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p])).expect("retire p"),
    );
    assert_eq!(&states(&p)[0].1[..8], b"PQAARTRD", "p is marked");

    // The same for w, once the copy names w2 as its witness.
    let kj = p2.join("key.json");
    let wc = std::fs::canonicalize(&w).unwrap();
    let w2c = std::fs::canonicalize(&w2).unwrap();
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(wc.to_str().unwrap(), w2c.to_str().unwrap())).unwrap();
    unmount(&w, &away);
    let r = KeyStore::open_dir_with(&p2, &[], &retire(&[&w]));
    assert!(matches!(&r, Err(Error::RetireNoEvidence { .. })), "{:?}", r.err());
    mount(&w, &away);
    drop(KeyStore::open_dir_with(&p2, &[], &retire(&[&w])).expect("retire w"));
    assert_eq!(&states(&w)[0].1[..8], b"PQAARTRD", "w is marked");

    // The move is complete: the copy hands out leaf 1, and the original cannot sign.
    let b = KeyStore::open_dir(&p2, &[]).expect("copy opens");
    let (lb, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    assert_eq!((lb, leaf(&b, &dg(200), &sb)), (1, 1));
    assert!(matches!(KeyStore::open_dir(&p, &[]), Err(Error::ReplicaRetired { .. })));
}

#[test]
fn r2_retire_as_destroyed_needs_an_empty_directory() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap();
    let t = t.as_path();
    let (p, w, w2) = (t.join("p"), t.join("w"), t.join("w2"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    std::fs::create_dir(&w2).unwrap();
    let add = OpenOptions { repair_missing_replicas: vec![w2.clone()], ..Default::default() };
    drop(KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &add).unwrap());
    // w is dropped from the configuration; w2 survives as the witness.
    let kj = p.join("key.json");
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(w.to_str().unwrap(), w2.to_str().unwrap())).unwrap();

    // w still holds its state file: it is reachable, not destroyed.
    let before = (states(&p), states(&w), states(&w2));
    let r = KeyStore::open_dir_with(&p, &[], &destroyed(&[&w]));
    assert!(
        matches!(&r, Err(Error::InvalidArgument(m)) if m.contains("--retire-replica")),
        "{r:?}"
    );
    // Named both ways.
    let both = OpenOptions {
        retire_replicas: vec![w.clone()],
        retire_destroyed_replicas: vec![w.clone()],
        ..Default::default()
    };
    let r = KeyStore::open_dir_with(&p, &[], &both);
    assert!(matches!(&r, Err(Error::InvalidArgument(m)) if m.contains("both")), "{r:?}");
    assert_eq!((states(&p), states(&w), states(&w2)), before, "no state file written");

    // A tombstone is evidence too. A retire that wrote w's tombstone and crashed before the new
    // replica set was written leaves w recorded and marked: it is not destroyed, and repeating
    // the plain retire completes it.
    let pw = states(&w)[0].0.clone();
    // state-<keyId hex>.bin
    let name = pw.to_str().unwrap();
    let mut tomb = b"PQAARTRD".to_vec();
    tomb.extend_from_slice(&hex::decode(&name[6..name.len() - 4]).unwrap());
    std::fs::write(w.join(&pw), &tomb).unwrap();
    let r = KeyStore::open_dir_with(&p, &[], &destroyed(&[&w]));
    assert!(
        matches!(&r, Err(Error::InvalidArgument(m)) if m.contains("--retire-replica")),
        "{r:?}"
    );
    drop(KeyStore::open_dir_with(&p, &[], &retire(&[&w])).expect("the plain retire completes"));
    assert_eq!(std::fs::read(w.join(&pw)).unwrap(), tomb);

    // An empty directory, retired as destroyed: accepted, with a warning.
    let w3 = t.join("w3");
    std::fs::create_dir(&w3).unwrap();
    let add = OpenOptions { repair_missing_replicas: vec![w3.clone()], ..Default::default() };
    drop(KeyStore::open_dir_with(&p, std::slice::from_ref(&w3), &add).unwrap());
    std::fs::remove_dir_all(&w2).unwrap();
    std::fs::create_dir(&w2).unwrap();
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(w2.to_str().unwrap(), w3.to_str().unwrap())).unwrap();
    let r = KeyStore::open_dir_with(&p, &[], &retire(&[&w2]));
    assert!(matches!(&r, Err(Error::RetireNoEvidence { .. })), "{:?}", r.err());
    let ks = KeyStore::open_dir_with(&p, &[], &destroyed(&[&w2])).expect("destroyed retire");
    let warns = ks.take_warnings();
    assert!(
        matches!(&warns[..], [Warning::RetiredAsDestroyed { replicas }] if *replicas == [w2.clone()]),
        "{warns:?}"
    );
    assert_eq!(ks.recovery_sign(0, &dg(2)).unwrap().0, 1);
}

#[test]
fn r2_cli_retire_destroyed_replica() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap();
    let (dir, w1, w2) = (t.join("p"), t.join("w1"), t.join("w2"));
    let pqaa = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap()
    };
    let (ds, w1s, w2s) = (dir.to_str().unwrap(), w1.to_str().unwrap(), w2.to_str().unwrap());
    assert!(pqaa(&["keygen", "--dir", ds, "--lms", "H5", "--witness", w1s, "--witness", w2s])
        .status
        .success());
    // w1's medium is destroyed: an empty directory is left at its path.
    std::fs::remove_dir_all(&w1).unwrap();
    std::fs::create_dir(&w1).unwrap();
    let kj = dir.join("key.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&kj).unwrap()).unwrap();
    let mut v = v;
    v["witnesses"] = serde_json::json!([w2s]);
    std::fs::write(&kj, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let out = pqaa(&["status", "--dir", ds, "--retire-replica", w1s]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("--retire-destroyed-replica"), "{err}");
    let out = pqaa(&["status", "--dir", ds, "--retire-destroyed-replica", w1s]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8(out.stdout).unwrap().contains("RetiredAsDestroyed"));
    assert!(pqaa(&["reserve", "--dir", ds]).status.success());
}
