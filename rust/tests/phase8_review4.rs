//! Phase 8 fourth independent review: regression tests. A v2 state file (the primary restored
//! from a backup taken before the v3 upgrade) made `merge` return `primaries = None`, and the
//! open then recorded only the current primary, erasing every former primary recorded in the v3
//! files. Now the recorded primaries of every file are kept and written back. (The other
//! finding, a crash after the retirement tombstone, is `crash_during_retirement_keeps_the_
//! retired_evidence` in `tests/keystore_crash.rs`.)

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}
fn sp(dir: &Path, kid: &[u8; 32]) -> PathBuf {
    dir.join(format!("state-{}.bin", hex::encode(kid)))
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
fn canon(p: &Path) -> String {
    std::fs::canonicalize(p).unwrap().to_str().unwrap().to_string()
}

/// (magic, replicas, primaries) of a state file.
fn parse(b: &[u8]) -> (Vec<u8>, BTreeSet<String>, Option<BTreeSet<String>>) {
    let body = &b[..b.len() - 32];
    let mut off = 40;
    let u = |off: &mut usize| {
        let v = u32::from_be_bytes(body[*off..*off + 4].try_into().unwrap()) as usize;
        *off += 4;
        v
    };
    let _next = u(&mut off);
    let nres = u(&mut off);
    off += 4 * nres;
    let nb = u(&mut off);
    off += 36 * nb;
    let paths = |off: &mut usize| {
        let n = u(off);
        let mut s = BTreeSet::new();
        for _ in 0..n {
            let l = u(off);
            s.insert(String::from_utf8(body[*off..*off + l].to_vec()).unwrap());
            *off += l;
        }
        s
    };
    let reps = paths(&mut off);
    let prim = if [&b"PQAAST03"[..], b"PQAAST04", b"PQAAST05"].contains(&&body[..8]) {
        Some(paths(&mut off))
    } else {
        None
    };
    (body[..8].to_vec(), reps, prim)
}

/// The v2 encoding of a v3, v4 or v5 file (drops the primaries section, a v4 file's burnt set
/// and a v5 file's n0, which must be empty and unbound): what the pre-upgrade code wrote.
fn to_v2(b: &[u8]) -> Vec<u8> {
    let (magic, _, prim) = parse(b);
    let prim = prim.unwrap();
    let burnt = match magic.as_slice() {
        b"PQAAST05" => {
            assert_eq!(&b[b.len() - 37..b.len() - 32], &[0u8; 5], "burnt set or n0 not empty");
            5
        }
        b"PQAAST04" => {
            assert_eq!(&b[b.len() - 36..b.len() - 32], &[0u8; 4], "burnt set not empty");
            4
        }
        _ => 0,
    };
    let sec = 4 + prim.iter().map(|p| 4 + p.len()).sum::<usize>() + burnt;
    let mut v2 = b[..b.len() - 32 - sec].to_vec();
    v2[..8].copy_from_slice(b"PQAAST02");
    let sum: [u8; 32] = Sha256::digest(&v2).into();
    v2.extend_from_slice(&sum);
    v2
}

struct Setup {
    p: PathBuf,
    w: PathBuf,
    q: PathBuf,
    kid: [u8; 32],
    q_copy: Vec<u8>,
}

/// Steps 1-6. `pre_v3`: p is restored from its pre-v3 (v2) backup; otherwise from a v3 backup
/// of the same moment (the control).
fn setup(t: &Path, pre_v3: bool, crash_before_q: bool) -> Setup {
    let (p, w, q) = (t.join("p"), t.join("w"), t.join("q"));
    // 1. Key {p, w}. Backup of p's directory before the upgrade (v2) or after (v3).
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let kid = ks.key_id();
    drop(ks);
    let (pp, wp, qp) = (sp(&p, &kid), sp(&w, &kid), sp(&q, &kid));
    let b_v3 = std::fs::read(&pp).unwrap();
    let backup_p = if pre_v3 { to_v2(&b_v3) } else { b_v3 };
    // 2. Move the primary to q (a copy of p), retiring p (p gets a tombstone).
    copy_dir(&p, &q);
    let q_copy = std::fs::read(&qp).unwrap(); // q's state before its first open
    set_witnesses(&q, &[&w]);
    let ret = OpenOptions { retire_replicas: vec![p.clone()], ..Default::default() };
    drop(KeyStore::open_dir_with(&q, &[], &ret).unwrap());
    assert_eq!(&std::fs::read(&pp).unwrap()[..8], b"PQAARTRD");
    let (_, _, prim) = parse(&std::fs::read(&wp).unwrap());
    assert_eq!(prim.unwrap(), BTreeSet::from([canon(&p), canon(&q)]), "q recorded as primary");
    // 3. q (a primary, never a witness) is rolled back to its state before its first open.
    std::fs::write(&qp, &q_copy).unwrap();
    // 4. Move back to p: p (only ever a primary) loses its tombstone and is restored from
    //    its backup; key.json lists w and q.
    std::fs::write(&pp, &backup_p).unwrap();
    set_witnesses(&p, &[&w, &q]);
    // 5. Ordinary open of p. With crash_before_q, the process dies after writing p and w and
    //    before writing q (emulated: q's file is put back as it was before the open).
    let before_q = std::fs::read(&qp).unwrap();
    drop(KeyStore::open_dir(&p, &[]).unwrap());
    if crash_before_q {
        std::fs::write(&qp, &before_q).unwrap();
    }
    Setup { p, w, q, kid, q_copy }
}

/// In assumptions: restoring the former primary p from its pre-v3 backup and reusing it as the
/// primary used to make the next ordinary open rewrite every state file with primaries = {p}.
/// q, which the v3 files record as a primary, must stay recorded (spec §7.3: "State files
/// record every replica ever recorded as the primary").
#[test]
fn review4_pre_v3_primary_backup_keeps_recorded_primaries() {
    let t = tempfile::tempdir().unwrap();
    let s = setup(t.path(), true, false);
    for d in [&s.p, &s.w, &s.q] {
        let (magic, reps, prim) = parse(&std::fs::read(sp(d, &s.kid)).unwrap());
        assert_eq!(magic, b"PQAAST05");
        assert!(reps.contains(&canon(&s.q)));
        eprintln!("{}: primaries = {:?}", d.display(), prim);
        assert_eq!(prim.unwrap(), BTreeSet::from([canon(&s.p), canon(&s.q)]), "q forgotten");
    }
}

/// Steps 6-11 after `setup`; returns the result of the final repairing open.
fn finish(s: &Setup) -> Result<KeyStore, Error> {
    let (pp, wp, qp) = (sp(&s.p, &s.kid), sp(&s.w, &s.kid), sp(&s.q, &s.kid));
    // 6. Backup of p (the primary).
    let b_p1 = std::fs::read(&pp).unwrap();
    // 7. Retire q (reachable, so it gets a tombstone); sign leaf 0 for digest 1 with {p, w}.
    set_witnesses(&s.p, &[&s.w]);
    let ret = OpenOptions { retire_replicas: vec![s.q.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&s.p, &[], &ret).unwrap();
    assert_eq!(&std::fs::read(&qp).unwrap()[..8], b"PQAARTRD");
    let n = ks.reserve().unwrap();
    assert_eq!(n, 0);
    ks.bind_and_sign(0, &dg(1)).unwrap();
    drop(ks);
    // 8. p rolled back to its backup; w loses its state file.
    std::fs::write(&pp, &b_p1).unwrap();
    std::fs::remove_file(&wp).unwrap();
    // 9. q loses its tombstone and its directory is restored from the copy taken before it
    //    was ever opened (q never received a write as a witness: the only open that
    //    configured it as one crashed before writing it).
    std::fs::write(&qp, &s.q_copy).unwrap();
    // 10. Configure q again and repair w.
    set_witnesses(&s.p, &[&s.w, &s.q]);
    let rep = OpenOptions { repair_missing_replicas: vec![s.w.clone()], ..Default::default() };
    KeyStore::open_dir_with(&s.p, &[], &rep)
}

/// Outside assumptions (borderline: q is restored after being configured as a witness, though
/// it was never written as one). With the erasure and a crash at step 5, q, a directory that
/// was only ever a primary, used to vouch for the repair of w from the rolled-back primary, and
/// leaf 0 was signed for a second digest. q stays recorded as a primary: refused.
#[test]
fn review4_former_primary_stays_recorded_through_a_pre_v3_backup() {
    let t = tempfile::tempdir().unwrap();
    let s = setup(t.path(), true, true);
    let r = finish(&s);
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());
}

/// Control: the same sequence with p restored from a v3 backup. q stays recorded as a primary,
/// so the final repair is refused.
#[test]
fn review4_control_v3_backup_keeps_q_as_primary() {
    let t = tempfile::tempdir().unwrap();
    let s = setup(t.path(), false, true);
    let r = finish(&s);
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());
}
