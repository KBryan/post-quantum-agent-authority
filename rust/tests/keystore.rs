//! Key store behaviour on the real file system: state machine, equivocation, rollback
//! detection, A-MONO, thread and process concurrency.

use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, LeafState, Warning};
use pqaa_signer::lms::{hss_verify, LmsType, OtsType};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

fn d(i: u8) -> [u8; 32] {
    [i; 32]
}

struct Env {
    _tmp: tempfile::TempDir,
    primary: PathBuf,
    witness: PathBuf,
}

fn setup(lms: LmsType) -> (Env, KeyStore) {
    let tmp = tempfile::tempdir().unwrap();
    let primary = tmp.path().join("primary");
    let witness = tmp.path().join("witness");
    let mut o = KeygenOptions::new(lms, OtsType::W4);
    o.witnesses = vec![witness.clone()];
    let ks = KeyStore::create_dir(&primary, &o).unwrap();
    (Env { _tmp: tmp, primary, witness }, ks)
}

fn state_path(dir: &Path, ks: &KeyStore) -> PathBuf {
    dir.join(format!("state-{}.bin", hex::encode(ks.key_id())))
}

fn reopen(env: &Env) -> KeyStore {
    KeyStore::open_dir(&env.primary, &[]).unwrap()
}

#[test]
fn state_machine() {
    let (env, ks) = setup(LmsType::H5);
    let mode = std::fs::metadata(env.primary.join("seed.bin")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "seed file must be 0600");

    // bind/sign on a Free leaf fail.
    assert!(matches!(ks.bind(0, &d(1)), Err(Error::NotReserved { state: LeafState::Free, .. })));
    assert!(matches!(ks.sign(0, &d(1)), Err(Error::NotBound { .. })));
    let n = ks.reserve().unwrap();
    assert_eq!(n, 0);
    // sign before bind fails; bind is idempotent for the same digest only.
    assert!(matches!(ks.sign(n, &d(1)), Err(Error::NotBound { state: LeafState::Reserved, .. })));
    ks.bind(n, &d(1)).unwrap();
    ks.bind(n, &d(1)).unwrap();
    assert!(matches!(ks.bind(n, &d(2)), Err(Error::NotReserved { .. })));
    assert!(matches!(ks.sign(n, &d(2)), Err(Error::NotBound { .. })));
    let s1 = ks.sign(n, &d(1)).unwrap();
    assert_eq!(s1, ks.sign(n, &d(1)).unwrap(), "deterministic");
    assert_eq!(hss_verify(ks.public_key(), &d(1), &s1).unwrap().levels, vec![(0, 5)]);

    // State survives reopen; a reserved-but-unbound leaf stays reserved.
    let m = ks.reserve().unwrap();
    drop(ks);
    let ks = reopen(&env);
    assert!(ks.take_warnings().is_empty());
    assert_eq!(ks.leaf_state(n).unwrap(), LeafState::Bound(d(1)));
    assert_eq!(ks.leaf_state(m).unwrap(), LeafState::Reserved);
    assert_eq!(ks.sign(n, &d(1)).unwrap(), s1);
    // Spec §7.3 strict restart rule, on request: unbound reservations are burnt.
    let extra = ks.reserve().unwrap();
    assert_eq!(ks.burn_reserved().unwrap(), 2);
    assert_eq!(ks.leaf_state(m).unwrap(), LeafState::Burnt);
    assert!(matches!(ks.bind(extra, &d(4)), Err(Error::NotReserved { .. })));
    let m = ks.reserve().unwrap();
    assert_eq!(m, 3);

    // Chain sync burns reserved leaves at or below the nonce and skips ahead.
    assert_eq!(ks.sync_with_chain(4).unwrap(), 2); // leaf 3 (reserved) + leaf 4
    assert_eq!(ks.leaf_state(m).unwrap(), LeafState::Burnt);
    assert!(matches!(ks.bind(m, &d(3)), Err(Error::NotReserved { state: LeafState::Burnt, .. })));
    assert_eq!(ks.reserve().unwrap(), 5);
    assert_eq!(ks.sync_with_chain(2).unwrap(), 0, "sync never moves next backwards");
    assert_eq!(ks.status().unwrap().next, 6);
    assert!(matches!(ks.sign(32, &d(1)), Err(Error::LeafOutOfRange { .. })));

    // Keygen refuses to overwrite.
    let o = KeygenOptions::new(LmsType::H5, OtsType::W4);
    assert!(matches!(KeyStore::create_dir(&env.primary, &o), Err(Error::AlreadyExists(_))));
}

#[test]
fn equivocation_refuses_to_sign() {
    let (env, ks) = setup(LmsType::H5);
    let n = ks.reserve().unwrap();
    let (pp, wp) = (state_path(&env.primary, &ks), state_path(&env.witness, &ks));
    let snap = (std::fs::read(&pp).unwrap(), std::fs::read(&wp).unwrap());
    ks.bind(n, &d(1)).unwrap();
    let witness_bound_d1 = std::fs::read(&wp).unwrap();
    // Roll both replicas back (an A-MONO violation), bind to another digest, then
    // reinstate the witness copy that remembers the first binding.
    std::fs::write(&pp, &snap.0).unwrap();
    std::fs::write(&wp, &snap.1).unwrap();
    ks.bind(n, &d(2)).unwrap();
    std::fs::write(&wp, &witness_bound_d1).unwrap();

    match KeyStore::open_dir(&env.primary, &[]) {
        Err(Error::Equivocation { leaf, .. }) => assert_eq!(leaf, n),
        other => panic!("expected Equivocation, got {other:?}"),
    }
    // An already-open handle also refuses every operation, including sign.
    assert!(matches!(ks.sign(n, &d(1)), Err(Error::Equivocation { .. })));
    assert!(matches!(ks.sign(n, &d(2)), Err(Error::Equivocation { .. })));
    assert!(matches!(ks.reserve(), Err(Error::Equivocation { .. })));
}

#[test]
fn rollback_of_primary_is_detected_and_no_leaf_is_reused() {
    let (env, ks) = setup(LmsType::H5);
    for i in 0..2u8 {
        let n = ks.reserve().unwrap();
        ks.sign(n, &d(i)).unwrap_err();
        ks.bind_and_sign(n, &d(i)).unwrap();
    }
    let pp = state_path(&env.primary, &ks);
    let old_primary = std::fs::read(&pp).unwrap();
    let mut sigs = Vec::new();
    for i in 2..4u8 {
        let n = ks.reserve().unwrap();
        sigs.push((n, ks.bind_and_sign(n, &d(i)).unwrap()));
    }
    drop(ks);

    std::fs::write(&pp, old_primary).unwrap(); // operator restores an old backup
    let ks = reopen(&env);
    let w = ks.take_warnings();
    assert!(
        matches!(&w[..], [Warning::RollbackDetected { next: 4, replicas }]
            if replicas.iter().map(|r| r.1).collect::<Vec<_>>() == [Some(2), Some(4)]),
        "{w:?}"
    );
    // Continue from the maximum: no reuse, the lost bindings are restored from the witness.
    assert_eq!(ks.reserve().unwrap(), 4);
    for (n, sig) in &sigs {
        assert!(matches!(ks.bind(*n, &d(99)), Err(Error::NotReserved { .. })));
        assert_eq!(&ks.sign(*n, &d(*n as u8)).unwrap(), sig);
    }
    // The primary was repaired.
    let st = ks.replica_states().unwrap();
    assert!(st.iter().all(|(_, s)| s.as_ref().unwrap().next == 5));
    drop(ks);
    assert!(reopen(&env).take_warnings().is_empty());
}

#[test]
fn rollback_of_witness_is_detected_too() {
    let (env, ks) = setup(LmsType::H5);
    let wp = state_path(&env.witness, &ks);
    let n = ks.reserve().unwrap();
    std::fs::remove_file(&wp).unwrap(); // witness wiped
    ks.bind_and_sign(n, &d(1)).unwrap();
    assert!(matches!(&ks.take_warnings()[..], [Warning::RollbackDetected { .. }]));
    assert!(std::fs::read(&wp).is_ok(), "witness re-created");
}

/// Assumption A-MONO is necessary: if EVERY replica is restored from the same old
/// snapshot, the store cannot tell, and leaves are reused. Chain sync closes the gap only
/// for leaves already consumed on-chain.
#[test]
fn amono_all_replicas_rolled_back() {
    let (env, ks) = setup(LmsType::H5);
    let paths = [state_path(&env.primary, &ks), state_path(&env.witness, &ks)];
    for i in 0..2u8 {
        let n = ks.reserve().unwrap();
        ks.bind_and_sign(n, &d(i)).unwrap();
    }
    let snapshot: Vec<Vec<u8>> = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    // Leaf 2 is signed and consumed on-chain; leaf 3 is signed but never submitted.
    let n2 = ks.reserve().unwrap();
    ks.bind_and_sign(n2, &d(2)).unwrap();
    let n3 = ks.reserve().unwrap();
    ks.bind_and_sign(n3, &d(3)).unwrap();
    assert_eq!((n2, n3), (2, 3));
    drop(ks);
    let restore = || {
        for (p, s) in paths.iter().zip(&snapshot) {
            std::fs::write(p, s).unwrap();
        }
    };

    // (1) No sync: undetectable, leaf 2 is handed out again and bound to a new digest.
    restore();
    let ks = reopen(&env);
    assert!(ks.take_warnings().is_empty(), "a full rollback is invisible locally");
    let again = ks.reserve().unwrap();
    assert_eq!(again, 2);
    ks.bind(again, &d(0xEE)).unwrap(); // REUSE: leaf 2 now has signatures for two digests
    drop(ks);

    // (2) With chain sync (max used nonce on-chain = 2): leaf 2 is protected, but leaf 3,
    // signed locally and never consumed on-chain, is still reused.
    restore();
    let ks = reopen(&env);
    assert_eq!(ks.sync_with_chain(2).unwrap(), 1);
    assert!(matches!(ks.bind(2, &d(0xEE)), Err(Error::NotReserved { .. })));
    let again = ks.reserve().unwrap();
    assert_eq!(again, 3);
    ks.bind(again, &d(0xEE)).unwrap(); // REUSE of an unconsumed leaf: the remaining gap
}

#[test]
fn threads_reserve_unique_leaves() {
    let (_env, ks) = setup(LmsType::H10);
    let ks = Arc::new(ks);
    let threads = 8;
    let per = 25;
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let ks = ks.clone();
            std::thread::spawn(move || {
                (0..per)
                    .map(|i| {
                        let n = ks.reserve().unwrap();
                        if i % 5 == 0 {
                            ks.bind_and_sign(n, &d(t as u8)).unwrap();
                        }
                        n
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let all: Vec<u32> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let set: BTreeSet<u32> = all.iter().copied().collect();
    assert_eq!(set.len(), all.len(), "duplicate leaf handed out");
    assert_eq!(set, (0..(threads * per) as u32).collect());
}

/// Separate key-store handles in one process (separate lock descriptors) also exclude each
/// other.
#[test]
fn independent_handles_in_threads() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    let primary = env.primary.clone();
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let p = primary.clone();
            std::thread::spawn(move || {
                let ks = KeyStore::open_dir(&p, &[]).unwrap();
                (0..4).map(|_| ks.reserve().unwrap()).collect::<Vec<_>>()
            })
        })
        .collect();
    let all: Vec<u32> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let set: BTreeSet<u32> = all.iter().copied().collect();
    assert_eq!(set.len(), 24);
}

#[test]
fn processes_reserve_unique_leaves() {
    let (env, ks) = setup(LmsType::H10);
    drop(ks);
    let bin = env!("CARGO_BIN_EXE_pqaa");
    let n_proc = 12;
    let per = 3;
    let children: Vec<_> = (0..n_proc)
        .map(|_| {
            let script = format!(
                "for i in $(seq {per}); do {bin} reserve --dir '{}' || exit 1; done",
                env.primary.display()
            );
            Command::new("sh")
                .arg("-c")
                .arg(script)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut leaves = Vec::new();
    for c in children {
        let out = c.wait_with_output().unwrap();
        assert!(out.status.success());
        for line in String::from_utf8(out.stdout).unwrap().lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            leaves.push(v["leaf"].as_u64().unwrap() as u32);
        }
    }
    let set: BTreeSet<u32> = leaves.iter().copied().collect();
    assert_eq!(leaves.len(), n_proc * per);
    assert_eq!(set.len(), leaves.len(), "duplicate leaf across processes");
    assert_eq!(set, (0..(n_proc * per) as u32).collect());
    let ks = reopen(&env);
    assert_eq!(ks.status().unwrap().next, (n_proc * per) as u32);
    assert!(ks.take_warnings().is_empty());
}

#[test]
fn tree_cache_is_checked_and_rebuilt() {
    let (env, ks) = setup(LmsType::H5);
    let n = ks.reserve().unwrap();
    let sig = ks.bind_and_sign(n, &d(1)).unwrap();
    drop(ks);
    let tp = env.primary.join("tree.cache");
    let mut b = std::fs::read(&tp).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1; // corrupt the last leaf node
    std::fs::write(&tp, &b).unwrap();
    let ks = reopen(&env);
    assert!(matches!(&ks.take_warnings()[..], [Warning::TreeCacheRebuilt { .. }]));
    assert_eq!(ks.sign(n, &d(1)).unwrap(), sig);
    std::fs::remove_file(&tp).unwrap();
    drop(ks);
    let ks = reopen(&env);
    assert!(matches!(&ks.take_warnings()[..], [Warning::TreeCacheRebuilt { .. }]));
}

#[test]
fn configured_witness_must_be_reachable() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    std::fs::remove_dir_all(&env.witness).unwrap();
    assert!(matches!(KeyStore::open_dir(&env.primary, &[]), Err(Error::WitnessUnavailable { .. })));
}
