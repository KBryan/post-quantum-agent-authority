//! Key store behaviour on the real file system: state machine, equivocation, rollback
//! detection, A-MONO, thread and process concurrency.

use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, LeafState, OpenOptions, Warning};
use pqaa_signer::lms::{self, hss_verify, LmsType, OtsType};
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

fn repair(dirs: &[&Path]) -> OpenOptions {
    OpenOptions {
        repair_missing_replicas: dirs.iter().map(|p| p.to_path_buf()).collect(),
        ..OpenOptions::default()
    }
}

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap()
}

/// Expects `ReplicaStateMissing` naming `want`; returns the `next` of each replica that
/// still has a state file.
fn expect_missing<T: std::fmt::Debug>(r: Result<T, Error>, want: &[&Path]) -> Vec<u32> {
    match r {
        Err(Error::ReplicaStateMissing { missing, present }) => {
            assert_eq!(missing, want.iter().map(|p| canon(p)).collect::<Vec<_>>());
            present.into_iter().map(|(_, n)| n).collect()
        }
        other => panic!("expected ReplicaStateMissing, got {other:?}"),
    }
}

/// Expects `NoSurvivingWitness` naming `lost`; returns the `next` of each replica present.
fn expect_no_witness<T: std::fmt::Debug>(r: Result<T, Error>, lost: &[&Path]) -> Vec<u32> {
    match r {
        Err(Error::NoSurvivingWitness { lost: l, present }) => {
            assert_eq!(l, lost.iter().map(|p| canon(p)).collect::<Vec<_>>());
            present.into_iter().map(|(_, n)| n).collect()
        }
        other => panic!("expected NoSurvivingWitness, got {other:?}"),
    }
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
    let r = ks.sync_with_chain(4, 1);
    assert!(
        matches!(r, Err(Error::SyncBurnsLeaves { max_used_nonce: 4, leaves: 2, stated: 1 })),
        "{r:?}"
    );
    assert_eq!(ks.leaf_state(m).unwrap(), LeafState::Reserved, "a refusal burns nothing");
    assert_eq!(ks.status().unwrap().next, 4);
    assert_eq!(ks.sync_with_chain(4, 2).unwrap(), 2); // leaf 3 (reserved) + leaf 4
    assert_eq!(ks.leaf_state(m).unwrap(), LeafState::Burnt);
    assert!(matches!(ks.bind(m, &d(3)), Err(Error::NotReserved { state: LeafState::Burnt, .. })));
    assert_eq!(ks.reserve().unwrap(), 5);
    assert_eq!(ks.sync_with_chain(2, 0).unwrap(), 0, "sync never moves next backwards");
    assert_eq!(ks.status().unwrap().next, 6);
    assert!(matches!(ks.sign(32, &d(1)), Err(Error::LeafOutOfRange { .. })));

    // Keygen refuses to overwrite.
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W4);
    o.witnesses = vec![env.witness.clone()];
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

/// A witness that loses its state file while only the primary keeps one is refused for good
/// (Phase 8 R2): on the open handle, on reopen, and with the repair option. Nothing local can
/// tell whether the primary was rolled back, so nothing is written.
#[test]
fn wiped_witness_next_to_the_primary_alone_is_refused_for_good() {
    let (env, ks) = setup(LmsType::H5);
    let (pp, wp) = (state_path(&env.primary, &ks), state_path(&env.witness, &ks));
    let n = ks.reserve().unwrap();
    std::fs::remove_file(&wp).unwrap(); // witness wiped
    let primary_before = std::fs::read(&pp).unwrap();

    expect_no_witness(ks.bind_and_sign(n, &d(1)), &[&env.witness]);
    expect_no_witness(ks.reserve(), &[&env.witness]);
    drop(ks);
    let present = expect_no_witness(KeyStore::open_dir(&env.primary, &[]), &[&env.witness]);
    assert_eq!(present, [1], "the error reports the primary's next");
    for r in [&env.witness, &env.primary] {
        expect_no_witness(
            KeyStore::open_dir_with(&env.primary, &[], &repair(&[r])),
            &[&env.witness],
        );
    }
    assert_eq!(std::fs::read(&pp).unwrap(), primary_before, "nothing written to the primary");
    assert!(!wp.exists(), "nothing written to the witness");
}

/// A primary whose state file is missing is refused until an open with the repair option
/// restores it from the witness. It continues from the witness's `next`, reusing no leaf. The
/// option lasts for that open only.
#[test]
fn missing_primary_state_is_refused_until_repaired() {
    let (env, ks) = setup(LmsType::H5);
    for i in 0..2u8 {
        let n = ks.reserve().unwrap();
        ks.bind_and_sign(n, &d(i)).unwrap();
    }
    drop(ks);
    let pp = state_path(&env.primary, &reopen(&env));
    std::fs::remove_file(&pp).unwrap();
    let present = expect_missing(KeyStore::open_dir(&env.primary, &[]), &[&env.primary]);
    assert_eq!(present, [2], "the error reports the witness's next");
    // Naming only the witness (which is not missing) does not repair the primary.
    expect_missing(
        KeyStore::open_dir_with(&env.primary, &[], &repair(&[&env.witness])),
        &[&env.primary],
    );
    let ks = KeyStore::open_dir_with(&env.primary, &[], &repair(&[&env.primary])).unwrap();
    let w = ks.take_warnings();
    assert!(
        matches!(&w[..], [Warning::RollbackDetected { next: 2, replicas }]
            if replicas.iter().map(|r| r.1).collect::<Vec<_>>() == [None, Some(2)]),
        "{w:?}"
    );
    assert_eq!(ks.reserve().unwrap(), 2);

    // The option does not outlive the open.
    std::fs::remove_file(&pp).unwrap();
    expect_missing(ks.reserve(), &[&env.primary]);
}

/// The case the refusal is for: the primary is restored from an old backup and the witness's
/// state file is gone. Continuing would start from the stale `next` and reuse leaves. Until
/// Phase 8 the repair option did exactly that; now it is refused too (R2).
#[test]
fn rolled_back_primary_with_wiped_witness_is_refused() {
    let (env, ks) = setup(LmsType::H5);
    let (pp, wp) = (state_path(&env.primary, &ks), state_path(&env.witness, &ks));
    let old_primary = std::fs::read(&pp).unwrap(); // backup taken at next = 0
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &d(1)).unwrap();
    drop(ks);

    std::fs::write(&pp, &old_primary).unwrap();
    std::fs::remove_file(&wp).unwrap();
    let present = expect_no_witness(KeyStore::open_dir(&env.primary, &[]), &[&env.witness]);
    assert_eq!(present, [0], "the stale next is visible, and not trusted");
    expect_no_witness(
        KeyStore::open_dir_with(&env.primary, &[], &repair(&[&env.witness])),
        &[&env.witness],
    );
    assert_eq!(std::fs::read(&pp).unwrap(), old_primary);
    assert!(!wp.exists());
}

/// Adding a witness and naming it for repair does not also repair a configured replica whose
/// state file is gone: a wiped primary stays refused until it is named too. Next to a
/// rolled-back primary with a wiped witness, adding a witness does not help either: the new
/// witness was never in the write set, so it is no evidence (R2).
#[test]
fn adding_a_witness_does_not_repair_a_wiped_one() {
    let (env, ks) = setup(LmsType::H5);
    let (pp, wp) = (state_path(&env.primary, &ks), state_path(&env.witness, &ks));
    let old_primary = std::fs::read(&pp).unwrap();
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &d(1)).unwrap();
    drop(ks);
    let w2 = env.primary.parent().unwrap().join("witness2");
    std::fs::create_dir(&w2).unwrap();
    let extra = [w2.clone()];
    let no_state_in_w2 = || {
        std::fs::read_dir(&w2)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_str().unwrap().starts_with("state-"))
    };

    let primary_now = std::fs::read(&pp).unwrap();
    std::fs::remove_file(&pp).unwrap();
    expect_missing(
        KeyStore::open_dir_with(&env.primary, &extra, &repair(&[&w2])),
        &[&env.primary, &w2],
    );
    assert!(!pp.exists() && no_state_in_w2(), "nothing written");

    std::fs::write(&pp, &old_primary).unwrap();
    std::fs::remove_file(&wp).unwrap();
    expect_no_witness(
        KeyStore::open_dir_with(&env.primary, &extra, &repair(&[&w2, &env.witness])),
        &[&env.witness],
    );
    assert!(!wp.exists(), "wiped witness not rewritten");
    assert!(no_state_in_w2(), "new witness not written");
    assert_ne!(primary_now, old_primary);
}

/// Naming a directory that is not a replica is an argument error, not a silent no-op.
#[test]
fn repair_of_a_non_replica_is_rejected() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    let other = env.primary.parent().unwrap().join("other");
    std::fs::create_dir(&other).unwrap();
    let r = KeyStore::open_dir_with(&env.primary, &[], &repair(&[&other]));
    assert!(matches!(r, Err(Error::InvalidArgument(_))), "{r:?}");
}

/// A witness restored from an old backup (state file present, stale `next`) is detected
/// and repaired without any option, and no leaf is reused.
#[test]
fn rollback_of_witness_is_detected() {
    let (env, ks) = setup(LmsType::H5);
    let wp = state_path(&env.witness, &ks);
    let old_witness = std::fs::read(&wp).unwrap(); // backup taken at next = 0
    for i in 0..2u8 {
        let n = ks.reserve().unwrap();
        ks.bind_and_sign(n, &d(i)).unwrap();
    }
    drop(ks);
    std::fs::write(&wp, old_witness).unwrap();
    let ks = reopen(&env);
    let w = ks.take_warnings();
    assert!(
        matches!(&w[..], [Warning::RollbackDetected { next: 2, replicas }]
            if replicas.iter().map(|r| r.1).collect::<Vec<_>>() == [Some(2), Some(0)]),
        "{w:?}"
    );
    assert_eq!(ks.reserve().unwrap(), 2);
    drop(ks);
    assert!(reopen(&env).take_warnings().is_empty(), "witness repaired");
}

/// Adding a witness with `extra_witnesses` needs the repair option once; afterwards it is
/// an ordinary replica.
#[test]
fn new_witness_needs_the_repair_option_once() {
    let (env, ks) = setup(LmsType::H5);
    ks.reserve().unwrap();
    drop(ks);
    let w2 = env.primary.parent().unwrap().join("witness2");
    std::fs::create_dir(&w2).unwrap();
    let extra = [w2.clone()];
    expect_missing(KeyStore::open_dir(&env.primary, &extra), &[&w2]);
    let ks = KeyStore::open_dir_with(&env.primary, &extra, &repair(&[&w2])).unwrap();
    assert!(state_path(&w2, &ks).exists());
    drop(ks);
    let ks = KeyStore::open_dir(&env.primary, &extra).unwrap();
    assert!(ks.take_warnings().is_empty());
    assert_eq!(ks.reserve().unwrap(), 1);
}

/// The CLI refuses a replica without a state file, names the flag, and repairs with it on
/// `status` only; the commands that hand out leaves or signatures do not take the flag. Here
/// the primary lost its state file and the witness kept its own. Once the witness loses its
/// state file next to the primary alone, the CLI refuses with or without the flag and does
/// not suggest it (R2).
#[test]
fn cli_refuses_missing_replica_without_the_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, wit) = (tmp.path().join("p"), tmp.path().join("w"));
    let pqaa =
        |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let (ds, ws) = (dir.to_str().unwrap(), wit.to_str().unwrap());
    assert!(pqaa(&["keygen", "--dir", ds, "--lms", "H5", "--witness", ws]).status.success());
    let wipe = |d: &Path| {
        for f in std::fs::read_dir(d).unwrap() {
            let p = f.unwrap().path();
            if p.file_name().unwrap().to_str().unwrap().starts_with("state-") {
                std::fs::remove_file(p).unwrap();
            }
        }
    };
    wipe(&dir);
    for cmd in ["status", "reserve"] {
        let out = pqaa(&[cmd, "--dir", ds]);
        assert_eq!(out.status.code(), Some(1), "{cmd}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("--repair-missing-replica"), "{cmd}: {err}");
    }
    for cmd in ["reserve", "pubkey"] {
        let out = pqaa(&[cmd, "--dir", ds, "--repair-missing-replica", ds]);
        assert_eq!(out.status.code(), Some(2), "{cmd} must not take the flag");
    }
    let out = pqaa(&["status", "--dir", ds, "--repair-missing-replica", ds]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["next"], 0);
    assert!(v["warnings"][0].as_str().unwrap().starts_with("RollbackDetected"), "{v}");
    let out = pqaa(&["reserve", "--dir", ds]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["leaf"], 0);
    assert!(v.get("warnings").is_none(), "{v}");

    wipe(&wit);
    for args in
        [vec!["status", "--dir", ds], vec!["status", "--dir", ds, "--repair-missing-replica", ws]]
    {
        let out = pqaa(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("no repair option overrides this"), "{args:?}: {err}");
        assert!(!err.contains("--repair-missing-replica"), "{args:?}: {err}");
    }
}

fn retire(dirs: &[&Path]) -> OpenOptions {
    OpenOptions {
        retire_replicas: dirs.iter().map(|p| p.to_path_buf()).collect(),
        ..OpenOptions::default()
    }
}

/// The `insecure_no_witness` opt-in, for tests whose subject is a store left with its primary
/// alone.
fn insecure(mut o: OpenOptions) -> OpenOptions {
    o.insecure_no_witness = true;
    o
}

/// Expects `ReplicaDropped` naming exactly `want`.
fn expect_dropped<T: std::fmt::Debug>(r: Result<T, Error>, want: &[&Path]) {
    match r {
        Err(Error::ReplicaDropped { dropped, .. }) => {
            assert_eq!(dropped, want.iter().map(|p| canon(p)).collect::<Vec<_>>())
        }
        other => panic!("expected ReplicaDropped, got {other:?}"),
    }
}

fn set_witnesses_in_key_json(primary: &Path, witnesses: &[&Path]) {
    let p = primary.join("key.json");
    let mut meta: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    meta["witnesses"] = witnesses.iter().map(|w| w.to_str().unwrap()).collect();
    std::fs::write(&p, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
}

/// The finding this guards against: a witness deleted from `key.json` next to a primary
/// restored from an old backup. Without the recorded replica set, the store would open on
/// the primary alone, see no disagreement, and hand leaf 0 out again.
#[test]
fn witness_dropped_from_key_json_is_refused() {
    let (env, ks) = setup(LmsType::H5);
    let pp = state_path(&env.primary, &ks);
    let old_primary = std::fs::read(&pp).unwrap(); // backup at next = 0
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &d(1)).unwrap();
    drop(ks);
    std::fs::write(&pp, &old_primary).unwrap();
    set_witnesses_in_key_json(&env.primary, &[]);

    // With no witness configured the open is refused outright; the opt-in does not get
    // past the recorded replica set either.
    assert!(matches!(KeyStore::open_dir(&env.primary, &[]), Err(Error::NoWitness)));
    let opt_in = insecure(OpenOptions::default());
    expect_dropped(KeyStore::open_dir_with(&env.primary, &[], &opt_in), &[&env.witness]);
    assert_eq!(std::fs::read(&pp).unwrap(), old_primary, "nothing written");

    // Put the witness back: the rollback is detected and leaf 0 is not reused.
    set_witnesses_in_key_json(&env.primary, &[&env.witness]);
    let ks = reopen(&env);
    assert!(matches!(&ks.take_warnings()[..], [Warning::RollbackDetected { next: 1, .. }]));
    assert_eq!(ks.reserve().unwrap(), 1);
}

/// A witness added with `--witness` (here `extra_witnesses`) stays required: leaving it off
/// a later open is refused until it is retired explicitly, once.
#[test]
fn added_witness_stays_required_until_retired() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    let w2 = env.primary.parent().unwrap().join("witness2");
    std::fs::create_dir(&w2).unwrap();
    drop(
        KeyStore::open_dir_with(&env.primary, std::slice::from_ref(&w2), &repair(&[&w2])).unwrap(),
    );

    expect_dropped(KeyStore::open_dir(&env.primary, &[]), &[&w2]);
    let ks = KeyStore::open_dir(&env.primary, std::slice::from_ref(&w2)).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0);
    drop(ks);

    let ks = KeyStore::open_dir_with(&env.primary, &[], &retire(&[&w2])).unwrap();
    assert!(ks.take_warnings().is_empty());
    let recorded = ks.replica_states().unwrap();
    for (_, s) in &recorded {
        assert_eq!(s.as_ref().unwrap().replicas, vec![canon(&env.primary), canon(&env.witness)]);
    }
    drop(ks);
    // Retired once; the next open needs no option.
    let ks = reopen(&env);
    assert_eq!(ks.reserve().unwrap(), 1);
}

/// Retiring the only witness, even one that no longer exists, would leave the primary alone,
/// and nothing local can show the primary was not rolled back (G2 through retire, Phase 8
/// review F1). It is refused with or without the opt-in, and nothing is written.
#[test]
fn retiring_the_only_witness_is_refused_even_with_the_opt_in() {
    let (env, ks) = setup(LmsType::H5);
    let pp = state_path(&env.primary, &ks);
    drop(ks);
    let canon_w = canon(&env.witness);
    std::fs::remove_dir_all(&env.witness).unwrap();
    set_witnesses_in_key_json(&env.primary, &[]);
    assert!(matches!(KeyStore::open_dir(&env.primary, &[]), Err(Error::NoWitness)));
    let r = KeyStore::open_dir_with(&env.primary, &[], &insecure(OpenOptions::default()));
    assert!(
        matches!(&r, Err(Error::ReplicaDropped { dropped, .. }) if *dropped == [canon_w.clone()]),
        "{r:?}"
    );
    let before = std::fs::read(&pp).unwrap();
    // G3 option A: the deleted witness cannot be marked, so the retire is refused first.
    let r = KeyStore::open_dir_with(&env.primary, &[], &insecure(retire(&[&canon_w])));
    assert!(
        matches!(&r, Err(Error::RetireUnreachable { replica }) if *replica == canon_w),
        "{r:?}"
    );
    assert_eq!(std::fs::read(&pp).unwrap(), before, "nothing written");
    // Its medium destroyed: an empty directory at its path. R2 still refuses the retire.
    std::fs::create_dir(&canon_w).unwrap();
    let r = KeyStore::open_dir_with(&env.primary, &[], &insecure(retire(&[&canon_w])));
    assert!(
        matches!(&r, Err(Error::NoSurvivingWitness { lost, .. }) if *lost == [canon_w.clone()]),
        "{r:?}"
    );
    assert_eq!(std::fs::read(&pp).unwrap(), before, "nothing written");
    assert_eq!(
        std::fs::read_dir(&canon_w)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_str().unwrap().starts_with("state-"))
            .count(),
        0,
        "no state file or tombstone written"
    );
}

/// A deleted witness is retired (matched by the path as given) when another recorded witness
/// survives. A retired witness that still exists is marked and refused if configured again
/// (Phase 8 R3a), even after a later backup of the primary is restored.
#[test]
fn a_witness_can_be_retired_while_another_survives() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    let w2 = env.primary.parent().unwrap().join("witness2");
    std::fs::create_dir(&w2).unwrap();
    drop(
        KeyStore::open_dir_with(&env.primary, std::slice::from_ref(&w2), &repair(&[&w2])).unwrap(),
    );
    set_witnesses_in_key_json(&env.primary, &[&w2]);
    let ks = KeyStore::open_dir_with(&env.primary, &[], &retire(&[&env.witness])).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0);
    drop(ks);
    let wp = std::fs::read_dir(&env.witness)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("state-"))
        .unwrap();
    assert_eq!(&std::fs::read(wp).unwrap()[..8], b"PQAARTRD", "the retired witness is marked");
    let r = KeyStore::open_dir(&env.primary, std::slice::from_ref(&env.witness));
    assert!(matches!(r, Err(Error::ReplicaRetired { .. })), "{r:?}");

    // A deleted witness cannot be marked, so its retire is refused (G3 option A). Its medium
    // destroyed, an empty directory at its recorded path is not the replica, so a plain retire
    // is refused (R2); retired as destroyed, it is marked, with a warning.
    let w3 = env.primary.parent().unwrap().join("witness3");
    std::fs::create_dir(&w3).unwrap();
    drop(
        KeyStore::open_dir_with(&env.primary, std::slice::from_ref(&w3), &repair(&[&w3])).unwrap(),
    );
    let canon_w2 = canon(&w2);
    std::fs::remove_dir_all(&w2).unwrap();
    set_witnesses_in_key_json(&env.primary, &[&w3]);
    let r = KeyStore::open_dir_with(&env.primary, &[], &retire(&[&canon_w2]));
    assert!(
        matches!(&r, Err(Error::RetireUnreachable { replica }) if *replica == canon_w2),
        "{r:?}"
    );
    std::fs::create_dir(&canon_w2).unwrap();
    let r = KeyStore::open_dir_with(&env.primary, &[], &retire(&[&canon_w2]));
    assert!(
        matches!(&r, Err(Error::RetireNoEvidence { replica }) if *replica == canon_w2),
        "{r:?}"
    );
    let destroyed =
        OpenOptions { retire_destroyed_replicas: vec![canon_w2.clone()], ..OpenOptions::default() };
    let ks = KeyStore::open_dir_with(&env.primary, &[], &destroyed).unwrap();
    assert!(
        matches!(&ks.take_warnings()[..], [Warning::RetiredAsDestroyed { replicas }] if *replicas == [canon_w2.clone()]),
        "warned"
    );
    assert_eq!(ks.reserve().unwrap(), 1);
    let marked = std::fs::read_dir(&canon_w2)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with("state-"))
        .collect::<Vec<_>>();
    assert_eq!(marked.len(), 1);
    assert_eq!(
        &std::fs::read(&marked[0]).unwrap()[..8],
        b"PQAARTRD",
        "the recreated directory is marked"
    );
}

/// Retiring is only for a recorded replica that is no longer configured.
#[test]
fn retire_must_name_a_recorded_unconfigured_replica() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    let other = env.primary.parent().unwrap().join("other");
    std::fs::create_dir(&other).unwrap();
    for (dir, why) in
        [(&env.witness, "configured"), (&env.primary, "primary"), (&other, "unrecorded")]
    {
        let r = KeyStore::open_dir_with(&env.primary, &[], &retire(&[dir]));
        assert!(matches!(r, Err(Error::InvalidArgument(_))), "{why}: {r:?}");
    }
}

/// A copy of the key directory is a second store for the same seed, which can sign a leaf
/// twice (spec 7.4). Its state files record the original primary, so it refuses to open.
#[test]
fn copied_key_directory_is_refused() {
    let (env, ks) = setup(LmsType::H5);
    ks.reserve().unwrap();
    drop(ks);
    let copy = env.primary.parent().unwrap().join("copy");
    std::fs::create_dir(&copy).unwrap();
    for e in std::fs::read_dir(&env.primary).unwrap() {
        let p = e.unwrap().path();
        std::fs::copy(&p, copy.join(p.file_name().unwrap())).unwrap();
    }
    expect_dropped(KeyStore::open_dir(&copy, &[]), &[&env.primary]);
}

/// State files written before the replica set was recorded (v1) still open, without a
/// warning, and are rewritten as v5 (replica set, recorded primaries, the G1 burnt set and the
/// G4 n0).
#[test]
fn v1_state_files_are_upgraded() {
    use sha2::{Digest, Sha256};
    let (env, ks) = setup(LmsType::H5);
    let n = ks.reserve().unwrap();
    ks.bind_and_sign(n, &d(1)).unwrap();
    let paths = [state_path(&env.primary, &ks), state_path(&env.witness, &ks)];
    drop(ks);
    // The replica section, the primaries section (the primary only), the empty burnt set (v4)
    // and the unbound n0 (v5, one byte).
    let section: usize = 1
        + 4
        + 4
        + [&env.primary, &env.witness]
            .iter()
            .map(|p| 4 + canon(p).to_str().unwrap().len())
            .sum::<usize>()
        + 4
        + 4
        + canon(&env.primary).to_str().unwrap().len();
    // And the two identity records (v6): path, count and one inode each.
    let ids = [&env.primary, &env.witness].map(|p| 4 + canon(p).to_str().unwrap().len() + 4 + 8);
    let section = section + 4 + ids.iter().sum::<usize>();
    for p in &paths {
        let b = std::fs::read(p).unwrap();
        assert_eq!(&b[..8], b"PQAAST06");
        let mut v1 = b[..b.len() - 32 - section].to_vec();
        v1[..8].copy_from_slice(b"PQAAST01");
        let sum: [u8; 32] = Sha256::digest(&v1).into();
        v1.extend_from_slice(&sum);
        std::fs::write(p, v1).unwrap();
    }
    let ks = reopen(&env);
    assert!(ks.take_warnings().is_empty());
    for p in &paths {
        assert_eq!(&std::fs::read(p).unwrap()[..8], b"PQAAST06", "{}", p.display());
    }
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Bound(d(1)));
    assert_eq!(ks.reserve().unwrap(), 1);
}

/// The CLI names the retire flag, takes it on `status` only, and retires with it while another
/// witness survives. Retiring the only witness is refused, even with `--insecure-no-witness`.
#[test]
fn cli_retires_a_dropped_replica() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, w1, w2) = (tmp.path().join("p"), tmp.path().join("w1"), tmp.path().join("w2"));
    let pqaa =
        |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let (ds, w1s, w2s) = (dir.to_str().unwrap(), w1.to_str().unwrap(), w2.to_str().unwrap());
    let kg = ["keygen", "--dir", ds, "--lms", "H5", "--witness", w1s, "--witness", w2s];
    assert!(pqaa(&kg).status.success());
    set_witnesses_in_key_json(&dir, &[&w2]);
    let out = pqaa(&["reserve", "--dir", ds]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("--retire-replica"), "{err}");
    assert_eq!(pqaa(&["reserve", "--dir", ds, "--retire-replica", w1s]).status.code(), Some(2));
    assert!(pqaa(&["status", "--dir", ds, "--retire-replica", w1s]).status.success());
    assert!(pqaa(&["reserve", "--dir", ds]).status.success());
    let out = pqaa(&["reserve", "--dir", ds, "--witness", w1s]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stderr).unwrap().contains("was retired"));

    // Now the last witness: refused, with or without the opt-in.
    set_witnesses_in_key_json(&dir, &[]);
    for extra in [&[][..], &["--insecure-no-witness"][..]] {
        let mut args = vec!["status", "--dir", ds, "--retire-replica", w2s];
        args.extend_from_slice(extra);
        let out = pqaa(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
    }
    let out = pqaa(&["status", "--dir", ds, "--retire-replica", w2s, "--insecure-no-witness"]);
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("no repair option overrides this"), "{err}");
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
    // The refusal is a sign of the rollback: this store never used a leaf the chain has.
    assert!(matches!(ks.sync_with_chain(2, 0), Err(Error::SyncBurnsLeaves { leaves: 1, .. })));
    assert_eq!(ks.sync_with_chain(2, 1).unwrap(), 1);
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

/// The `KSS_AMONO_Adopt` trace (Phase 3, `tla/README.md` §10) on the real file system. A
/// reservation whose binding reached the primary only, a primary restored to an earlier
/// backup, and another client's digest bound to the same reserved leaf used to drive the
/// store into permanent Equivocation once the primary's later backup came back. A leaf the
/// replicas disagree on is now burnt, so the second digest is never bound.
#[test]
fn ambiguous_reservation_is_burnt_after_a_rollback() {
    let (env, ks) = setup(LmsType::H5);
    let (pp, wp) = (state_path(&env.primary, &ks), state_path(&env.witness, &ks));
    let genesis = std::fs::read(&pp).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0);
    // The bind of leaf 0 to d(1) reaches the primary, and the process dies before the
    // witness write: the witness keeps its state from before the bind.
    let witness_before_bind = std::fs::read(&wp).unwrap();
    ks.bind(0, &d(1)).unwrap();
    drop(ks);
    std::fs::write(&wp, witness_before_bind).unwrap();
    let backup_with_binding = std::fs::read(&pp).unwrap(); // operator backs up the primary

    // The primary is restored to genesis. The witness is never rolled back (A-MONO).
    std::fs::write(&pp, &genesis).unwrap();
    let ks = reopen(&env);
    assert!(matches!(&ks.take_warnings()[..], [Warning::RollbackDetected { next: 1, .. }]));
    // Leaf 0 is reserved on the witness, free on the primary: ambiguous, so burnt.
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Burnt);
    assert!(matches!(
        ks.bind(0, &d(2)),
        Err(Error::NotReserved { leaf: 0, state: LeafState::Burnt })
    ));
    let n = ks.reserve().unwrap();
    assert_eq!(n, 1);
    ks.bind_and_sign(n, &d(2)).unwrap();
    drop(ks);

    // The backup comes back. Only d(1) was ever bound to leaf 0: no Equivocation.
    std::fs::write(&pp, &backup_with_binding).unwrap();
    let ks = reopen(&env);
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Bound(d(1)));
    assert_eq!(ks.leaf_state(1).unwrap(), LeafState::Bound(d(2)));
    assert!(matches!(ks.bind(0, &d(2)), Err(Error::NotReserved { .. })));
}

/// A crash between the replica writes of `reserve` leaves the new leaf on some replicas
/// only. `reserve` never returned it, so burning it costs one leaf and nothing else.
#[test]
fn half_written_reservation_is_burnt() {
    let (env, ks) = setup(LmsType::H5);
    let wp = state_path(&env.witness, &ks);
    let witness_before = std::fs::read(&wp).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0);
    drop(ks);
    std::fs::write(&wp, witness_before).unwrap(); // the witness write was lost
    let ks = reopen(&env);
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Burnt);
    assert_eq!(ks.reserve().unwrap(), 1);
}

/// Every file in `dirs` except `key.json` (which the caller edits), with its contents and
/// modification time.
fn snapshot(dirs: &[&Path]) -> Vec<(PathBuf, Vec<u8>, std::time::SystemTime)> {
    let mut v = Vec::new();
    for d in dirs {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::metadata(&p).unwrap();
            if m.is_file() && p.file_name().unwrap() != "key.json" {
                v.push((p.clone(), std::fs::read(&p).unwrap(), m.modified().unwrap()));
            }
        }
    }
    v.sort();
    v
}

fn edit_key_json(primary: &Path, f: impl FnOnce(&mut serde_json::Value)) {
    let p = primary.join("key.json");
    let mut meta: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    f(&mut meta);
    std::fs::write(&p, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
}

/// AP2 condition 5: keygen records the signing context, and open refuses a version or
/// context it does not support, before anything is read into the store or written.
#[test]
fn signing_context_is_recorded_and_checked() {
    let (env, ks) = setup(LmsType::H5);
    let n = ks.reserve().unwrap();
    let sig = ks.bind_and_sign(n, &d(1)).unwrap();
    drop(ks);
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(env.primary.join("key.json")).unwrap()).unwrap();
    assert_eq!(meta["version"], 2);
    let ka = meta["context"]["knownAnswer"].as_str().unwrap().to_string();
    assert_eq!(
        meta["context"],
        serde_json::json!({
            "keyDerivation": "rfc8554-appendix-a",
            "randomiser": "pqaa-seed-fffd-v1",
            "encoding": "rfc8554-hss-l1",
            "message": "digest32-raw",
            "knownAnswer": ka,
        })
    );
    assert_eq!(
        ka,
        format!(
            "0x{}",
            hex::encode(lms::PrivateKey::context_known_answer(LmsType::H5, OtsType::W4))
        )
    );
    // The known answer depends on the types (another W gives other chains).
    assert_ne!(
        lms::PrivateKey::context_known_answer(LmsType::H5, OtsType::W4),
        lms::PrivateKey::context_known_answer(LmsType::H5, OtsType::W8)
    );
    drop(reopen(&env));
    let files_before = snapshot(&[&env.primary, &env.witness]);

    type Edit = fn(&mut serde_json::Value);
    let unsupported: [(&str, Edit); 7] = [
        ("version 1, no context", |m| {
            m["version"] = 1.into();
            m.as_object_mut().unwrap().remove("context");
        }),
        ("version 1 with a context", |m| m["version"] = 1.into()),
        ("version 3", |m| m["version"] = 3.into()),
        ("no version", |m| {
            m.as_object_mut().unwrap().remove("version");
        }),
        ("another randomiser", |m| m["context"]["randomiser"] = "fresh-random".into()),
        ("another message mapping", |m| m["context"]["message"] = "sha256-of-digest".into()),
        ("another known answer", |m| {
            m["context"]["knownAnswer"] = format!("0x{}", "00".repeat(32)).into()
        }),
    ];
    let corrupt: [(&str, Edit); 3] = [
        ("version 2, no context", |m| {
            m.as_object_mut().unwrap().remove("context");
        }),
        ("a context field missing", |m| {
            m["context"].as_object_mut().unwrap().remove("encoding");
        }),
        ("an unknown context field", |m| m["context"]["wotsW"] = 4.into()),
    ];
    let original = std::fs::read(env.primary.join("key.json")).unwrap();
    for (what, edit) in unsupported {
        edit_key_json(&env.primary, edit);
        let r = KeyStore::open_dir(&env.primary, &[]);
        assert!(matches!(r, Err(Error::UnsupportedContext(_))), "{what}: {r:?}");
        std::fs::write(env.primary.join("key.json"), &original).unwrap();
    }
    for (what, edit) in corrupt {
        edit_key_json(&env.primary, edit);
        let r = KeyStore::open_dir(&env.primary, &[]);
        assert!(matches!(r, Err(Error::Corrupt { .. })), "{what}: {r:?}");
        std::fs::write(env.primary.join("key.json"), &original).unwrap();
    }
    // The refused opens wrote nothing in either replica (key.json was restored by the test),
    // and the restored file opens and signs the same bytes.
    assert_eq!(snapshot(&[&env.primary, &env.witness]), files_before);
    let ks = reopen(&env);
    assert_eq!(ks.sign(n, &d(1)).unwrap(), sig);
}

#[test]
fn cli_refuses_an_unsupported_context() {
    let (env, ks) = setup(LmsType::H5);
    drop(ks);
    edit_key_json(&env.primary, |m| m["context"]["encoding"] = "other".into());
    let out = Command::new(env!("CARGO_BIN_EXE_pqaa"))
        .args(["status", "--dir", env.primary.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unsupported signing context"), "{err}");
}

/// A seed file that does not belong to the key (same types and `I`, another SEED) next to a
/// valid tree cache: open accepts it (the cache matches the public key), but `sign` checks the
/// leaf against the tree before generating anything, and refuses.
#[test]
fn foreign_seed_is_refused_before_signing() {
    let (env, ks) = setup(LmsType::H5);
    let n = ks.reserve().unwrap();
    drop(ks);
    let seed = env.primary.join("seed.bin");
    let mut b = std::fs::read(&seed).unwrap();
    let last = b.len() - 1; // the last byte of SEED
    b[last] ^= 1;
    std::fs::write(&seed, b).unwrap();
    let ks = reopen(&env);
    let r = ks.bind_and_sign(n, &d(1));
    assert!(matches!(r, Err(Error::KeyMismatch(_))), "{r:?}");
}

/// The residual case of the merge rule (`docs/threat-model.md` §5): the primary is restored to a
/// backup taken after the reservation, where the leaf is `Reserved` like on the witness. No
/// replica disagrees, so the leaf stays reservable, another digest is bound to it, and the
/// later backup with the first binding brings Equivocation: fail closed, nothing signed for
/// the first digest. This pins the documented behaviour; it is not a desired one.
#[test]
fn rollback_to_an_agreeing_backup_still_equivocates() {
    let (env, ks) = setup(LmsType::H5);
    let (pp, wp) = (state_path(&env.primary, &ks), state_path(&env.witness, &ks));
    assert_eq!(ks.reserve().unwrap(), 0);
    let after_reserve = std::fs::read(&pp).unwrap(); // backup 1
    let witness_before_bind = std::fs::read(&wp).unwrap();
    ks.bind(0, &d(1)).unwrap();
    drop(ks);
    std::fs::write(&wp, witness_before_bind).unwrap(); // the witness write was lost
    let with_binding = std::fs::read(&pp).unwrap(); // backup 2
    std::fs::write(&pp, &after_reserve).unwrap();
    let ks = reopen(&env);
    assert!(ks.take_warnings().is_empty(), "the rollback is not visible");
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Reserved);
    ks.bind_and_sign(0, &d(2)).unwrap();
    drop(ks);
    std::fs::write(&pp, &with_binding).unwrap();
    let r = KeyStore::open_dir(&env.primary, &[]);
    assert!(matches!(r, Err(Error::Equivocation { leaf: 0, .. })), "{r:?}");
}
