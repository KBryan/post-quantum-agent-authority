//! Crash injection (spec §7.2/§7.3): a scripted workload runs on the crash-simulating
//! file system and is interrupted at EVERY mutating file operation, under several models
//! of what survives power loss, optionally followed by a second crash during recovery.
//! After every crash the store is reopened and we check:
//!
//! * `next` never falls below any value that was acknowledged to the caller, and every
//!   acknowledged leaf is below the recovered `next` (AP1);
//! * every acknowledged binding and every released signature survives unchanged
//!   (re-signing returns identical bytes; binding the leaf to another digest fails);
//! * `reserve` never hands out a leaf twice, across all crashes;
//! * no leaf is ever released with two different digests (P1).

use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, LeafState, OpenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use pqaa_signer::vfs::{CrashPolicy, SimFs, Vfs};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn d(i: u8) -> [u8; 32] {
    [i.wrapping_mul(17).wrapping_add(1); 32]
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Reserve(usize),
    ReserveRotation(usize),
    Bind(usize, u8),
    Sign(usize, u8),
    BindSign(usize, u8),
    Sync(u32),
}

use Step::*;

const SCRIPT: &[Step] = &[
    Reserve(0),
    Bind(0, 0),
    Sign(0, 0),
    Reserve(1),
    Reserve(2),
    Bind(2, 2),
    Sign(2, 2),
    Bind(1, 1),
    Sign(1, 1),
    Reserve(3), // left dangling (reserved, never bound)
    Sync(5),    // chain says nonces up to 5 are used: burns 3..=5
    Reserve(4),
    BindSign(4, 4),
    Reserve(5),
    BindSign(5, 5),
    Sign(4, 4), // idempotent retry
    ReserveRotation(6),
    BindSign(6, 6),
];

/// Everything the "client" has been told so far, across crashes.
#[derive(Default, Debug)]
struct Model {
    slots: BTreeMap<usize, u32>,
    handed: Vec<u32>,
    acked_next: u32,
    acked_bound: BTreeMap<u32, [u8; 32]>,
    emitted: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
}

impl Model {
    fn handed_out(&mut self, slot: usize, n: u32) {
        assert!(!self.handed.contains(&n), "leaf {n} handed out twice");
        self.handed.push(n);
        self.slots.insert(slot, n);
        self.acked_next = self.acked_next.max(n + 1);
    }
    fn released(&mut self, n: u32, dg: [u8; 32], sig: Vec<u8>) {
        if let Some((d0, s0)) = self.emitted.get(&n) {
            assert_eq!(d0, &dg, "P1 violated: leaf {n} released for two digests");
            assert_eq!(s0, &sig, "re-sign of leaf {n} not identical");
        }
        self.emitted.insert(n, (dg, sig));
        self.acked_bound.insert(n, dg);
    }
}

const PRIMARY: &str = "/disk0/key";
const W1: &str = "/disk1/witness";
const W2: &str = "/disk2/witness";

fn fresh() -> SimFs {
    let fs = Arc::new(SimFs::new());
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![PathBuf::from(W1), PathBuf::from(W2)];
    o.seed = Some(([1; 32], [2; 16]));
    o.reserved_tail = 1;
    KeyStore::create(fs.clone(), Path::new(PRIMARY), &o).unwrap();
    SimFs::clone(&fs)
}

fn open(fs: &Arc<SimFs>) -> Result<KeyStore, Error> {
    KeyStore::open(fs.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &[])
}

/// Spec §7.2: whatever was acknowledged is in EVERY replica, because A-MONO allows any
/// single replica to be the only one that survives.
fn assert_every_replica_has(ks: &KeyStore, next_at_least: u32, binding: Option<(u32, [u8; 32])>) {
    for (p, st) in ks.replica_states().unwrap() {
        let st = st.unwrap_or_else(|| panic!("{} has no state", p.display()));
        assert!(st.next >= next_at_least, "{}: next {} < {next_at_least}", p.display(), st.next);
        if let Some((n, dg)) = binding {
            assert_eq!(st.bound.get(&n), Some(&dg), "{}: binding of leaf {n} missing", p.display());
        }
    }
}

/// Runs one step; `Ok(false)` if the simulated machine crashed.
fn run_step(ks: &KeyStore, fs: &SimFs, m: &mut Model, step: Step) -> bool {
    let crashed = |e: &Error| {
        assert!(fs.has_crashed(), "unexpected error without a crash at {step:?}: {e}");
        false
    };
    match step {
        Reserve(s) | ReserveRotation(s) => {
            let r =
                if matches!(step, Reserve(_)) { ks.reserve() } else { ks.reserve_for_rotation() };
            match r {
                Ok(n) => {
                    assert_every_replica_has(ks, n + 1, None);
                    m.handed_out(s, n);
                    true
                }
                Err(e) => crashed(&e),
            }
        }
        Bind(s, i) => match ks.bind(m.slots[&s], &d(i)) {
            Ok(()) => {
                assert_every_replica_has(ks, 0, Some((m.slots[&s], d(i))));
                m.acked_bound.insert(m.slots[&s], d(i));
                true
            }
            Err(e) => crashed(&e),
        },
        Sign(s, i) => match ks.sign(m.slots[&s], &d(i)) {
            Ok(sig) => {
                assert_every_replica_has(ks, 0, Some((m.slots[&s], d(i))));
                m.released(m.slots[&s], d(i), sig);
                true
            }
            Err(e) => crashed(&e),
        },
        BindSign(s, i) => match ks.bind_and_sign(m.slots[&s], &d(i)) {
            Ok(sig) => {
                assert_every_replica_has(ks, 0, Some((m.slots[&s], d(i))));
                m.released(m.slots[&s], d(i), sig);
                true
            }
            Err(e) => crashed(&e),
        },
        Sync(n) => match ks.sync_with_chain(n, 0).or_else(|e| match e {
            Error::SyncBurnsLeaves { leaves, .. } => ks.sync_with_chain(n, leaves),
            e => Err(e),
        }) {
            Ok(_) => {
                assert_every_replica_has(ks, n + 1, None);
                m.acked_next = m.acked_next.max(n + 1);
                true
            }
            Err(e) => crashed(&e),
        },
    }
}

/// Invariants after a crash + successful reopen.
fn check(ks: &KeyStore, m: &Model) {
    let st = ks.status().unwrap();
    assert!(st.next >= m.acked_next, "next decreased: {} < acked {}", st.next, m.acked_next);
    // AP1 (docs/authority-properties.md §2), stated per leaf: every leaf acknowledged before
    // the crash is consumed in the recovered state, below `next` and never free again.
    for &n in &m.handed {
        assert!(n < st.next, "AP1: acknowledged leaf {n} not below recovered next {}", st.next);
        assert_ne!(ks.leaf_state(n).unwrap(), LeafState::Free, "AP1: leaf {n} free again");
    }
    for (&n, dg) in &m.acked_bound {
        assert_eq!(ks.leaf_state(n).unwrap(), LeafState::Bound(*dg), "binding of leaf {n} lost");
    }
    for (&n, (dg, sig)) in &m.emitted {
        assert_eq!(&ks.sign(n, dg).unwrap(), sig, "re-sign of leaf {n} differs");
        let other = [dg[0] ^ 0xFF; 32];
        assert!(
            matches!(ks.bind(n, &other), Err(Error::NotReserved { .. })),
            "leaf {n} could be re-bound"
        );
        assert!(ks.sign(n, &other).is_err());
    }
}

/// Runs the script with crashes at absolute op counts `faults` (in order). Each crash is
/// followed by `policy`, a reopen (which itself may hit the next fault) and `check`.
fn run(base: &SimFs, faults: &[u64], policy: CrashPolicy) -> Model {
    let fs = Arc::new(base.clone());
    let mut faults = faults.iter().copied();
    fs.fail_at(faults.next());
    let mut m = Model::default();
    let mut ks = open(&fs).expect("initial open");
    let mut pc = 0;
    while pc < SCRIPT.len() {
        let step = SCRIPT[pc];
        // A slot whose reservation never got acknowledged is re-reserved on retry.
        let step = match step {
            Bind(s, _) | Sign(s, _) | BindSign(s, _) if !m.slots.contains_key(&s) => Reserve(s),
            other => other,
        };
        if run_step(&ks, &fs, &mut m, step) {
            if !matches!((step, SCRIPT[pc]), (Reserve(_), Bind(..) | Sign(..) | BindSign(..))) {
                pc += 1;
            }
            continue;
        }
        // Crash: reboot and reopen. If another fault is scheduled it stays armed through
        // recovery and the retried steps; invariants are checked once no fault is pending.
        loop {
            fs.crash(policy);
            let next_fault = faults.next();
            fs.fail_at(next_fault.map(|k| fs.ops() + k));
            match open(&fs) {
                Ok(new) => {
                    ks = new;
                    if next_fault.is_none() {
                        check(&ks, &m);
                    }
                    break;
                }
                Err(e) => assert!(fs.has_crashed(), "reopen failed without a crash: {e}"),
            }
        }
    }
    fs.fail_at(None);
    check(&ks, &m);
    m
}

fn total_ops(base: &SimFs) -> u64 {
    let fs = Arc::new(base.clone());
    let start = fs.ops();
    let ks = open(&fs).unwrap();
    let mut m = Model::default();
    for &s in SCRIPT {
        assert!(run_step(&ks, &fs, &mut m, s));
    }
    fs.ops() - start
}

const POLICIES: [CrashPolicy; 6] = [
    CrashPolicy::LoseUnsynced,
    CrashPolicy::KeepAll,
    CrashPolicy::Mixed(1),
    CrashPolicy::Mixed(2),
    CrashPolicy::Mixed(3),
    CrashPolicy::Mixed(0xDEAD_BEEF),
];

#[test]
fn crash_at_every_fault_point() {
    let base = fresh();
    let k_total = total_ops(&base);
    assert!(k_total > 50, "script too small: {k_total} ops");
    let start = base.ops();
    let mut runs = 0;
    for k in 1..=k_total {
        for p in POLICIES {
            let m = run(&base, &[start + k], p);
            assert_eq!(m.emitted.len(), 6, "fault {k} {p:?}: script did not finish");
            runs += 1;
        }
    }
    eprintln!("single-fault runs: {runs} ({k_total} fault points x {} policies)", POLICIES.len());
}

/// A second crash at each of the first operations after the first reboot (i.e. during
/// recovery and repair of the replicas).
#[test]
fn crash_during_recovery() {
    let base = fresh();
    let k_total = total_ops(&base);
    let start = base.ops();
    let mut runs = 0;
    for k in 1..=k_total {
        for k2 in 1..=14 {
            for p in [CrashPolicy::LoseUnsynced, CrashPolicy::Mixed(k * 31 + k2)] {
                run(&base, &[start + k, k2], p);
                runs += 1;
            }
        }
    }
    eprintln!("double-fault runs: {runs}");
}

/// The rotation reserve survives crashes too: normal reservations stop one short of the
/// end, and only `reserve_for_rotation` gets the last leaf.
#[test]
fn exhaustion_reserve() {
    let fs = Arc::new(fresh());
    let ks = open(&fs).unwrap();
    let mut got = Vec::new();
    loop {
        match ks.reserve() {
            Ok(n) => got.push(n),
            Err(Error::Exhausted { next, limit, capacity }) => {
                assert_eq!((next, limit, capacity), (31, 31, 32));
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(got, (0..31).collect::<Vec<_>>());
    fs.crash(CrashPolicy::LoseUnsynced);
    let ks = open(&fs).unwrap();
    assert!(matches!(ks.reserve(), Err(Error::Exhausted { .. })));
    assert_eq!(ks.reserve_for_rotation().unwrap(), 31);
    assert!(matches!(ks.reserve_for_rotation(), Err(Error::Exhausted { .. })));
}

/// Repair of a missing replica (Phase 8 R2), interrupted at every fault point of the
/// repairing open under every power-loss model. The script runs to the end; then one of:
///
/// * the primary loses its state file (both witnesses survive);
/// * witness 1 loses its state file (the primary and witness 2 survive);
/// * the primary is restored to a backup taken mid-script and witness 1 loses its state
///   file; witness 2 survives and holds everything the client was told.
///
/// Last, with both witnesses lost next to the rolled-back primary, the open is refused.
///
/// The operator opens naming the missing replica for repair; after a crash, it reopens the
/// same way. Every reopen must succeed (a surviving witness is never lost by a crash) and
/// `check` must hold: nothing acknowledged is lost, no leaf is free again, every released
/// signature re-signs identically and no released leaf can be bound to another digest.
#[test]
fn crash_during_repair_of_a_missing_replica() {
    let base = fresh();
    let fs = Arc::new(base.clone());
    let ks = open(&fs).unwrap();
    let kid = hex::encode(ks.key_id());
    let state = |dir: &str| PathBuf::from(dir).join(format!("state-{kid}.bin"));
    let mut m = Model::default();
    let mut snapshot = None;
    for (i, &s) in SCRIPT.iter().enumerate() {
        assert!(run_step(&ks, &fs, &mut m, s));
        if i == 6 {
            snapshot = fs.read(&state(PRIMARY)).unwrap();
        }
    }
    drop(ks);
    let done = SimFs::clone(&fs);
    // (name, primary restored to the mid-script backup?, replica that loses its state file)
    let cases = [
        ("primary lost", false, PRIMARY),
        ("witness 1 lost", false, W1),
        ("primary rolled back, witness 1 lost", true, W1),
    ];
    let mut runs = 0;
    for (name, roll_back, target) in cases {
        let damaged = done.clone();
        if roll_back {
            damaged.restore(&state(PRIMARY), snapshot.clone());
        }
        damaged.restore(&state(target), None);
        let opts = OpenOptions {
            repair_missing_replicas: vec![PathBuf::from(target)],
            ..OpenOptions::default()
        };
        let reopen = |f: &Arc<SimFs>| {
            KeyStore::open_with(f.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &[], &opts)
        };
        let probe = Arc::new(damaged.clone());
        let start = probe.ops();
        assert!(matches!(open(&probe), Err(Error::ReplicaStateMissing { .. })), "{name}");
        reopen(&probe).unwrap_or_else(|e| panic!("{name}: {e}"));
        let k_total = probe.ops() - start;
        for k in 1..=k_total + 1 {
            for p in POLICIES {
                let f = Arc::new(damaged.clone());
                f.fail_at(Some(f.ops() + k));
                if reopen(&f).is_err() {
                    assert!(f.has_crashed(), "{name}: fault {k} {p:?}: error without a crash");
                }
                f.fail_at(None);
                f.crash(p);
                let ks = reopen(&f)
                    .unwrap_or_else(|e| panic!("{name}: fault {k} {p:?}: reopen failed: {e}"));
                check(&ks, &m);
                runs += 1;
            }
        }
    }
    // Both witnesses lost next to a rolled-back primary: refused, nothing written.
    let lost = Arc::new(done.clone());
    lost.restore(&state(PRIMARY), snapshot.clone());
    lost.restore(&state(W1), None);
    lost.restore(&state(W2), None);
    let opts = OpenOptions {
        repair_missing_replicas: vec![PathBuf::from(W1), PathBuf::from(W2)],
        ..OpenOptions::default()
    };
    let r = KeyStore::open_with(lost.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &[], &opts);
    assert!(matches!(r, Err(Error::NoSurvivingWitness { .. })), "{:?}", r.err());
    assert_eq!(lost.read(&state(PRIMARY)).unwrap(), snapshot, "primary untouched");
    assert_eq!(lost.read(&state(W1)).unwrap(), None);
    eprintln!("repair fault runs: {runs}");
}

/// Retirement of a witness (Phase 8 R3a), interrupted at every fault point of the retiring
/// open under every power-loss model. Witness 2 is left off the configuration and retired;
/// witness 1 survives. After a crash the operator repeats the open; once the retirement is
/// durable the store no longer records witness 2, the option is then rejected, and the plain
/// open is used. Whatever the crash, `check` holds, and witness 2 is never usable again once
/// the retirement is acknowledged.
#[test]
fn crash_during_retirement_of_a_witness() {
    let fs = Arc::new(fresh());
    let ks = open(&fs).unwrap();
    let mut m = Model::default();
    for &s in SCRIPT {
        assert!(run_step(&ks, &fs, &mut m, s));
    }
    drop(ks);
    let done = SimFs::clone(&fs);
    let only_w1 = |f: &Arc<SimFs>, opts: &OpenOptions| {
        KeyStore::open_with(f.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &[], opts)
    };
    let retire = OpenOptions { retire_replicas: vec![PathBuf::from(W2)], ..OpenOptions::default() };
    // The base store configures both witnesses in key.json; leave witness 2 off by
    // configuring witness 1 only through a key.json rewrite on the simulated disk.
    let meta_path = Path::new(PRIMARY).join("key.json");
    let meta: serde_json::Value =
        serde_json::from_slice(&done.read(&meta_path).unwrap().unwrap()).unwrap();
    let mut meta1 = meta.clone();
    meta1["witnesses"] = serde_json::json!([W1]);
    done.restore(&meta_path, Some(serde_json::to_vec_pretty(&meta1).unwrap()));
    let probe = Arc::new(done.clone());
    assert!(matches!(only_w1(&probe, &OpenOptions::default()), Err(Error::ReplicaDropped { .. })));
    let start = probe.ops();
    only_w1(&probe, &retire).unwrap();
    let k_total = probe.ops() - start;
    let mut runs = 0;
    for k in 1..=k_total + 1 {
        for p in POLICIES {
            let f = Arc::new(done.clone());
            f.fail_at(Some(f.ops() + k));
            let acked = match only_w1(&f, &retire) {
                Ok(_) => true,
                Err(e) => {
                    assert!(f.has_crashed(), "fault {k} {p:?}: error without a crash: {e}");
                    false
                }
            };
            f.fail_at(None);
            f.crash(p);
            let ks = match only_w1(&f, &retire) {
                Err(Error::InvalidArgument(_)) => only_w1(&f, &OpenOptions::default()),
                other => other,
            }
            .unwrap_or_else(|e| panic!("fault {k} {p:?}: reopen failed: {e}"));
            check(&ks, &m);
            drop(ks);
            if acked {
                let both = KeyStore::open(
                    f.clone() as Arc<dyn Vfs>,
                    Path::new(PRIMARY),
                    &[PathBuf::from(W2)],
                );
                assert!(
                    matches!(both, Err(Error::ReplicaRetired { .. })),
                    "fault {k} {p:?}: retired witness usable: {:?}",
                    both.err()
                );
            }
            runs += 1;
        }
    }
    eprintln!("retire fault runs: {runs}");
}

/// Keygen interrupted at every fault point, or completed and then followed by power loss,
/// under every power-loss model, into directories that do not exist yet. Afterwards either
/// `key.json` is gone (the key never existed) or the store opens with every replica
/// present and a state file in each: a crash never leaves a key whose witness directory or
/// state file was lost, and a key that keygen acknowledged is never lost.
#[test]
fn crash_during_keygen() {
    let keygen = |fs: &Arc<SimFs>| {
        let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
        o.witnesses = vec![PathBuf::from(W1), PathBuf::from(W2)];
        o.seed = Some(([1; 32], [2; 16]));
        KeyStore::create(fs.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &o)
    };
    let probe = Arc::new(SimFs::new());
    keygen(&probe).unwrap();
    let k_total = probe.ops();
    assert!(k_total > 10, "keygen too small: {k_total} ops");
    let mut runs = 0;
    // k = k_total + 1: keygen completes and returns Ok, then the power fails.
    for k in 1..=k_total + 1 {
        for p in POLICIES {
            let fs = Arc::new(SimFs::new());
            fs.fail_at(Some(k));
            assert_eq!(keygen(&fs).is_ok(), k > k_total, "fault {k}");
            fs.crash(p);
            let has_meta = fs.read(&Path::new(PRIMARY).join("key.json")).unwrap().is_some();
            match open(&fs) {
                Ok(ks) => {
                    assert!(has_meta);
                    let states = ks.replica_states().unwrap();
                    assert_eq!(states.len(), 3, "fault {k} {p:?}");
                    for (r, st) in states {
                        assert_eq!(st.map(|s| s.next), Some(0), "fault {k} {p:?}: {}", r.display());
                    }
                }
                Err(e) => {
                    assert!(!has_meta, "fault {k} {p:?}: key.json survived but open failed: {e}");
                    assert!(k <= k_total, "{p:?}: keygen returned Ok but the key was lost: {e}");
                }
            }
            runs += 1;
        }
    }
    eprintln!(
        "keygen fault runs: {runs} ({k_total} fault points + completion x {} policies)",
        POLICIES.len()
    );
}

/// Fourth review: retiring an intact witness merges its state (second review A2), and that
/// evidence must survive a crash at any point of the retire, including right after the retired
/// replica's tombstone is durable. Setup (an A-MONO violation, so this is defence in depth):
/// witness 2 is retired, leaf 0 is signed with the primary and witness 1, then witness 2 and
/// the primary are restored to their state from before the signature. Witness 1, the only
/// replica holding leaf 0, is retired with witness 2 configured, under a crash at every fault
/// point and every power-loss model; the operator then repeats the retire. Leaf 0 is never
/// handed out again.
#[test]
fn crash_during_retirement_keeps_the_retired_evidence() {
    let fs = Arc::new(fresh());
    let ks = open(&fs).unwrap();
    let kid = hex::encode(ks.key_id());
    drop(ks);
    let state = |dir: &str| Path::new(dir).join(format!("state-{kid}.bin"));
    let meta_path = Path::new(PRIMARY).join("key.json");
    let meta: serde_json::Value =
        serde_json::from_slice(&fs.read(&meta_path).unwrap().unwrap()).unwrap();
    let set_witnesses = |f: &SimFs, ws: &[&str]| {
        let mut m = meta.clone();
        m["witnesses"] = serde_json::json!(ws);
        f.restore(&meta_path, Some(serde_json::to_vec_pretty(&m).unwrap()));
    };
    let backup_p = fs.read(&state(PRIMARY)).unwrap();
    let backup_w2 = fs.read(&state(W2)).unwrap();
    let with = |f: &Arc<SimFs>, opts: &OpenOptions| {
        KeyStore::open_with(f.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &[], opts)
    };
    let retire =
        |r: &str| OpenOptions { retire_replicas: vec![PathBuf::from(r)], ..OpenOptions::default() };

    set_witnesses(&fs, &[W1]);
    let ks = with(&fs, &retire(W2)).unwrap();
    assert_eq!(ks.reserve().unwrap(), 0);
    ks.bind_and_sign(0, &d(1)).unwrap();
    drop(ks);
    fs.restore(&state(W2), backup_w2);
    fs.restore(&state(PRIMARY), backup_p);
    set_witnesses(&fs, &[W2]);
    let done = SimFs::clone(&fs);

    let probe = Arc::new(done.clone());
    let start = probe.ops();
    with(&probe, &retire(W1)).unwrap();
    let k_total = probe.ops() - start;
    let mut runs = 0;
    for k in 1..=k_total + 1 {
        for p in POLICIES {
            let f = Arc::new(done.clone());
            f.fail_at(Some(f.ops() + k));
            let _ = with(&f, &retire(W1));
            f.fail_at(None);
            f.crash(p);
            let ks = match with(&f, &retire(W1)) {
                Err(Error::InvalidArgument(_)) => with(&f, &OpenOptions::default()),
                other => other,
            }
            .unwrap_or_else(|e| panic!("fault {k} {p:?}: reopen failed: {e}"));
            assert_ne!(ks.leaf_state(0).unwrap(), LeafState::Free, "fault {k} {p:?}: leaf 0 free");
            assert_ne!(ks.reserve().unwrap(), 0, "fault {k} {p:?}: leaf 0 handed out again");
            runs += 1;
        }
    }
    eprintln!("retire-evidence fault runs: {runs}");
}
