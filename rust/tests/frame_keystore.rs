//! Frame-transaction keys (EIP-8141 nonce windows) in the key store.
//!
//! Properties checked, mirroring tla/FrameSigner.tla:
//! * every leaf handed out for nonce `n` is in `[K(n - n0), K(n - n0) + K)`;
//! * no leaf is ever bound to, or released for, two digests (I-02), whatever nonces are
//!   asked for, in whatever order, across crashes, processes, and a tampered `K`;
//! * the same digest for the same nonce re-signs its leaf: identical bytes, no new leaf;
//! * `next` never decreases (I-01); sync and skips only burn;
//! * a frame key refuses the ERC-1271 allocator and the reverse (one purpose per tree).

use pqaa_signer::eip712::keccak256;
use pqaa_signer::frame::{FrameParams, WindowBy};
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, Warning};
use pqaa_signer::lms::{self, LmsType, OtsType};
use pqaa_signer::vfs::{CrashPolicy, RealFs, SimFs, Vfs};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}

/// `KeyStore::create_dir` with a witness at `<dir>/witness` when `o` names none: keygen
/// refuses a key without a witness (spec §7.2). Single-replica behaviour is not the subject
/// of these tests.
fn create(dir: &Path, o: &KeygenOptions) -> Result<KeyStore, Error> {
    let mut o = o.clone();
    if o.witnesses.is_empty() {
        o.witnesses = vec![dir.join("witness")];
    }
    KeyStore::create_dir(dir, &o)
}

fn frame_opts(k: u32, n0: u64) -> KeygenOptions {
    let mut o = KeygenOptions::frame(LmsType::H5, OtsType::W2, k, n0);
    o.seed = Some(([3; 32], [4; 16]));
    o
}

fn verify_leaf(ks: &KeyStore, digest: &[u8; 32], sig: &[u8]) -> u32 {
    let v = lms::hss_verify(ks.public_key(), digest, sig).expect("signature verifies");
    v.levels[0].0
}

#[test]
fn window_allocation_and_exhaustion() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &frame_opts(4, 0)).unwrap();
    // nonce 2: leaves 8..12, in order, one per distinct digest
    for (i, want) in (8..12).enumerate() {
        let (leaf, sig, reused) = ks.frame_sign(2, &dg(i as u32)).unwrap();
        assert_eq!((leaf, reused), (want, false));
        assert_eq!(verify_leaf(&ks, &dg(i as u32), &sig), want);
    }
    // a fifth variant: the window is used up
    assert!(matches!(
        ks.frame_sign(2, &dg(99)),
        Err(Error::NonceWindowExhausted { nonce: 2, lo: 8, hi: 12, next: 12 })
    ));
    // retransmission / retry of a signed variant: same leaf, same bytes, no new leaf
    let (l1, s1, _) = ks.frame_sign(2, &dg(1)).unwrap();
    let (l2, s2, reused) = ks.frame_sign(2, &dg(1)).unwrap();
    assert_eq!((l1, reused), (l2, true));
    assert_eq!(s1, s2);
    assert_eq!(ks.status().unwrap().next, 12);
    // leaves 0..8 were skipped and are burnt
    assert_eq!(ks.status().unwrap().burnt, 8);
}

#[test]
fn skipping_ahead_never_reuses() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &frame_opts(4, 0)).unwrap();
    assert_eq!(ks.frame_sign(1, &dg(1)).unwrap().0, 4);
    assert_eq!(ks.frame_sign(5, &dg(2)).unwrap().0, 20);
    // nonce 1 again (e.g. a reorg brought it back): a new variant would need a fresh leaf
    // of [4, 8), which lies below next: refused, never reused
    assert!(matches!(ks.frame_sign(1, &dg(3)), Err(Error::NonceWindowExhausted { .. })));
    // but the variant already signed for nonce 1 can still be retransmitted
    assert_eq!(ks.frame_sign(1, &dg(1)).unwrap(), (4, ks.sign(4, &dg(1)).unwrap(), true));
    // a digest signed for nonce 5 is not "reused" for nonce 1: windows are separate
    assert!(matches!(ks.frame_sign(1, &dg(2)), Err(Error::NonceWindowExhausted { .. })));
}

#[test]
fn sync_burns_dead_windows_only() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &frame_opts(4, 0)).unwrap();
    ks.frame_sign(0, &dg(0)).unwrap();
    assert_eq!(ks.frame_sync(3).unwrap(), 11); // leaves 1..12 burnt
    assert_eq!(ks.status().unwrap().next, 12);
    assert!(matches!(ks.frame_sign(2, &dg(1)), Err(Error::NonceWindowExhausted { .. })));
    assert_eq!(ks.frame_sign(3, &dg(1)).unwrap().0, 12);
    // syncing to an older nonce changes nothing
    assert_eq!(ks.frame_sync(1).unwrap(), 0);
    assert_eq!(ks.status().unwrap().next, 13);
    // syncing past the tree caps at the capacity
    ks.frame_sync(1 << 40).unwrap();
    assert_eq!(ks.status().unwrap().next, 32);
    assert!(matches!(ks.frame_sign(8, &dg(2)), Err(Error::NonceOutOfRange { nonce: 8 })));
}

#[test]
fn start_nonce_and_range() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &frame_opts(4, 100)).unwrap();
    assert!(matches!(ks.frame_sign(99, &dg(0)), Err(Error::NonceOutOfRange { nonce: 99 })));
    assert_eq!(ks.frame_sign(100, &dg(0)).unwrap().0, 0);
    assert_eq!(ks.frame_sign(107, &dg(1)).unwrap().0, 28);
    assert!(matches!(ks.frame_sign(108, &dg(2)), Err(Error::NonceOutOfRange { .. })));
    assert!(matches!(ks.frame_sign(u64::MAX, &dg(3)), Err(Error::NonceOutOfRange { .. })));
}

#[test]
fn one_purpose_per_key() {
    let dir = tempfile::tempdir().unwrap();
    let fk = create(dir.path(), &frame_opts(4, 0)).unwrap();
    assert!(matches!(fk.reserve(), Err(Error::WrongPurpose(_))));
    assert!(matches!(fk.reserve_for_rotation(), Err(Error::WrongPurpose(_))));
    assert!(matches!(fk.sync_with_chain(3), Err(Error::WrongPurpose(_))));
    let (leaf, ..) = fk.frame_sign(0, &dg(0)).unwrap();
    assert!(matches!(fk.bind(leaf, &dg(0)), Err(Error::WrongPurpose(_))));
    assert!(matches!(fk.bind_and_sign(leaf, &dg(0)), Err(Error::WrongPurpose(_))));
    let dir2 = tempfile::tempdir().unwrap();
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.seed = Some(([5; 32], [6; 16]));
    let ek = create(dir2.path(), &o).unwrap();
    assert!(matches!(ek.frame_sign(0, &dg(0)), Err(Error::WrongPurpose(_))));
    assert!(matches!(ek.frame_sync(1), Err(Error::WrongPurpose(_))));
    // keygen refuses a rotation reserve on a frame key, and K = 0 / K beyond the tree
    let mut bad = frame_opts(4, 0);
    bad.reserved_tail = 1;
    let d3 = tempfile::tempdir().unwrap();
    assert!(matches!(create(d3.path(), &bad), Err(Error::InvalidArgument(_))));
    for k in [0, 33] {
        let d4 = tempfile::tempdir().unwrap();
        assert!(matches!(create(d4.path(), &frame_opts(k, 0)), Err(Error::InvalidArgument(_))));
    }
}

#[test]
fn frame_params_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    create(dir.path(), &frame_opts(4, 7)).unwrap();
    let ks = KeyStore::open_dir(dir.path(), &[]).unwrap();
    assert_eq!(
        ks.frame_params(),
        Some(FrameParams {
            keys_per_nonce: 4,
            start_nonce: 7,
            window_by: WindowBy::Nonce,
            n0_at_first_signature: false
        })
    );
    let meta = std::fs::read_to_string(dir.path().join("key.json")).unwrap();
    assert!(meta.contains("\"frame\""));
}

/// key.json is not authenticated. Editing K or n0 must never lead to reuse: it can only
/// burn leaves or make signatures inadmissible on chain.
#[test]
fn tampered_params_never_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &frame_opts(4, 0)).unwrap();
    let mut used: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    let (l, ..) = ks.frame_sign(1, &dg(1)).unwrap();
    used.insert(l, dg(1));
    drop(ks);
    let meta_path = dir.path().join("key.json");
    let mut i = 10;
    for (k, n0) in [(2u32, 0u64), (1, 0), (4, 1), (8, 0), (3, 2)] {
        let m = std::fs::read_to_string(&meta_path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&m).unwrap();
        let mut v = v;
        v["frame"] = serde_json::json!({"keysPerNonce": k, "startNonce": n0});
        std::fs::write(&meta_path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        let ks = KeyStore::open_dir(dir.path(), &[]).unwrap();
        for nonce in 0..6 {
            i += 1;
            if let Ok((leaf, sig, reused)) = ks.frame_sign(nonce, &dg(i)) {
                assert!(!reused);
                assert_eq!(verify_leaf(&ks, &dg(i), &sig), leaf);
                assert!(used.insert(leaf, dg(i)).is_none(), "leaf {leaf} reused (K={k}, n0={n0})");
            }
        }
    }
    assert!(used.len() > 5);
}

/// Several store instances (as separate processes would be) and threads, all asking for
/// the same nonces with different digests: no leaf twice, at most K per nonce.
#[test]
fn concurrent_signers_never_share_a_leaf() {
    let dir = tempfile::tempdir().unwrap();
    create(dir.path(), &frame_opts(4, 0)).unwrap();
    let path = dir.path().to_path_buf();
    let handles: Vec<_> = (0..8u32)
        .map(|t| {
            let path = path.clone();
            std::thread::spawn(move || {
                let ks = KeyStore::open_dir(&path, &[]).unwrap();
                let mut got = Vec::new();
                for j in 0..6u32 {
                    let nonce = (j % 3) as u64;
                    let d = dg(1000 * t + j);
                    match ks.frame_sign(nonce, &d) {
                        Ok((leaf, _, reused)) => {
                            assert!(!reused);
                            got.push((nonce, leaf, d));
                        }
                        Err(Error::NonceWindowExhausted { .. }) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
                got
            })
        })
        .collect();
    let all: Vec<(u64, u32, [u8; 32])> =
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let leaves: BTreeSet<u32> = all.iter().map(|x| x.1).collect();
    assert_eq!(leaves.len(), all.len(), "a leaf was handed out twice");
    for (nonce, leaf, _) in &all {
        assert_eq!(*leaf / 4, *nonce as u32, "leaf {leaf} outside nonce {nonce}'s window");
    }
    // Nonce 0 is reached first by some thread, so its window can fill completely.
    assert!(all.iter().filter(|x| x.0 == 0).count() <= 4);
}

/// Restoring the primary from an old snapshot (witness intact): the store detects the
/// rollback, keeps the newest state, and does not hand out the leaves used since.
#[test]
fn rollback_of_primary_is_detected() {
    let base = tempfile::tempdir().unwrap();
    let primary = base.path().join("p");
    let witness = base.path().join("w");
    let mut o = frame_opts(4, 0);
    o.witnesses = vec![witness.clone()];
    let ks = KeyStore::create_dir(&primary, &o).unwrap();
    let state_name = format!("state-{}.bin", hex::encode(ks.key_id()));
    let snapshot = std::fs::read(primary.join(&state_name)).unwrap();
    let (l0, ..) = ks.frame_sign(0, &dg(1)).unwrap();
    drop(ks);
    std::fs::write(primary.join(&state_name), &snapshot).unwrap(); // roll the primary back
    let ks = KeyStore::open_dir(&primary, &[]).unwrap();
    assert!(ks.take_warnings().iter().any(|w| matches!(w, Warning::RollbackDetected { .. })));
    let (l1, ..) = ks.frame_sign(0, &dg(2)).unwrap();
    assert_ne!(l0, l1);
}

// ---------------------------------------------------------------------------------------
// Crash at every fault point
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Step {
    /// frame_sign(nonce, digest); `true` if it must succeed, `false` if it must be refused
    Sign(u64, u32, bool),
    Sync(u64),
}
use Step::*;

const SCRIPT: &[Step] = &[
    Sign(1, 1, true),
    Sign(1, 2, true),
    Sign(1, 1, true), // retry of a signed variant
    Sign(1, 3, true),
    Sync(2),
    Sign(1, 4, false), // window of a synced nonce: refused
    Sign(2, 5, true),
    Sign(4, 6, true),  // skip ahead
    Sign(2, 7, false), // behind next: refused
    Sign(4, 6, true),  // retry
    Sign(5, 8, true),
];

const PRIMARY: &str = "/disk0/key";
const W1: &str = "/disk1/witness";

#[derive(Default)]
struct Model {
    released: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
    acked_next: u32,
}

fn crash_base() -> SimFs {
    let fs = Arc::new(SimFs::new());
    let mut o = frame_opts(4, 0);
    o.witnesses = vec![PathBuf::from(W1)];
    KeyStore::create(fs.clone(), Path::new(PRIMARY), &o).unwrap();
    SimFs::clone(&fs)
}

fn open(fs: &Arc<SimFs>) -> Result<KeyStore, Error> {
    KeyStore::open(fs.clone() as Arc<dyn Vfs>, Path::new(PRIMARY), &[])
}

fn step(ks: &KeyStore, fs: &SimFs, m: &mut Model, s: Step) -> bool {
    match s {
        Sign(nonce, i, must) => match ks.frame_sign(nonce, &dg(i)) {
            Ok((leaf, sig, _)) => {
                assert!(must, "{s:?} succeeded but must be refused");
                assert_eq!(leaf / 4, nonce as u32, "{s:?}: leaf {leaf} outside the window");
                if let Some((d0, s0)) = m.released.get(&leaf) {
                    assert_eq!(d0, &dg(i), "P1: leaf {leaf} released for two digests");
                    assert_eq!(s0, &sig);
                }
                m.released.insert(leaf, (dg(i), sig));
                m.acked_next = m.acked_next.max(leaf + 1);
                true
            }
            Err(Error::NonceWindowExhausted { .. }) if !must => true,
            Err(e) => {
                assert!(fs.has_crashed(), "{s:?}: unexpected error without a crash: {e}");
                false
            }
        },
        Sync(n) => match ks.frame_sync(n) {
            Ok(_) => {
                m.acked_next = m.acked_next.max(4 * n as u32);
                true
            }
            Err(e) => {
                assert!(fs.has_crashed(), "{s:?}: {e}");
                false
            }
        },
    }
}

fn check(ks: &KeyStore, m: &Model) {
    assert!(
        ks.status().unwrap().next >= m.acked_next,
        "next decreased below an acknowledged value"
    );
    for (&leaf, (d, sig)) in &m.released {
        assert_eq!(&ks.sign(leaf, d).unwrap(), sig, "released signature of leaf {leaf} lost");
        assert!(ks.sign(leaf, &[d[0] ^ 0xFF; 32]).is_err());
    }
}

#[test]
fn crash_at_every_fault_point() {
    let base = crash_base();
    let total = {
        let fs = Arc::new(base.clone());
        let start = fs.ops();
        let ks = open(&fs).unwrap();
        let mut m = Model::default();
        for &s in SCRIPT {
            assert!(step(&ks, &fs, &mut m, s));
        }
        fs.ops() - start
    };
    assert!(total > 30, "script too small: {total} ops");
    let start = base.ops();
    let policies = [
        CrashPolicy::LoseUnsynced,
        CrashPolicy::KeepAll,
        CrashPolicy::Mixed(1),
        CrashPolicy::Mixed(2),
        CrashPolicy::Mixed(0xDEAD_BEEF),
    ];
    let mut runs = 0;
    for k in 1..=total {
        for p in policies {
            let fs = Arc::new(base.clone());
            fs.fail_at(Some(start + k));
            let mut m = Model::default();
            let mut ks = open(&fs).expect("initial open");
            let mut pc = 0;
            while pc < SCRIPT.len() {
                if step(&ks, &fs, &mut m, SCRIPT[pc]) {
                    pc += 1;
                    continue;
                }
                fs.crash(p);
                fs.fail_at(None);
                ks = open(&fs).expect("reopen after crash");
                check(&ks, &m);
                // the interrupted step is retried
            }
            check(&ks, &m);
            runs += 1;
        }
    }
    eprintln!("frame crash runs: {runs} ({total} fault points x {} policies)", policies.len());
}

#[test]
fn real_fs_smoke() {
    // The same calls through RealFs on a witness on a second directory.
    let base = tempfile::tempdir().unwrap();
    let mut o = frame_opts(2, 0);
    o.witnesses = vec![base.path().join("w")];
    let ks = KeyStore::create(Arc::new(RealFs), &base.path().join("p"), &o).unwrap();
    assert_eq!(ks.frame_sign(3, &dg(1)).unwrap().0, 6);
    assert_eq!(ks.replicas().len(), 2);
}

/// Concurrency and process death together (Phase 5): 8 rounds of 12 `pqaa frame-sign` processes on one
/// store, 4 per nonce (each nonce's whole window, K = 4), a third of them SIGKILLed after a short,
/// staggered delay. Every digest whose process was killed is then requested again. Across everything
/// any process printed: no leaf signs two digests, every signature verifies with its leaf, the leaf is
/// in its nonce's window and is `Bound` to that digest in the store, and a digest asked twice gets the
/// same leaf and bytes. A request may be refused only because its nonce's window is used up (a
/// later nonce signed first moves `next` past it: liveness, not safety).
#[test]
fn processes_frame_sign_under_kills() {
    use std::process::{Command, Stdio};
    let tmp = tempfile::tempdir().unwrap();
    let primary = tmp.path().join("primary");
    let mut o = KeygenOptions::frame(LmsType::H10, OtsType::W4, 4, 0);
    o.witnesses = vec![tmp.path().join("witness")];
    let ks = KeyStore::create_dir(&primary, &o).unwrap();
    let pk = ks.public_key().to_vec();
    let fp = ks.frame_params().unwrap();
    drop(ks);
    let bin = env!("CARGO_BIN_EXE_pqaa");
    let sign = |nonce: u64, d: &[u8; 32]| {
        Command::new(bin)
            .args([
                "frame-sign",
                "--dir",
                primary.to_str().unwrap(),
                "--nonce",
                &nonce.to_string(),
                "--sig-hash",
            ])
            .arg(format!("0x{}", hex::encode(d)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    // (nonce, digest) -> (leaf, signature) for every signature any process printed.
    let mut released: BTreeMap<(u64, [u8; 32]), (u32, String)> = BTreeMap::new();
    let mut record = |nonce: u64, d: [u8; 32], out: &std::process::Output, refused: &mut u32| {
        if !out.status.success() {
            let e = String::from_utf8_lossy(&out.stderr);
            // A later nonce signed first raises `next` past this nonce's window, burning it (liveness).
            assert!(e.contains("every leaf of its window"), "refused: {e}");
            *refused += 1;
            return;
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let (leaf, sig) =
            (v["leaf"].as_u64().unwrap() as u32, v["signature"].as_str().unwrap().to_string());
        if let Some(prev) = released.get(&(nonce, d)) {
            assert_eq!(prev, &(leaf, sig.clone()), "digest asked twice: different leaf or bytes");
        }
        released.insert((nonce, d), (leaf, sig));
    };
    let (mut killed, mut refused) = (0, 0);
    for round in 0..8u64 {
        let jobs: Vec<(u64, [u8; 32])> =
            (0..12u32).map(|i| (3 * round + (i % 3) as u64, dg(1000 * round as u32 + i))).collect();
        // Each target is killed by its own thread, at its delay counted from its own spawn.
        // Killing from this thread after the round was spawned let a fast host finish the
        // targets first, so no kill landed.
        let (mut kills, mut waits) = (Vec::new(), Vec::new());
        for (i, job) in jobs.iter().enumerate() {
            let mut c = sign(job.0, &job.1);
            if i % 3 != 0 {
                waits.push((*job, c));
                continue;
            }
            let at = std::time::Duration::from_millis(((i * 7 + round as usize) % 16) as u64);
            kills.push((
                *job,
                std::thread::spawn(move || {
                    std::thread::sleep(at);
                    let running = c.try_wait().unwrap().is_none();
                    if running {
                        c.kill().unwrap(); // SIGKILL
                    }
                    let _ = c.wait();
                    running
                }),
            ));
        }
        let mut again = Vec::new();
        for (job, k) in kills {
            killed += u32::from(k.join().unwrap());
            again.push(job);
        }
        for (job, c) in waits {
            let out = c.wait_with_output().unwrap();
            record(job.0, job.1, &out, &mut refused);
        }
        for (n, d) in again {
            let out = sign(n, &d).wait_with_output().unwrap();
            record(n, d, &out, &mut refused);
        }
    }
    assert!(killed > 0, "no process was killed mid-flight");
    let ks = KeyStore::open_dir(&primary, &[]).unwrap();
    let mut by_leaf: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    for ((nonce, d), (leaf, sig)) in &released {
        assert_eq!(verify_leaf_pk(&pk, d, &hex::decode(&sig[2..]).unwrap()), *leaf);
        let (lo, hi) = fp.window(*nonce, ks.capacity()).unwrap();
        assert!((lo..hi).contains(leaf), "leaf {leaf} outside nonce {nonce}'s window");
        assert!(by_leaf.insert(*leaf, *d).is_none(), "leaf {leaf} released for two digests");
        assert_eq!(ks.leaf_state(*leaf).unwrap(), pqaa_signer::keystore::LeafState::Bound(*d));
    }
    eprintln!("released {}, killed {killed}, refused {refused}", released.len());
}

fn verify_leaf_pk(pk: &[u8], digest: &[u8; 32], sig: &[u8]) -> u32 {
    lms::hss_verify(pk, digest, sig).expect("signature verifies").levels[0].0
}
