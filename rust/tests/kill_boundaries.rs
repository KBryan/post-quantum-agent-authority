//! AP2 condition 4 (docs/authority-properties.md §3): a real `pqaa` process is killed with
//! SIGKILL at every persistence boundary of a signing request and between generation and
//! release. A new process then re-requests the same digest, and its output must be
//! byte-identical to the signature of an uninterrupted twin store with the same seed.
//!
//! The boundaries are every mutating file operation of the request (pause after op k, for
//! every k, so before the binding write, after the write before its fsync, after the
//! fsync, and so on), then just before the signature value is computed, after it is
//! computed and before it is printed, and after it is printed. At each one the test also
//! checks AP2's order and its effect on another digest:
//!
//! * when the value is about to be computed, the binding is on every replica;
//! * after the kill, a request for a different digest is refused (`sign`) or gets another
//!   leaf (`frame-sign`) exactly when some replica's state file already holds the binding.
//!
//! SIGKILL keeps writes the kernel has accepted, so "after the write, before its fsync"
//! leaves the same files as "after the fsync": the test does not produce lost or torn
//! writes. Power loss is covered by the simulated crashes of `tests/keystore_crash.rs`.
//! Needs the test-only feature:
//!
//!     cargo test --release --features crash-points --target-dir target/crash-points --test kill_boundaries
//!
//! (its own target directory, so the pausing `pqaa` never replaces `target/release/pqaa`).

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{KeyStore, KeygenOptions, LeafState};
use pqaa_signer::lms::{self, LmsType, OtsType};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SEED: ([u8; 32], [u8; 16]) = ([7; 32], [9; 16]);
const DIGEST: [u8; 32] = [0x5a; 32];
const OTHER: [u8; 32] = [0xa5; 32];

/// The three signing commands: `sign` (ERC-1271 key), `frame-sign --nonce` (operational frame
/// key) and `frame-sign --recovery-floor` (recovery key). A recovery request has no raw-hash
/// form (G5 option 3): it signs `Drec` of a fixed rotation, with a retiring key made from the
/// request's 32 bytes, so two requests are two digests (see [`retiring`] and [`bound`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Sign,
    Frame,
    Recovery,
}

fn opts(mode: Mode) -> KeygenOptions {
    let mut o = match mode {
        Mode::Sign => KeygenOptions::new(LmsType::H5, OtsType::W4),
        Mode::Frame => KeygenOptions::frame(LmsType::H5, OtsType::W4, 2, 0),
        Mode::Recovery => KeygenOptions::recovery(LmsType::H5, OtsType::W4),
    };
    o.seed = Some(SEED); // test only: a twin store from one seed
    o
}

/// The rotation a recovery request signs: the vectors' "rotation" case, with entry 0's length
/// that of an H5/W4 signature.
fn rotation_json() -> String {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/frame_recovery_digest.json")).unwrap();
    let mut tx = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == "rotation").unwrap()
        ["tx"]
        .clone();
    tx["signatures"][0]["signatureLength"] =
        pqaa_signer::lms::hss1_sig_len(LmsType::H5, OtsType::W4).into();
    tx.to_string()
}

fn rotation() -> pqaa_signer::frame::FrameTx {
    pqaa_signer::frame::FrameTx::from_json(&rotation_json()).unwrap()
}

/// The retiring key a recovery request for `d` names: a well-formed slot-0 word (H5/W2) whose
/// `I` is `d`'s first 16 bytes, so two requests are two epochs (the signer refuses a malformed
/// retiring key, review finding R5).
fn retiring(d: &[u8; 32]) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[3] = 5;
    k[7] = 2;
    k[8..24].copy_from_slice(&d[..16]);
    k
}

/// The digest a request for `d` binds: `d` itself, or for a recovery key `Drec` of
/// [`rotation`] with [`retiring`]`(d)` as the retiring key.
fn bound(mode: Mode, d: &[u8; 32]) -> [u8; 32] {
    match mode {
        Mode::Recovery => rotation().recovery_digest(&retiring(d)).unwrap(),
        _ => *d,
    }
}

/// A store in `dir/primary` with witness `dir/witness`.
fn create(dir: &Path, mode: Mode) -> PathBuf {
    let primary = dir.join("primary");
    let mut o = opts(mode);
    o.witnesses = vec![dir.join("witness")];
    let ks = KeyStore::create_dir(&primary, &o).unwrap();
    if mode == Mode::Sign {
        assert_eq!(ks.reserve().unwrap(), 0);
    }
    primary
}

enum Outcome {
    Paused(String),
    /// The signature and the leaf it used.
    Finished(String, u64),
    Refused(String),
}

/// Runs one signing request for `digest`. With a pause variable set, waits for the pause,
/// then SIGKILLs.
fn run(primary: &Path, mode: Mode, digest: &[u8; 32], pause: Option<(&str, &str)>) -> Outcome {
    let hex = format!("0x{}", hex::encode(digest));
    let retiring_hex = format!("0x{}", hex::encode(retiring(digest)));
    let p = primary.to_str().unwrap();
    let tx_file = primary.parent().unwrap().join("rotation.json").to_str().unwrap().to_string();
    if mode == Mode::Recovery {
        std::fs::write(&tx_file, rotation_json()).unwrap();
    }
    let args: Vec<&str> = match mode {
        Mode::Sign => vec!["sign", "--dir", p, "--leaf", "0", "--digest", &hex],
        Mode::Frame => vec!["frame-sign", "--dir", p, "--nonce", "0", "--sig-hash", &hex],
        Mode::Recovery => vec![
            "frame-sign",
            "--dir",
            p,
            "--recovery-floor",
            "0",
            "--retiring-key",
            &retiring_hex,
            "--tx",
            &tx_file,
        ],
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqaa"));
    cmd.args(&args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.env_remove("PQAA_PAUSE_AT").env_remove("PQAA_PAUSE_AFTER_OP");
    if let Some((k, v)) = pause {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    // Drain stdout on its own thread while stderr is read here. Reading stderr to the end
    // first would deadlock once stdout (a signature: about 4.7 kB) outgrows the pipe's
    // buffer, which on some Linux hosts is smaller than that.
    let mut stdout_pipe = child.stdout.take().unwrap();
    let stdout_reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        stdout_pipe.read_to_end(&mut out).unwrap();
        out
    });
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    let mut stderr = String::new();
    while err.read_line(&mut line).unwrap() > 0 {
        if let Some(at) = line.strip_prefix("PQAA_PAUSED ") {
            child.kill().unwrap(); // SIGKILL
            child.wait().unwrap();
            stdout_reader.join().unwrap();
            return Outcome::Paused(at.trim().to_string());
        }
        stderr.push_str(&line);
        line.clear();
    }
    let status = child.wait().unwrap();
    let stdout = stdout_reader.join().unwrap();
    if !status.success() {
        return Outcome::Refused(stderr);
    }
    let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    Outcome::Finished(v["signature"].as_str().unwrap().to_string(), v["leaf"].as_u64().unwrap())
}

fn finished(o: Outcome, what: &str) -> (String, u64) {
    match o {
        Outcome::Finished(sig, leaf) => (sig, leaf),
        Outcome::Paused(at) => panic!("{what}: paused at {at}"),
        Outcome::Refused(e) => panic!("{what}: refused: {e}"),
    }
}

/// The two replicas' state files.
fn state_files(primary: &Path) -> Vec<Vec<u8>> {
    let dir = primary.parent().unwrap();
    ["primary", "witness"]
        .iter()
        .map(|r| {
            let d = dir.join(r);
            let f = std::fs::read_dir(&d)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    let n = p.file_name().unwrap().to_str().unwrap();
                    n.starts_with("state-") && n.ends_with(".bin")
                })
                .unwrap();
            std::fs::read(f).unwrap()
        })
        .collect()
}

/// Whether some replica's state file records a binding to `bound(mode, DIGEST)` (the state
/// encoding stores each bound digest verbatim; it occurs nowhere else in it).
fn some_replica_bound(primary: &Path, mode: Mode) -> bool {
    let d = bound(mode, &DIGEST);
    state_files(primary).iter().any(|b| b.windows(32).any(|w| w == d))
}

/// Kills a fresh store's request at `pause`, then checks the re-request for `DIGEST` and,
/// on another fresh store killed at the same point, a request for `OTHER`.
fn kill_at(mode: Mode, pause: (&str, &str), want: &str) -> bool {
    let tmp = tempfile::tempdir().unwrap();
    let primary = create(tmp.path(), mode);
    let at = match run(&primary, mode, &DIGEST, Some(pause)) {
        Outcome::Paused(at) => at,
        Outcome::Finished(sig, _) => {
            assert_eq!(sig, want);
            return false;
        }
        Outcome::Refused(e) => panic!("refused before {pause:?}: {e}"),
    };
    if at == "generating" {
        // AP2's order: the binding is on every replica before any value exists.
        let files = state_files(&primary);
        assert_eq!(files[0], files[1], "killed {at}: replicas differ");
        assert!(some_replica_bound(&primary, mode), "killed {at}: binding not durable");
    }
    let (sig, leaf) = finished(run(&primary, mode, &DIGEST, None), &at);
    assert_eq!((sig.as_str(), leaf), (want, 0), "killed {at}: re-request differs");
    let ks = KeyStore::open_dir(&primary, &[]).unwrap();
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Bound(bound(mode, &DIGEST)), "killed {at}");
    drop(ks);

    let tmp = tempfile::tempdir().unwrap();
    let primary = create(tmp.path(), mode);
    let Outcome::Paused(_) = run(&primary, mode, &DIGEST, Some(pause)) else { unreachable!() };
    let bound = some_replica_bound(&primary, mode);
    match (mode, run(&primary, mode, &OTHER, None)) {
        (Mode::Sign, Outcome::Refused(_)) => {
            assert!(bound, "killed {at}: {OTHER:?} refused, leaf free")
        }
        (Mode::Sign, o) => {
            assert!(!bound, "killed {at}: leaf 0 was bound, yet another digest was signed");
            finished(o, &at);
        }
        (_, o) => {
            let (_, leaf) = finished(o, &at);
            assert_eq!(leaf != 0, bound, "killed {at}: another digest got leaf {leaf}");
        }
    }
    true
}

/// The signature an uninterrupted twin produces for leaf 0.
fn control(mode: Mode) -> String {
    let tmp = tempfile::tempdir().unwrap();
    let primary = create(tmp.path(), mode);
    finished(run(&primary, mode, &DIGEST, None), "control").0
}

fn kill_everywhere(mode: Mode) {
    let want = control(mode);
    let mut ops = 0;
    for k in 0.. {
        if !kill_at(mode, ("PQAA_PAUSE_AFTER_OP", &k.to_string()), &want) {
            break;
        }
        ops += 1;
    }
    // Before the first op, then after each of the 4 ops (write, fsync, rename, directory
    // fsync) of the durable bind on each of the 2 replicas: the request's only writes.
    assert_eq!(ops, 9, "file-operation boundaries");
    for at in ["generating", "generated", "released"] {
        assert!(kill_at(mode, ("PQAA_PAUSE_AT", at), &want), "did not pause at {at}");
    }
}

#[test]
fn sign_killed_at_every_boundary() {
    kill_everywhere(Mode::Sign);
}

#[test]
fn frame_sign_killed_at_every_boundary() {
    kill_everywhere(Mode::Frame);
}

#[test]
fn recovery_sign_killed_at_every_boundary() {
    kill_everywhere(Mode::Recovery);
}

/// The 12 boundaries of a fresh `frame-sign` on a two-replica store: before its first
/// mutating file operation, after each of its 8 (write, fsync, rename and directory fsync,
/// on each replica), then `generating`, `generated` and `released`.
const FRAME_BOUNDARIES: [(&str, &str); 12] = [
    ("PQAA_PAUSE_AFTER_OP", "0"),
    ("PQAA_PAUSE_AFTER_OP", "1"),
    ("PQAA_PAUSE_AFTER_OP", "2"),
    ("PQAA_PAUSE_AFTER_OP", "3"),
    ("PQAA_PAUSE_AFTER_OP", "4"),
    ("PQAA_PAUSE_AFTER_OP", "5"),
    ("PQAA_PAUSE_AFTER_OP", "6"),
    ("PQAA_PAUSE_AFTER_OP", "7"),
    ("PQAA_PAUSE_AFTER_OP", "8"),
    ("PQAA_PAUSE_AT", "generating"),
    ("PQAA_PAUSE_AT", "generated"),
    ("PQAA_PAUSE_AT", "released"),
];

/// How one concurrent `frame-sign` process ended.
struct Ended {
    /// Where it paused and was SIGKILLed, if it did.
    killed_at: Option<String>,
    success: bool,
    stdout: Vec<u8>,
    stderr: String,
}

/// Spawns `frame-sign` for `(nonce, digest)`; with `pause`, SIGKILLs it as soon as it reports
/// the pause. Waits for it to end. Run on its own thread per process: a paused process may hold
/// the store lock, which the others wait for.
/// `frame-sign` for `nonce`, stating the skip the refusal gives until it is accepted. Which
/// windows are skipped depends on which process signs first, so the number can change between
/// tries; it only falls, as `next` only grows.
fn frame_sign_until(primary: &Path, nonce: u64, d: [u8; 32], pause: Option<(&str, &str)>) -> Ended {
    let mut skip = "0".to_string();
    loop {
        let e = frame_sign_once(primary, nonce, d, pause, &skip);
        match e.stderr.split_once("state it: --skip-windows ") {
            Some((_, n)) if !e.success => {
                skip = n.chars().take_while(char::is_ascii_digit).collect();
            }
            _ => return e,
        }
    }
}

fn frame_sign_once(
    primary: &Path,
    nonce: u64,
    d: [u8; 32],
    pause: Option<(&str, &str)>,
    skip: &str,
) -> Ended {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqaa"));
    cmd.args(["frame-sign", "--dir", primary.to_str().unwrap(), "--nonce", &nonce.to_string()])
        .arg("--sig-hash")
        .arg(format!("0x{}", hex::encode(d)))
        .args(["--skip-windows", skip])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("PQAA_PAUSE_AT")
        .env_remove("PQAA_PAUSE_AFTER_OP");
    if let Some((k, v)) = pause {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut stdout_pipe = child.stdout.take().unwrap();
    let stdout_reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        stdout_pipe.read_to_end(&mut out).unwrap();
        out
    });
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let (mut line, mut stderr) = (String::new(), String::new());
    while err.read_line(&mut line).unwrap() > 0 {
        if let Some(at) = line.strip_prefix("PQAA_PAUSED ") {
            child.kill().unwrap(); // SIGKILL, at the boundary it reported
            child.wait().unwrap();
            let stdout = stdout_reader.join().unwrap();
            return Ended {
                killed_at: Some(at.trim().to_string()),
                success: false,
                stdout,
                stderr,
            };
        }
        stderr.push_str(&line);
        line.clear();
    }
    let success = child.wait().unwrap().success();
    Ended { killed_at: None, success, stdout: stdout_reader.join().unwrap(), stderr }
}

/// Concurrency and process death together (Phase 5; Phase 8: killed at signalled boundaries).
/// 12 rounds of 12 concurrent `pqaa frame-sign` processes on one store, 4 per nonce (each
/// nonce's whole window, K = 4). In each round one process per nonce pauses at one of the 12
/// boundaries of `FRAME_BOUNDARIES` and is SIGKILLed there: no kill depends on a sleep or on
/// the host's speed. The round's highest nonce cannot have its window used up by another
/// request, so its target always reaches its boundary, and across the 12 rounds it is killed at
/// each boundary once (asserted). Every killed digest is then requested again. Across
/// everything any process printed, including a signature printed before a kill at `released`:
/// no leaf signs two digests, every signature verifies with its leaf, the leaf is in its
/// nonce's window and is `Bound` to that digest in the store, and a digest asked twice gets
/// the same leaf and bytes. A request may be refused only because its nonce's window is used
/// up (a later nonce signed first moves `next` past it: liveness, not safety).
#[test]
fn processes_frame_sign_under_kills() {
    const ROUNDS: u64 = 12;
    let dg = |i: u32| keccak256(&i.to_be_bytes());
    let tmp = tempfile::tempdir().unwrap();
    let primary = tmp.path().join("primary");
    let mut o = KeygenOptions::frame(LmsType::H10, OtsType::W4, 4, 0);
    o.witnesses = vec![tmp.path().join("witness")];
    let ks = KeyStore::create_dir(&primary, &o).unwrap();
    let pk = ks.public_key().to_vec();
    let fp = ks.frame_params().unwrap();
    drop(ks);
    // (nonce, digest) -> (leaf, signature) for every signature any process printed.
    let mut released: BTreeMap<(u64, [u8; 32]), (u32, String)> = BTreeMap::new();
    let mut record = |nonce: u64, d: [u8; 32], e: &Ended, refused: &mut u32| {
        if !e.success && e.stdout.is_empty() {
            if e.killed_at.is_none() {
                // A later nonce signed first raises `next` past this nonce's window (liveness).
                assert!(e.stderr.contains("every leaf of its window"), "refused: {}", e.stderr);
                *refused += 1;
            }
            return;
        }
        // Finished, or killed at `released` after printing: the signature is out.
        let v: serde_json::Value = serde_json::from_slice(&e.stdout).unwrap();
        let (leaf, sig) =
            (v["leaf"].as_u64().unwrap() as u32, v["signature"].as_str().unwrap().to_string());
        if let Some(prev) = released.get(&(nonce, d)) {
            assert_eq!(prev, &(leaf, sig.clone()), "digest asked twice: different leaf or bytes");
        }
        released.insert((nonce, d), (leaf, sig));
    };
    let (mut killed, mut refused) = (0u32, 0u32);
    let mut top_killed_at = BTreeSet::new();
    for round in 0..ROUNDS {
        let jobs: Vec<(u64, [u8; 32])> =
            (0..12u32).map(|i| (3 * round + (i % 3) as u64, dg(1000 * round as u32 + i))).collect();
        // Targets: i = 0, 4, 8, one per nonce (3·round + i % 3). Target t pauses at boundary
        // (round + 4t) mod 12, so the highest nonce's target (t = 2) visits all 12.
        let handles: Vec<_> = jobs
            .iter()
            .enumerate()
            .map(|(i, &(n, d))| {
                let pause = (i % 4 == 0).then(|| {
                    FRAME_BOUNDARIES[(round as usize + 4 * (i / 4)) % FRAME_BOUNDARIES.len()]
                });
                let p = primary.clone();
                (i, n, d, std::thread::spawn(move || frame_sign_until(&p, n, d, pause)))
            })
            .collect();
        let mut again = Vec::new();
        for (i, n, d, h) in handles {
            let e = h.join().unwrap();
            if let Some(at) = &e.killed_at {
                killed += 1;
                if i == 8 {
                    top_killed_at.insert(at.clone());
                }
                again.push((n, d));
            } else if i == 8 {
                panic!("round {round}: the highest nonce's target ended without pausing");
            }
            record(n, d, &e, &mut refused);
        }
        for (n, d) in again {
            let e = frame_sign_until(&primary, n, d, None);
            record(n, d, &e, &mut refused);
        }
    }
    let want: BTreeSet<String> = ["before op 1", "generating", "generated", "released"]
        .into_iter()
        .map(String::from)
        .chain((1..=8).map(|k| format!("after op {k}")))
        .collect();
    assert_eq!(top_killed_at, want, "the highest nonce's target was not killed at every boundary");
    let ks = KeyStore::open_dir(&primary, &[]).unwrap();
    let mut by_leaf: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    for ((nonce, d), (leaf, sig)) in &released {
        let lv = lms::hss_verify(&pk, d, &hex::decode(&sig[2..]).unwrap()).expect("verifies");
        assert_eq!(lv.levels[0].0, *leaf);
        let (lo, hi) = fp.window(*nonce, ks.capacity()).unwrap();
        assert!((lo..hi).contains(leaf), "leaf {leaf} outside nonce {nonce}'s window");
        assert!(by_leaf.insert(*leaf, *d).is_none(), "leaf {leaf} released for two digests");
        assert_eq!(ks.leaf_state(*leaf).unwrap(), LeafState::Bound(*d));
    }
    eprintln!(
        "requests {}, released {}, killed {killed}, refused {refused}",
        ROUNDS * 12 + u64::from(killed),
        released.len()
    );
}
