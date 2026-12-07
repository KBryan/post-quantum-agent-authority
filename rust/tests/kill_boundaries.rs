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

use pqaa_signer::keystore::{KeyStore, KeygenOptions, LeafState};
use pqaa_signer::lms::{LmsType, OtsType};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SEED: ([u8; 32], [u8; 16]) = ([7; 32], [9; 16]);
const DIGEST: [u8; 32] = [0x5a; 32];
const OTHER: [u8; 32] = [0xa5; 32];

/// The three signing commands: `sign` (ERC-1271 key), `frame-sign --nonce` (operational frame
/// key) and `frame-sign --recovery-floor` (recovery key). A recovery request has no raw-hash
/// form (G5 option 3): it signs `Drec` of a fixed rotation, with the request's 32 bytes as the
/// retiring key, so two requests are two digests (see [`bound`]).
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

/// The digest a request for `d` binds: `d` itself, or for a recovery key `Drec` of
/// [`rotation`] with `d` as the retiring key.
fn bound(mode: Mode, d: &[u8; 32]) -> [u8; 32] {
    match mode {
        Mode::Recovery => rotation().recovery_digest(d).unwrap(),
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
            &hex,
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
