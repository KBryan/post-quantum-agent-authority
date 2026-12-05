//! AP2 condition 4 (docs/authority-properties.md §3): a real `pqaa` process is killed with
//! SIGKILL at every persistence boundary of a signing request and between generation and
//! release. A new process then re-requests the same digest, and its output must be
//! byte-identical to the signature of an uninterrupted twin store with the same seed.
//!
//! The boundaries are every mutating file operation of the request (pause after op k, for
//! every k, so before the binding write, after the write before its fsync, after the
//! fsync, and so on), then after the signature is computed and before it is printed, and
//! after it is printed. Needs the test-only feature:
//!
//!     cargo test --release --features crash-points --test kill_boundaries

#![cfg(feature = "crash-points")]

use pqaa_signer::keystore::{KeyStore, KeygenOptions, LeafState};
use pqaa_signer::lms::{LmsType, OtsType};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SEED: ([u8; 32], [u8; 16]) = ([7; 32], [9; 16]);
const DIGEST: [u8; 32] = [0x5a; 32];

fn opts(frame: bool) -> KeygenOptions {
    let mut o = if frame {
        KeygenOptions::frame(LmsType::H5, OtsType::W4, 2, 0)
    } else {
        KeygenOptions::new(LmsType::H5, OtsType::W4)
    };
    o.seed = Some(SEED); // test only: a twin store from one seed
    o
}

/// A store in `dir/primary` with witness `dir/witness`.
fn create(dir: &Path, frame: bool) -> PathBuf {
    let primary = dir.join("primary");
    let mut o = opts(frame);
    o.witnesses = vec![dir.join("witness")];
    let ks = KeyStore::create_dir(&primary, &o).unwrap();
    if !frame {
        assert_eq!(ks.reserve().unwrap(), 0);
    }
    primary
}

enum Outcome {
    Paused(String),
    Finished(String),
}

/// Runs one signing request. With a pause variable set, waits for the pause, then SIGKILLs.
fn run(primary: &Path, frame: bool, pause: Option<(&str, String)>) -> Outcome {
    let hex = format!("0x{}", hex::encode(DIGEST));
    let p = primary.to_str().unwrap();
    let args: Vec<&str> = if frame {
        vec!["frame-sign", "--dir", p, "--nonce", "0", "--sig-hash", &hex]
    } else {
        vec!["sign", "--dir", p, "--leaf", "0", "--digest", &hex]
    };
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqaa"));
    cmd.args(&args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.env_remove("PQAA_PAUSE_AT").env_remove("PQAA_PAUSE_AFTER_OP");
    if let Some((k, v)) = &pause {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    let mut stderr = String::new();
    while err.read_line(&mut line).unwrap() > 0 {
        if let Some(at) = line.strip_prefix("PQAA_PAUSED ") {
            child.kill().unwrap(); // SIGKILL
            child.wait().unwrap();
            return Outcome::Paused(at.trim().to_string());
        }
        stderr.push_str(&line);
        line.clear();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "request failed: {stderr}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    Outcome::Finished(v["signature"].as_str().unwrap().to_string())
}

/// The signature an uninterrupted twin produces for leaf 0.
fn control(frame: bool) -> String {
    let tmp = tempfile::tempdir().unwrap();
    let primary = create(tmp.path(), frame);
    match run(&primary, frame, None) {
        Outcome::Finished(sig) => sig,
        Outcome::Paused(at) => panic!("control paused at {at}"),
    }
}

fn kill_everywhere(frame: bool) {
    let want = control(frame);
    let mut points: Vec<(&str, String)> = Vec::new();
    let mut boundaries = 0;
    for k in 0.. {
        let tmp = tempfile::tempdir().unwrap();
        let primary = create(tmp.path(), frame);
        match run(&primary, frame, Some(("PQAA_PAUSE_AFTER_OP", k.to_string()))) {
            Outcome::Paused(at) => {
                boundaries += 1;
                let again = run(&primary, frame, None);
                let Outcome::Finished(sig) = again else { unreachable!() };
                assert_eq!(sig, want, "killed {at}: re-request differs");
                let ks = KeyStore::open_dir(&primary, &[]).unwrap();
                assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Bound(DIGEST), "killed {at}");
            }
            Outcome::Finished(sig) => {
                assert_eq!(sig, want);
                assert!(k > 0, "no file operation at all");
                break;
            }
        }
    }
    eprintln!(
        "{} boundaries: {boundaries} file-operation points + 2",
        if frame { "frame-sign" } else { "sign" }
    );
    // A request that writes the binding durably to two replicas is at least 2 × 4 ops.
    assert!(boundaries >= 9, "{boundaries} file-operation boundaries");
    points.push(("PQAA_PAUSE_AT", "generated".into()));
    points.push(("PQAA_PAUSE_AT", "released".into()));
    for (var, at) in points {
        let tmp = tempfile::tempdir().unwrap();
        let primary = create(tmp.path(), frame);
        let Outcome::Paused(_) = run(&primary, frame, Some((var, at.clone()))) else {
            panic!("did not pause at {at}");
        };
        let Outcome::Finished(sig) = run(&primary, frame, None) else { unreachable!() };
        assert_eq!(sig, want, "killed at {at}: regenerated value differs");
    }
}

#[test]
fn sign_killed_at_every_boundary() {
    kill_everywhere(false);
}

#[test]
fn frame_sign_killed_at_every_boundary() {
    kill_everywhere(true);
}
