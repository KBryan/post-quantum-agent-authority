//! `pqaa frame-sign` refuses to burn whole unused windows unless told how many.

use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The bytes of every file of the key and its witness.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut m = BTreeMap::new();
    for sub in ["key", "witness"] {
        for f in std::fs::read_dir(dir.join(sub)).unwrap() {
            let p = f.unwrap().path();
            m.insert(p.clone(), std::fs::read(p).unwrap());
        }
    }
    m
}

fn create(dir: &Path, lms: LmsType) -> KeyStore {
    let mut o = KeygenOptions::frame(lms, OtsType::W4, 4, 0);
    o.witnesses = vec![dir.join("witness")];
    KeyStore::create_dir(&dir.join("key"), &o).unwrap()
}

fn frame_sign(dir: &Path, nonce: u32, digest: u8, extra: &[&str]) -> Output {
    let hash = format!("0x{}", hex::encode([digest; 32]));
    Command::new(env!("CARGO_BIN_EXE_pqaa"))
        .args(["frame-sign", "--dir", dir.join("key").to_str().unwrap()])
        .args(["--nonce", &nonce.to_string(), "--sig-hash", &hash])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn cli_refuses_to_burn_unused_windows() {
    for (lms, far) in [(LmsType::H10, 255), (LmsType::H5, 7)] {
        let d = tempfile::tempdir().unwrap();
        create(d.path(), lms).status().unwrap();
        let before = files(d.path());
        let o = frame_sign(d.path(), far, 1, &[]);
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(!o.status.success(), "nonce {far} was signed");
        for part in [
            format!("{far} whole windows"),
            format!("{} leaves", 4 * far),
            format!("--skip-windows {far}"),
        ] {
            assert!(err.contains(&part), "{part}: {err}");
        }
        assert!(files(d.path()) == before, "a refusal wrote to the key store");
        assert!(frame_sign(d.path(), 0, 2, &[]).status.success());
    }
}

/// The exact number is accepted, any other refused, and a signed digest signs again whatever is
/// stated.
#[test]
fn cli_accepts_the_exact_skip_only() {
    let d = tempfile::tempdir().unwrap();
    create(d.path(), LmsType::H5).status().unwrap();
    assert!(frame_sign(d.path(), 0, 1, &[]).status.success());
    let before = files(d.path());
    // The rest of window 0 is no whole window: nonce 4 skips 1 to 3, and burns three leaves more.
    for stated in ["0", "2", "4", "4294967295"] {
        let o = frame_sign(d.path(), 4, 2, &["--skip-windows", stated]);
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(err.contains("3 whole windows") && err.contains("15 leaves"), "{stated}: {err}");
    }
    let o = frame_sign(d.path(), 1, 2, &["--skip-windows", "1"]);
    assert!(String::from_utf8(o.stderr).unwrap().contains("skip 0 whole windows"));
    assert!(!frame_sign(d.path(), 4, 2, &["--skip-windows", "x"]).status.success());
    assert!(files(d.path()) == before, "a refusal wrote to the key store");

    let first = frame_sign(d.path(), 4, 2, &["--skip-windows", "3"]);
    let v: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!((v["leaf"].as_u64(), v["reused"].as_bool()), (Some(16), Some(false)));
    let before = files(d.path());
    for extra in [&[][..], &["--skip-windows", "3"], &["--skip-windows", "1"]] {
        let o = frame_sign(d.path(), 4, 2, extra);
        let again: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!((&again["signature"], &again["reused"]), (&v["signature"], &true.into()));
    }
    assert!(files(d.path()) == before, "signing again wrote to the key store");
    // Exhausted comes first: a window already passed is not a matter of skips.
    let o = frame_sign(d.path(), 3, 3, &["--skip-windows", "1"]);
    assert!(String::from_utf8(o.stderr).unwrap().contains("every leaf of its window"));
}

/// Consecutive nonces, each window used in part or in full, need no skip; nor does the nonce a
/// `frame-sync` moved to.
#[test]
fn consecutive_nonces_need_no_skip() {
    let d = tempfile::tempdir().unwrap();
    let ks = create(d.path(), LmsType::H5);
    for n in 0..5u8 {
        for v in 0..=n.min(3) {
            assert_eq!(ks.frame_sign(n.into(), &[16 * n + v; 32]).unwrap().0, u32::from(4 * n + v));
        }
    }
    ks.frame_sync(7).unwrap();
    assert_eq!(ks.frame_sign(7, &[255; 32]).unwrap().0, 28);
}

/// A first signature with `n0` below the nonce: refused, `n0` stays unbound, then stated.
#[test]
fn a_refused_first_signature_leaves_n0_unbound() {
    let d = tempfile::tempdir().unwrap();
    let mut o = KeygenOptions::frame_n0_at_first_signature(LmsType::H5, OtsType::W4, 4);
    o.witnesses = vec![d.path().join("witness")];
    let ks = KeyStore::create_dir(&d.path().join("key"), &o).unwrap();
    assert_eq!(ks.frame_start_nonce().unwrap(), None);
    let before = files(d.path());
    let r = ks.frame_sign_with_n0(8, Some(6), 0, &[1; 32]);
    assert!(
        matches!(r, Err(Error::WindowsSkipped { nonce: 8, windows: 2, leaves: 8, stated: 0 })),
        "{r:?}"
    );
    assert!(files(d.path()) == before, "a refusal wrote to the key store");
    assert_eq!(ks.frame_start_nonce().unwrap(), None);
    assert_eq!(ks.frame_sign_with_n0(8, Some(6), 2, &[1; 32]).unwrap().0, 8);
    assert_eq!(ks.frame_start_nonce().unwrap(), Some(6));
}

/// A recovery key has no windows: the option is a usage error there, not silently ignored.
#[test]
fn cli_recovery_refuses_the_option() {
    let d = tempfile::tempdir().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_pqaa"))
        .args(["frame-sign", "--dir", d.path().to_str().unwrap(), "--recovery-floor", "0"])
        .args(["--skip-windows", "1"])
        .output()
        .unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(!o.status.success() && err.contains("or --skip-windows"), "{err}");
}
