//! Review finding R3 (Phase 8 stage 2 independent review; `docs/phase8-r3-design.md`): the first
//! `frame-sign --n0 N` of a `--frame-n0-at-first-signature` key binds `N` for good, with no check
//! that it is the chain's `n0`. The easy mistake is the rotation's own nonce: `rotate` sets
//! `n0 = nonce + 1`. The key then signs outside the account's window at every nonce, and the
//! correction is refused. On EELS: `frame/phase8_r3_wrong_n0.py`.
//!
//! Asserts today's UNSAFE behaviour; the fix must flip it.

use serde_json::Value;

fn pqaa(args: &[&str]) -> (i32, Value) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let text = if o.stdout.is_empty() { o.stderr } else { o.stdout };
    (o.status.code().unwrap(), serde_json::from_slice(&text).unwrap())
}

#[test]
fn r3_a_wrong_first_n0_binds_the_key_for_good() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, w) = (tmp.path().join("t1"), tmp.path().join("w"));
    let (d, w) = (d.to_str().unwrap(), w.to_str().unwrap());
    let (rc, _) = pqaa(&[
        "keygen",
        "--dir",
        d,
        "--witness",
        w,
        "--lms",
        "H5",
        "--ots",
        "W2",
        "--frame-k",
        "4",
        "--frame-n0-at-first-signature",
    ]);
    assert_eq!(rc, 0);
    let h = |b: u8| format!("0x{}", hex::encode([b; 32]));
    // The rotation landed at nonce 5, so the chain's n0 is 6. The operator passes 5.
    let (rc, v) = pqaa(&[
        "frame-sign",
        "--dir",
        d,
        "--witness",
        w,
        "--nonce",
        "6",
        "--sig-hash",
        &h(1),
        "--n0",
        "5",
    ]);
    assert_eq!(
        (rc, v["n0"].as_u64(), v["leaf"].as_u64()),
        (0, Some(5), Some(4)),
        "UNSAFE (R3, open): bound n0 = 5"
    );
    // Nonce 6's window under the chain's n0 = 6 is [0, 4): leaf 4 is outside it. The correction:
    let (rc, v) = pqaa(&[
        "frame-sign",
        "--dir",
        d,
        "--witness",
        w,
        "--nonce",
        "6",
        "--sig-hash",
        &h(2),
        "--n0",
        "6",
    ]);
    assert_eq!(rc, 1, "{v}");
    assert!(v["error"].as_str().unwrap().contains("n0 mismatch"), "{v}");
    // Without --n0, nonce 7 takes leaf 8; the account's window for nonce 7 is [4, 8).
    let (rc, v) =
        pqaa(&["frame-sign", "--dir", d, "--witness", w, "--nonce", "7", "--sig-hash", &h(3)]);
    assert_eq!((rc, v["leaf"].as_u64()), (0, Some(8)), "UNSAFE (R3, open): outside every window");
}
