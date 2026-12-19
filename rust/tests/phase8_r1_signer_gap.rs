//! Review finding R1, with R5, R6 and R7 (Phase 8 stage 2 independent review;
//! `docs/phase8-r1-design.md`): the signer spends one-time leaves on transactions the account
//! always rejects.
//!
//! * R1: `FrameTx::check_rotation` does not run the account's G5-R checks (`check_new_key`, the
//!   rotate frame's gas minimums) or frame 0's approval scope, so `frame-sign --recovery-floor`
//!   signs rotations that `PqaaFrameAccountR` and `RB` reject, and spends a recovery leaf on each.
//! * R5: `--retiring-key` is checked only for its length.
//! * R6: `--n0` is accepted, and ignored, on the recovery path.
//! * R7: an operational key signs, under strategy a, a transaction whose VERIFY data is the
//!   recovery frame's (`RECOVERY_TAG || cap`), which R and RB send to the recovery path.
//!
//! The rotations are `tests/data/phase8_r1_rotations.json`, written by
//! `frame/phase8_r1_cases.py` with each one's verdict on EELS (52ca492) against R and RB.
//!
//! Fixed by option A (A1) of the design: `check_rotation` takes what the signer knows
//! (`RotationContext`) and runs every check of the account it can see; `--n0` is refused on the
//! recovery path; `RECOVERY_TAG` VERIFY data is refused under an operational key. Each test was
//! first committed asserting the unsafe behaviour (`results/2026-12-07-5260c7c/`) and now asserts
//! the fix; each refusal uses no leaf.

use pqaa_signer::frame::{FrameTx, RotationContext};
use serde_json::Value;

fn cases() -> Vec<Value> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/phase8_r1_rotations.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn case(name: &str) -> Value {
    cases().into_iter().find(|c| c["name"] == name).unwrap()
}

fn word(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap()
}
/// The signer's context for a fixture case: its --retiring-key, --recovery-floor and the
/// recovery key's I (slot 3's).
fn ctx(c: &Value) -> RotationContext {
    let rec = word(&c["recoveryKey"]);
    RotationContext {
        retiring_key: word(&c["retiringKey"]),
        recovery_floor: c["recoveryFloor"].as_u64().unwrap() as u32,
        recovery_id: rec[8..24].try_into().unwrap(),
    }
}

fn pqaa(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap()
}

/// A key (H5/W2, the fixture's entry length 4464) with a witness: a recovery key, or an
/// operational frame key with K = 4 and n0 = 0.
struct Key {
    tmp: tempfile::TempDir,
    n: std::cell::Cell<u32>,
}

impl Key {
    fn new(kind: &[&str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (d, w) = (tmp.path().join("k"), tmp.path().join("w"));
        let mut args =
            vec!["keygen", "--dir", d.to_str().unwrap(), "--witness", w.to_str().unwrap()];
        args.extend_from_slice(&["--lms", "H5", "--ots", "W2"]);
        args.extend_from_slice(kind);
        let out = pqaa(&args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        Key { tmp, n: std::cell::Cell::new(0) }
    }
    /// `frame-sign --tx` with `extra` arguments: Ok(output JSON) or Err(stderr).
    fn sign(&self, tx: &Value, extra: &[&str]) -> Result<Value, String> {
        let p = self.tmp.path().join(format!("tx{}.json", self.n.get()));
        self.n.set(self.n.get() + 1);
        std::fs::write(&p, tx.to_string()).unwrap();
        let (d, w) = (self.tmp.path().join("k"), self.tmp.path().join("w"));
        let mut args = vec!["frame-sign", "--dir", d.to_str().unwrap()];
        args.extend_from_slice(&["--witness", w.to_str().unwrap(), "--tx", p.to_str().unwrap()]);
        args.extend_from_slice(extra);
        let out = pqaa(&args);
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        Ok(serde_json::from_slice(&out.stdout).unwrap())
    }
    fn next_leaf(&self) -> u64 {
        let (d, w) = (self.tmp.path().join("k"), self.tmp.path().join("w"));
        let out = pqaa(&["status", "--dir", d.to_str().unwrap(), "--witness", w.to_str().unwrap()]);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["next"].as_u64().unwrap()
    }
}

/// The fixture agrees with itself: every case's EELS verdict on R and RB matches its category.
#[test]
fn r1_fixture_verdicts_match_categories() {
    for c in cases() {
        let want = match c["category"].as_str().unwrap() {
            "accept" | "stricter" => "rotated",
            "reject" | "residual" => "rejected",
            other => panic!("category {other}"),
        };
        assert_eq!(
            (c["eelsR"].as_str(), c["eelsRB"].as_str()),
            (Some(want), Some(want)),
            "{}",
            c["name"]
        );
    }
}

/// R1 and R5: `check_rotation` refuses every rotation the account rejects for a reason the
/// signer can see, signs every one it accepts, and refuses the two "stricter" cases, each with its
/// reason: one slot's state gas after a rotation (the signer cannot see slot 2, design option
/// A1), and an expiry verifier frame (R19). The two "residual" cases (the retired-tree set; a
/// well-formed but wrong retiring key) are accepted: the signer cannot see them (documented).
#[test]
fn r1_check_rotation_refuses_what_the_account_rejects() {
    let mut counts = std::collections::BTreeMap::<String, u32>::new();
    for c in cases() {
        let name = c["name"].as_str().unwrap();
        let cat = c["category"].as_str().unwrap();
        let tx = FrameTx::from_json(&c["tx"].to_string()).unwrap();
        let r = tx.check_rotation(&ctx(&c));
        match cat {
            "accept" | "residual" => assert_eq!(r, Ok(()), "{name}"),
            "reject" => assert!(r.is_err(), "{name}: refused"),
            "stricter" => {
                let e = r.expect_err(name);
                let why =
                    if name == "expiry_verifier_frame" { "with a deadline" } else { "state gas" };
                assert!(e.contains(why), "{name}: {e}");
            }
            other => panic!("{other}"),
        }
        *counts.entry(cat.to_string()).or_insert(0) += 1;
    }
    assert_eq!(counts["reject"], 31);
    assert_eq!(counts["accept"], 9);
    assert_eq!(counts["stricter"], 2);
}

/// R1 through the CLI: the rotations are refused, and no leaf is used; a rotation the account
/// accepts is then signed at leaf 0.
#[test]
fn r1_cli_refuses_rotations_the_account_rejects_without_using_a_leaf() {
    let k = Key::new(&["--recovery"]);
    for name in
        ["rotate_exec_gas_57999", "new_key_lms_type_4", "frame0_flags_1", "expiry_verifier_frame"]
    {
        let c = case(name);
        let r = k.sign(
            &c["tx"],
            &["--recovery-floor", "0", "--retiring-key", c["retiringKey"].as_str().unwrap()],
        );
        let e = r.expect_err(name);
        assert!(e.contains("not a rotation the account accepts"), "{name}: {e}");
    }
    assert_eq!(k.next_leaf(), 0, "no leaf used");
    let c = case("control");
    let v = k.sign(
        &c["tx"],
        &["--recovery-floor", "0", "--retiring-key", c["retiringKey"].as_str().unwrap()],
    );
    assert_eq!(v.unwrap()["leaf"], 0);
}

/// R5: an all-zero `--retiring-key` (never an account's slot 0) is refused; no leaf is used.
#[test]
fn r5_cli_refuses_a_malformed_retiring_key() {
    let k = Key::new(&["--recovery"]);
    let c = case("retiring_key_zero");
    let zero = format!("0x{}", "00".repeat(32));
    assert_eq!(c["retiringKey"], zero);
    let e = k.sign(&c["tx"], &["--recovery-floor", "0", "--retiring-key", &zero]).unwrap_err();
    assert!(e.contains("--retiring-key"), "{e}");
    assert_eq!(k.next_leaf(), 0);
}

/// R6: `--n0` is refused on the recovery path; no leaf is used.
#[test]
fn r6_cli_refuses_n0_on_the_recovery_path() {
    let k = Key::new(&["--recovery"]);
    let c = case("control");
    let r = c["retiringKey"].as_str().unwrap();
    let e = k
        .sign(&c["tx"], &["--recovery-floor", "0", "--retiring-key", r, "--n0", "12345"])
        .unwrap_err();
    assert!(e.contains("--n0"), "{e}");
    assert_eq!(k.next_leaf(), 0);
}

/// R7: an operational key refuses a transaction whose VERIFY data is `RECOVERY_TAG || cap`. R and
/// RB send 64-byte VERIFY data to the recovery path, which verifies under the recovery key, so the
/// signature could never verify there. No leaf is used.
#[test]
fn r7_cli_operational_key_refuses_a_rotation_shaped_transaction() {
    let k = Key::new(&["--frame-k", "4", "--frame-n0", "0"]);
    let before = k.next_leaf();
    let c = case("control");
    let e = k.sign(&c["tx"], &["--strategy", "a"]).unwrap_err();
    assert!(e.contains("RECOVERY_TAG"), "{e}");
    assert_eq!(k.next_leaf(), before);
}
