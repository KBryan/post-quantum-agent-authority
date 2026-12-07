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
//! `frame/phase8_r1_cases.py` with each one's verdict on EELS (52ca492) against R and RB. Every
//! test here asserts today's UNSAFE behaviour; the fix must flip each.

use pqaa_signer::frame::FrameTx;
use serde_json::Value;

fn cases() -> Vec<Value> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/phase8_r1_rotations.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn case(name: &str) -> Value {
    cases().into_iter().find(|c| c["name"] == name).unwrap()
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

/// R1: `check_rotation` accepts every rotation the account rejects for a reason in the
/// transaction itself (the new key, the rotate frame's gas, frame 0's approval scope).
#[test]
fn r1_check_rotation_accepts_rotations_the_account_rejects() {
    let mut accepted_but_rejected_on_chain = Vec::new();
    let mut tx_level = 0;
    for c in cases() {
        let name = c["name"].as_str().unwrap();
        let tx = FrameTx::from_json(&c["tx"].to_string()).unwrap();
        let r = tx.check_rotation();
        match c["category"].as_str().unwrap() {
            "accept" | "stricter" => assert!(r.is_ok(), "{name}: {r:?}"),
            // The retiring-key cases are R5's (the check does not see --retiring-key).
            "reject" if !name.starts_with("retiring_key") => {
                tx_level += 1;
                if r.is_ok() {
                    accepted_but_rejected_on_chain.push(name.to_string());
                }
            }
            _ => {}
        }
    }
    assert!(tx_level >= 16);
    assert_eq!(
        accepted_but_rejected_on_chain.len(),
        tx_level,
        "UNSAFE (R1, open): check_rotation accepts every one: {accepted_but_rejected_on_chain:?}"
    );
}

/// R1 through the CLI: each such rotation takes a recovery leaf.
#[test]
fn r1_cli_spends_recovery_leaves_on_rotations_the_account_rejects() {
    let k = Key::new(&["--recovery"]);
    for (i, name) in
        ["rotate_exec_gas_57999", "new_key_lms_type_4", "frame0_flags_1"].iter().enumerate()
    {
        let c = case(name);
        let r = k.sign(
            &c["tx"],
            &["--recovery-floor", "0", "--retiring-key", c["retiringKey"].as_str().unwrap()],
        );
        let v = r.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(v["leaf"], i as u64, "UNSAFE (R1, open): {name} signed at a new leaf");
    }
    assert_eq!(k.next_leaf(), 3);
}

/// R5: an all-zero `--retiring-key` (never an account's slot 0) is signed.
#[test]
fn r5_cli_signs_for_a_malformed_retiring_key() {
    let k = Key::new(&["--recovery"]);
    let c = case("retiring_key_zero");
    let zero = format!("0x{}", "00".repeat(32));
    assert_eq!(c["retiringKey"], zero);
    let v = k.sign(&c["tx"], &["--recovery-floor", "0", "--retiring-key", &zero]).unwrap();
    assert_eq!(v["leaf"], 0, "UNSAFE (R5, open): signed for an all-zero retiring key");
}

/// R6: `--n0` is accepted on the recovery path, where it means nothing.
#[test]
fn r6_cli_ignores_n0_on_the_recovery_path() {
    let k = Key::new(&["--recovery"]);
    let c = case("control");
    let r = c["retiringKey"].as_str().unwrap();
    let v = k.sign(&c["tx"], &["--recovery-floor", "0", "--retiring-key", r, "--n0", "12345"]);
    assert!(v.is_ok(), "UNSAFE (R6, open): --n0 is accepted and ignored: {v:?}");
}

/// R7: an operational key signs (strategy a) a transaction whose VERIFY data is
/// `RECOVERY_TAG || cap`. R and RB send 64-byte VERIFY data to the recovery path, which verifies
/// under the recovery key, so the signature can never verify there.
#[test]
fn r7_cli_operational_key_signs_a_rotation_shaped_transaction() {
    let k = Key::new(&["--frame-k", "4", "--frame-n0", "0"]);
    let c = case("control");
    let v = k.sign(&c["tx"], &["--strategy", "a"]).unwrap();
    assert_eq!(v["leaf"], 4, "UNSAFE (R7, open): signed at nonce 1's first leaf");
}
