//! G5 option 3: the recovery digest `Drec` (docs/phase8-g5-option3-design.md) against the
//! Python reference (frame/recovery_digest.py), and the rotation shape a recovery signer
//! accepts. The on-chain encoders are checked against the same reference on EELS by
//! frame/eels_rotation.py and frame/eels_phase8_g5.py, and against this code end to end by
//! frame/rust_signer_e2e.py.

use pqaa_signer::frame::{FrameTx, RotationContext, RECOVERY_DIGEST_TAG};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("data/frame_recovery_digest.json")).expect("vectors")
}

/// The signer's context for a vector: its retiring key, floor 0, and a recovery `I` no vector
/// installs.
fn ctx(retiring: [u8; 32]) -> RotationContext {
    RotationContext { retiring_key: retiring, recovery_floor: 0, recovery_id: [0xee; 16] }
}

fn parse(c: &serde_json::Value) -> (FrameTx, [u8; 32]) {
    let tx = FrameTx::from_json(&c["tx"].to_string()).expect("parse");
    let r = hex::decode(c["retiring"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    (tx, r.try_into().unwrap())
}

#[test]
fn drec_matches_reference() {
    let v = vectors();
    assert_eq!(v["tagRec"].as_str().unwrap(), format!("0x{}", hex::encode(RECOVERY_DIGEST_TAG)));
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 13);
    for c in cases {
        let (tx, retiring) = parse(c);
        let got = format!("0x{}", hex::encode(tx.recovery_digest(&retiring).expect("drec")));
        assert_eq!(got, c["drec"].as_str().unwrap(), "case {}", c["name"]);
        // Every vector is a rotation the signer accepts, except the all-zero retiring key, which
        // is never an account's slot 0 (review finding R5): a Drec vector, but not signed.
        if retiring == [0; 32] {
            let e = tx.check_rotation(&ctx(retiring)).expect_err("zero retiring key");
            assert!(e.contains("--retiring-key"), "{e}");
        } else {
            assert_eq!(tx.check_rotation(&ctx(retiring)), Ok(()), "case {}", c["name"]);
        }
    }
}

/// `Drec` leaves out the nonce and the fees: the same rotation at another nonce or fee is the
/// same digest, so the store re-signs the leaf it bound. Changing the retiring key changes it.
#[test]
fn drec_has_no_nonce_or_fee_and_names_the_retiring_key() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    let base = cases.iter().find(|c| c["name"] == "rotation").unwrap();
    let (tx, k0) = parse(base);
    let d0 = tx.recovery_digest(&k0).unwrap();
    for nonce in [0u64, 1, 33, 1 << 40] {
        let mut t = tx.clone();
        t.nonce = nonce;
        t.max_fee[31] ^= 1;
        t.max_priority_fee_per_gas[0] = 1;
        assert_eq!(t.recovery_digest(&k0).unwrap(), d0, "nonce {nonce}");
    }
    let mut k1 = k0;
    k1[31] ^= 1;
    assert_ne!(tx.recovery_digest(&k1).unwrap(), d0);
    // Not D: another tag, and slot 0 in place of the nonce.
    assert_ne!(tx.fee_agnostic_digest().unwrap(), d0);
    for c in cases.iter().filter(|c| !c["sameAs"].is_null()) {
        let (t, r) = parse(c);
        assert_eq!(t.recovery_digest(&r).unwrap(), d0, "{}", c["name"]);
    }
}

/// What a recovery signer refuses before it uses a leaf.
#[test]
fn rotation_refusals() {
    let v = vectors();
    let (ok, k) =
        parse(v["cases"].as_array().unwrap().iter().find(|c| c["name"] == "rotation").unwrap());
    let (sponsored, ks) = parse(
        v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "sponsored_rotation_secp_entry")
            .unwrap(),
    );
    assert_eq!(sponsored.check_rotation(&ctx(ks)), Ok(()), "a protocol-validated entry 1 is kept");
    let refused = |f: &dyn Fn(&mut FrameTx), why: &str| {
        let mut t = ok.clone();
        f(&mut t);
        let e = t.check_rotation(&ctx(k)).expect_err(why);
        assert!(e.contains(why), "{why}: {e}");
    };
    // The 32-byte recovery frame of before G5 option 3.
    refused(&|t| t.frames[0].data.truncate(32), "RECOVERY_TAG || cap");
    refused(&|t| t.frames[0].data[0] ^= 1, "RECOVERY_TAG || cap");
    refused(&|t| t.frames[0].data.push(0), "RECOVERY_TAG || cap");
    // maxFee above the cap; at the cap is accepted.
    let mut at_cap = ok.clone();
    at_cap.max_fee = at_cap.recovery_cap().unwrap();
    assert_eq!(at_cap.check_rotation(&ctx(k)), Ok(()));
    refused(
        &|t| {
            t.max_fee = t.recovery_cap().unwrap();
            t.max_fee[31] += 1;
        },
        "above the cap",
    );
    // An ARBITRARY entry after entry 0, with or without a msg (S1b on the recovery path).
    for msg in [Vec::new(), vec![0x11; 32]] {
        refused(
            &|t| {
                let mut e = t.signatures[0].clone();
                e.msg = msg.clone();
                if !e.msg.is_empty() {
                    e.signature = pqaa_signer::frame::SignatureBytes::Raw(vec![0xaa; 8]);
                }
                t.signatures.push(e);
            },
            "ARBITRARY",
        );
    }
}

// ---------------------------------------------------------------------------------------
// `pqaa frame-sign --recovery-floor F --retiring-key K --tx FILE`
// ---------------------------------------------------------------------------------------

fn pqaa(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap()
}

/// A recovery key (H5/W2, the vectors' entry length 4464) with a witness, and a writer of
/// rotation files into its temporary directory.
struct Rec {
    tmp: tempfile::TempDir,
    n: std::cell::Cell<u32>,
}

impl Rec {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (d, w) = (tmp.path().join("r"), tmp.path().join("w"));
        let out = pqaa(&[
            "keygen",
            "--dir",
            d.to_str().unwrap(),
            "--witness",
            w.to_str().unwrap(),
            "--lms",
            "H5",
            "--ots",
            "W2",
            "--recovery",
        ]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        Rec { tmp, n: std::cell::Cell::new(0) }
    }

    /// Signs `tx` (JSON) for `retiring`: Ok((leaf, reused, signature)) or Err(stderr).
    fn sign(&self, tx: &serde_json::Value, retiring: &str) -> Result<(u64, bool, String), String> {
        self.sign_at(tx, retiring, "0", &[])
    }

    fn sign_at(
        &self,
        tx: &serde_json::Value,
        retiring: &str,
        floor: &str,
        extra: &[&str],
    ) -> Result<(u64, bool, String), String> {
        let p = self.tmp.path().join(format!("tx{}.json", self.n.get()));
        self.n.set(self.n.get() + 1);
        std::fs::write(&p, tx.to_string()).unwrap();
        let (d, w) = (self.tmp.path().join("r"), self.tmp.path().join("w"));
        let mut args = vec![
            "frame-sign",
            "--dir",
            d.to_str().unwrap(),
            "--witness",
            w.to_str().unwrap(),
            "--recovery-floor",
            floor,
            "--retiring-key",
            retiring,
            "--tx",
            p.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        let out = pqaa(&args);
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        Ok((
            v["leaf"].as_u64().unwrap(),
            v["reused"].as_bool().unwrap(),
            v["signature"].as_str().unwrap().to_string(),
        ))
    }

    /// `frame-sync --recovery-floor`: Ok((next, burnt)) or Err(stderr).
    fn sync(&self, floor: &str, extra: &[&str]) -> Result<(u64, u64), String> {
        let (d, w) = (self.tmp.path().join("r"), self.tmp.path().join("w"));
        let mut args = vec!["frame-sync", "--dir", d.to_str().unwrap()];
        args.extend_from_slice(&["--witness", w.to_str().unwrap(), "--recovery-floor", floor]);
        args.extend_from_slice(extra);
        let out = pqaa(&args);
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        Ok((v["next"].as_u64().unwrap(), v["burnt"].as_u64().unwrap()))
    }

    /// The key files of both replicas.
    fn files(&self) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut v: Vec<_> = ["r", "w"]
            .iter()
            .flat_map(|d| std::fs::read_dir(self.tmp.path().join(d)).unwrap())
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
            .collect();
        v.sort();
        v
    }

    fn next_leaf(&self) -> u64 {
        let d = self.tmp.path().join("r");
        let w = self.tmp.path().join("w");
        let out = pqaa(&["status", "--dir", d.to_str().unwrap(), "--witness", w.to_str().unwrap()]);
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        v["next"].as_u64().unwrap()
    }
}

fn case(name: &str) -> (serde_json::Value, String) {
    let v = vectors();
    let c = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap().clone();
    (c["tx"].clone(), c["retiring"].as_str().unwrap().to_string())
}

/// Another retiring key: another digit of `I`.
fn other_key(k0: &str) -> String {
    let flip = if &k0[49..50] == "0" { "1" } else { "0" };
    format!("{}{flip}{}", &k0[..49], &k0[50..])
}

/// G5: the race of docs/phase5-review-findings.md G5. The same rotation re-sent at 32 nonces
/// and at other fees is one Drec, so it is signed once, at leaf 0, and every request after the
/// first returns those bytes (`reused`). Before G5 option 3 each nonce was a new canonical
/// hash and took the next leaf, which spent the 32-leaf tree.
#[test]
fn cli_rotation_resent_at_other_nonces_and_fees_reuses_leaf_0() {
    let r = Rec::new();
    let (tx, k0) = case("rotation");
    let (leaf, reused, sig) = r.sign(&tx, &k0).unwrap();
    assert_eq!((leaf, reused), (0, false));
    for nonce in 3..35u64 {
        let mut t = tx.clone();
        t["nonce"] = nonce.into();
        t["maxPriorityFeePerGas"] = format!("{:#x}", nonce).into();
        assert_eq!(r.sign(&t, &k0).unwrap(), (0, true, sig.clone()), "nonce {nonce}");
    }
    // A new epoch (another retiring key) is another Drec: the next leaf. The last digit of I
    // (hex digits 18..50 after "0x") changes; the low 8 bytes stay zero.
    let k1 = other_key(&k0);
    assert_eq!(r.sign(&tx, &k1).unwrap().0, 1);
    assert_eq!(r.next_leaf(), 2);
}

/// What the signer refuses before using a leaf: the old 32-byte recovery frame, maxFee above
/// the cap, an ARBITRARY entry after entry 0, a missing or malformed retiring key, --sig-hash.
#[test]
fn cli_refusals_use_no_leaf() {
    let r = Rec::new();
    let (tx, k0) = case("rotation");
    let mut old_frame = tx.clone();
    let d = old_frame["frames"][0]["data"].as_str().unwrap()[..66].to_string();
    old_frame["frames"][0]["data"] = d.into();
    assert!(r.sign(&old_frame, &k0).unwrap_err().contains("RECOVERY_TAG || cap"));
    let mut over = tx.clone();
    over["maxFee"] = format!("{:#x}", 10u128.pow(17) + 1).into();
    assert!(r.sign(&over, &k0).unwrap_err().contains("above the cap"));
    let mut arb = tx.clone();
    arb["signatures"].as_array_mut().unwrap().push(serde_json::json!(
        {"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": 8}));
    assert!(r.sign(&arb, &k0).unwrap_err().contains("ARBITRARY"));
    assert!(r.sign(&tx, "0x01").is_err());
    let d = r.tmp.path().join("r");
    let out = pqaa(&[
        "frame-sign",
        "--dir",
        d.to_str().unwrap(),
        "--recovery-floor",
        "0",
        "--sig-hash",
        &format!("0x{}", "11".repeat(32)),
    ]);
    assert!(!out.status.success());
    assert_eq!(r.next_leaf(), 0, "no refusal used a leaf");
    assert_eq!(r.sign(&tx, &k0).unwrap().0, 0, "control: the rotation itself is signed at leaf 0");
}

/// A wrong floor burnt the recovery key: every leaf below it, for good.
#[test]
fn cli_a_floor_above_next_burns_nothing_unasked() {
    let r = Rec::new();
    let (tx, k0) = case("rotation");
    let k1 = other_key(&k0);
    assert_eq!(r.sign(&tx, &k0).unwrap().0, 0);
    let before = r.files();
    let sign = |floor: &str, extra: &[&str]| r.sign_at(&tx, &k1, floor, extra).map(|v| v.0);
    let sync = |floor: &str, extra: &[&str]| r.sync(floor, extra).map(|v| v.0);
    for (what, floor, leaves, e) in [
        ("sign", "31", 30, sign("31", &[])),
        ("sync", "31", 30, sync("31", &[])),
        ("sync past the tree", "4294967295", 31, sync("4294967295", &[])),
    ] {
        let e = e.expect_err(&format!("{what}: floor {floor} burnt {leaves} leaves"));
        assert!(e.contains(&format!("burn {leaves} unused leaves")), "{what}: {e}");
        assert!(e.contains(&format!("--skip-leaves {leaves}")), "{what}: {e}");
    }
    assert!(r.files() == before, "a refusal wrote to the key store");
}

/// The exact number is accepted, any other refused. A signed rotation at or above the floor signs
/// again whatever is stated, and a floor the key has already reached needs no option.
#[test]
fn cli_accepts_the_exact_leaf_skip_only() {
    let r = Rec::new();
    let (tx, k0) = case("rotation");
    let k1 = other_key(&k0);
    let first = r.sign(&tx, &k0).unwrap();
    // The usual sync, once the rotation at leaf 0 is final.
    assert_eq!(r.sync("1", &[]).unwrap(), (1, 0));
    let before = r.files();
    for stated in ["0", "3", "5", "4294967295"] {
        let e = r.sign_at(&tx, &k1, "5", &["--skip-leaves", stated]).unwrap_err();
        assert!(e.contains("burn 4 unused leaves"), "{stated}: {e}");
        let e = r.sync("5", &["--skip-leaves", stated]).unwrap_err();
        assert!(e.contains("burn 4 unused leaves"), "{stated}: {e}");
    }
    assert!(r.sync("1", &["--skip-leaves", "1"]).unwrap_err().contains("burn 0 unused leaves"));
    assert!(r
        .sign_at(&tx, &k1, "32", &["--skip-leaves", "31"])
        .unwrap_err()
        .contains("no free leaf"));
    // The options are not interchangeable: a usage error, not silently ignored.
    assert!(r.sync("5", &["--skip-windows", "4"]).unwrap_err().contains("use --skip-leaves"));
    let d = r.tmp.path().join("r");
    for by in [
        &["frame-sync", "--account-nonce", "5"][..],
        &["frame-sign", "--nonce", "5", "--sig-hash", "0x00"],
    ] {
        let args = [by, &["--dir", d.to_str().unwrap(), "--skip-leaves", "4"]].concat();
        let e = String::from_utf8(pqaa(&args).stderr).unwrap();
        assert!(e.contains("use --skip-windows"), "{e}");
    }
    let again = r.sign_at(&tx, &k0, "0", &["--skip-leaves", "4"]).unwrap();
    assert_eq!(again, (0, true, first.2));
    assert!(r.files() == before, "a refusal or signing again wrote to the key store");

    let (leaf, reused, sig) = r.sign_at(&tx, &k1, "5", &["--skip-leaves", "4"]).unwrap();
    assert_eq!((leaf, reused), (5, false));
    assert_eq!(r.sign_at(&tx, &k1, "5", &[]).unwrap(), (5, true, sig));
    assert_eq!(r.sync("9", &["--skip-leaves", "3"]).unwrap(), (9, 3));
}
