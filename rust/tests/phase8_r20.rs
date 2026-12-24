//! Review finding R20 (`docs/phase5-review-findings.md`): the recovery signer signed a rotation
//! whose frame 0 has too little execution gas, even 0, and spent a leaf on it. `Drec` commits to
//! that gas, so such a rotation can never land.
//!
//! Fixed: once the leaf is known and before it is bound, the signer computes the gas the recovery
//! VERIFY uses for exactly that signature and refuses a rotation with less. The numbers come from
//! EELS (52ca492): `tests/data/phase8_r20_gas.json`, written by `frame/phase8_r20_cases.py`.

use pqaa_signer::frame::FrameTx;
use pqaa_signer::lms::{LmsType, OtsType, PrivateKey};
use serde_json::{json, Value};

fn fixture() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/phase8_r20_gas.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap()
}

struct Case {
    name: String,
    tx: FrameTx,
    key: PrivateKey,
    leaf: u32,
    hashes: u32,
}

fn case(c: &Value) -> Case {
    let n = |f: &str| c[f].as_u64().unwrap() as u32;
    let key = PrivateKey::new(
        LmsType::from_code(n("lmsType")).unwrap(),
        OtsType::from_code(n("otsType")).unwrap(),
        bytes(&c["seed"]),
        bytes(&c["id"]),
    );
    let tx = FrameTx::from_json(&c["tx"].to_string()).unwrap();
    let digest = tx.recovery_digest(&bytes(&c["retiringKey"])).unwrap();
    let hashes = key.verifier_chain_hashes(n("leaf"), &digest);
    Case { name: c["name"].as_str().unwrap().into(), tx, key, leaf: n("leaf"), hashes }
}

/// The signer's number is the gas EELS used, to the unit: every LMS height and LM-OTS type, and
/// every shape of a rotation (sponsor, its signature entry and data, blob hashes).
#[test]
fn r20_the_computed_gas_is_the_gas_used() {
    let f = fixture();
    let cases = f["used"].as_array().unwrap();
    assert_eq!(cases.len(), 45);
    for c in cases {
        let k = case(c);
        let got = k.tx.recovery_verify_gas(k.key.lms, k.key.ots, k.leaf, k.hashes);
        assert_eq!(got, c["gasUsedR"].as_u64().unwrap(), "{}", k.name);
    }
}

/// A frame 0 with exactly that gas lands on EELS and is accepted; one unit less is rejected there
/// and refused here.
#[test]
fn r20_the_boundary_is_the_accounts() {
    let f = fixture();
    let cases = f["limits"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for c in cases {
        let k = case(c);
        let r = k.tx.check_recovery_verify_gas(k.key.lms, k.key.ots, k.leaf, k.hashes);
        assert_eq!(r.is_ok(), c["landsOnR"].as_bool().unwrap(), "{}: {r:?}", k.name);
    }
}

/// The most chain hashes is a bound over many digests, and is close: for W1 and W2 it is reached
/// only by digests nobody will find, so the test checks the bound's value, worked out by hand.
#[test]
fn r20_the_worst_case_bounds_every_signature() {
    // Every message digit 0: n * mask hashes, plus the checksum's chains for sum n * mask.
    // W1: sum 256 = 0b100000000: 256 + 8 = 264. W2: 384 = 1,2,0,0,0 in base 4: 384 + 12.
    // W4: 960 = 3,c,0: 960 + 30, but sum 959 = 3,b,f costs less; W8: 8160 = 1f,e0: 8160 + 255.
    for (ots, want) in
        [(OtsType::W1, 264), (OtsType::W2, 396), (OtsType::W4, 990), (OtsType::W8, 8415)]
    {
        assert_eq!(ots.max_verifier_chain_hashes(), want, "{ots:?}");
        let k = PrivateKey::new(LmsType::H5, ots, [7; 32], [9; 16]);
        for i in 0..2000u32 {
            assert!(k.verifier_chain_hashes(i % 32, &i.to_be_bytes()) <= want);
        }
    }
}

fn pqaa(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap()
}

/// Through the CLI: a rotation with too little gas in frame 0 is refused and uses no leaf; with
/// the amount the refusal names, it is signed at leaf 0. A digest already signed is signed again.
#[test]
fn r20_cli_refuses_too_little_gas_without_using_a_leaf() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, w) = (tmp.path().join("k"), tmp.path().join("w"));
    let (d, w) = (d.to_str().unwrap(), w.to_str().unwrap());
    let store = ["--dir", d, "--witness", w];
    let keygen = [&["keygen", "--lms", "H5", "--ots", "W2", "--recovery"][..], &store].concat();
    assert!(pqaa(&keygen).status.success());
    let next = || -> u64 {
        let out = pqaa(&[&["status"][..], &store].concat());
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["next"].as_u64().unwrap()
    };
    let f = fixture();
    let c = f["used"].as_array().unwrap().iter().find(|c| c["name"] == "H5_W2").unwrap().clone();
    let file = tmp.path().join("tx.json");
    let sign = |gas: u64| {
        let mut tx = c["tx"].clone();
        tx["frames"][0]["executionGas"] = json!(gas);
        std::fs::write(&file, tx.to_string()).unwrap();
        let retiring = c["retiringKey"].as_str().unwrap();
        let args = ["--recovery-floor", "0", "--retiring-key", retiring];
        let tx = ["--tx", file.to_str().unwrap()];
        pqaa(&[&["frame-sign"][..], &store, &args, &tx].concat())
    };
    let mut enough = 0;
    for gas in [0, 60_000] {
        let out = sign(gas);
        let e = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{gas}");
        assert!(e.contains(&format!("frame 0's execution gas {gas} is below")), "{e}");
        let at = e.find(" is enough for any").expect("names an amount");
        enough = e[..at].rsplit(' ').next().unwrap().parse().unwrap();
        assert_eq!(next(), 0, "no leaf used");
    }
    // H5/W2, two frames: 396 chain hashes and an odd node at every level.
    assert!((150_000..160_000).contains(&enough), "{enough}");
    for reused in [false, true] {
        let out = sign(enough);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!((&v["leaf"], &v["reused"]), (&json!(0), &json!(reused)));
    }
    assert_eq!(next(), 1);
}

/// The check runs once, for a new leaf. A digest already bound (here by a store that has no such
/// check, as before the fix) is signed again whatever the check says: its leaf is spent.
#[test]
fn r20_a_bound_digest_is_signed_again_without_the_check() {
    use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions};
    let tmp = tempfile::tempdir().unwrap();
    let mut opts = KeygenOptions::recovery(LmsType::H5, OtsType::W8);
    opts.witnesses = vec![tmp.path().join("w")];
    let ks = KeyStore::create_dir(&tmp.path().join("k"), &opts).unwrap();
    let no = |_: u32, _: u32| Err("no".to_string());
    let r = ks.recovery_sign_checked(0, 0, &[1; 32], no);
    assert!(matches!(r, Err(Error::RotationRefused(_))), "{r:?}");
    assert_eq!(ks.status().unwrap().next, 0);
    let (leaf, sig, _) = ks.recovery_sign(0, &[1; 32]).unwrap();
    assert_eq!(ks.recovery_sign_checked(0, 0, &[1; 32], no).unwrap(), (leaf, sig, true));
}
