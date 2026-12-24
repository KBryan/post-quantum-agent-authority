//! The committed Foundry vector file is reproducible and correct, and the CLI agrees with
//! the library.

use pqaa_signer::eip712;
use pqaa_signer::lms::hss_verify;
use pqaa_signer::vectors;
use serde_json::Value;
use std::process::Command;

const COMMITTED: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../contracts/test/vectors/rust-lms.json");

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
}

fn pqaa(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap();
    let text = if out.status.success() { out.stdout } else { out.stderr };
    (out.status.code().unwrap(), serde_json::from_slice(&text).unwrap())
}

#[test]
fn committed_vectors_are_up_to_date() {
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(COMMITTED).unwrap())
        .expect("contracts/test/vectors/rust-lms.json");
    assert!(
        committed == vectors::generate(),
        "rust-lms.json is stale: run `pqaa vectors --out ../contracts/test/vectors/rust-lms.json`"
    );
}

#[test]
fn vectors_verify_under_both_implementations() {
    let v = vectors::generate();
    let mut n = 0;
    for k in v["lms"].as_array().unwrap() {
        let pk = bytes(&k["publicKey"]);
        assert_eq!(bytes(&k["keyId"]), eip712::key_id(&pk));
        for s in k["signatures"].as_array().unwrap() {
            let (m, sig) = (bytes(&s["message"]), bytes(&s["signature"]));
            let r = hss_verify(&pk, &m, &sig).unwrap();
            assert_eq!(r.levels[0].0 as u64, s["q"].as_u64().unwrap());
            assert!(hbs_lms::verify::<hbs_lms::Sha256_256>(&m, &sig, &pk).is_ok());
            n += 1;
        }
    }
    assert_eq!(n, 28);
    let mut hbs_accepts = Vec::new();
    for neg in v["negative"].as_array().unwrap() {
        let (pk, m, sig) =
            (bytes(&neg["publicKey"]), bytes(&neg["message"]), bytes(&neg["signature"]));
        assert!(hss_verify(&pk, &m, &sig).is_err(), "{}", neg["name"]);
        let theirs = std::panic::catch_unwind(|| {
            hbs_lms::verify::<hbs_lms::Sha256_256>(&m, &sig, &pk).is_ok()
        });
        if theirs.ok() == Some(true) {
            hbs_accepts.push(neg["name"].as_str().unwrap().to_string());
        }
    }
    // Known deviation of hbs-lms 0.1.1: it ignores trailing bytes after the signature and
    // after the public key; it also panics on several truncated inputs (caught above). Spec
    // §3.2 rule 1 requires rejecting them (and both our verifier and LmsVerifier.sol do).
    assert_eq!(hbs_accepts, ["sig_trailing_byte", "pk_trailing_byte"]);
}

#[test]
fn cli_digests_match_kats() {
    let v = vectors::generate();
    for dom in v["eip712"]["domains"].as_array().unwrap() {
        let s = |x: &Value| match x {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let chain = s(&dom["chainId"]);
        let acct = s(&dom["verifyingContract"]);
        let ops = &dom["ops"];
        let base = |op: &str, o: &Value| -> Vec<String> {
            ["digest", op, "--chain-id", &chain, "--account", &acct, "--grant-id"]
                .iter()
                .map(|x| x.to_string())
                .chain([s(&o["grantId"]), "--nonce".into(), s(&o["nonce"])])
                .chain(["--deadline".into(), s(&o["deadline"])])
                .collect()
        };
        let mut cases: Vec<(&str, Vec<String>)> = Vec::new();
        for name in ["execute", "executeEmptyDataMaxValues"] {
            let o = &ops[name];
            let mut a = base("execute", o);
            for (f, k) in [("--target", "target"), ("--value", "value"), ("--data", "data")] {
                a.extend([f.into(), s(&o[k])]);
            }
            a.extend(["--call-gas".into(), s(&o["callGas"])]);
            cases.push((name, a));
        }
        let o = &ops["approveTyped"];
        let mut a = base("approve", o);
        for (f, k) in [
            ("--domain-separator", "domainSeparator"),
            ("--type-hash", "typeHash"),
            ("--encoded-data", "encodedData"),
            ("--approval-expiry", "approvalExpiry"),
        ] {
            a.extend([f.into(), s(&o[k])]);
        }
        cases.push(("approveTyped", a));
        let o = &ops["grant"];
        let mut a = base("grant", o);
        for (f, k) in [
            ("--delegate-key-id", "delegateKeyId"),
            ("--scope-root", "scopeRoot"),
            ("--max-value-per-call", "maxValuePerCall"),
            ("--value-budget", "valueBudget"),
            ("--max-uses", "maxUses"),
            ("--valid-after", "validAfter"),
            ("--valid-until", "validUntil"),
        ] {
            a.extend([f.into(), s(&o[k])]);
        }
        cases.push(("grant", a));
        let o = &ops["revoke"];
        let mut a = base("revoke", o);
        a.extend(["--target-grant-id".into(), s(&o["targetGrantId"])]);
        cases.push(("revoke", a));
        let o = &ops["rotate"];
        let mut a = base("rotate", o);
        a.extend(["--new-key-id".into(), s(&o["newKeyId"])]);
        cases.push(("rotate", a));
        let o = &ops["invalidate"];
        let mut a = base("invalidate", o);
        let targets: Vec<String> = o["targetNonces"].as_array().unwrap().iter().map(s).collect();
        a.extend(["--target-nonces".into(), targets.join(",")]);
        cases.push(("invalidate", a));

        for (name, args) in cases {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let (code, out) = pqaa(&args);
            assert_eq!(code, 0, "{name}: {out}");
            assert_eq!(out["digest"], ops[name]["digest"], "{name}");
            assert_eq!(out["structHash"], ops[name]["structHash"], "{name}");
            assert_eq!(out["domainSeparator"], dom["domainSeparator"], "{name}");
            if name == "approveTyped" {
                assert_eq!(out["approvalDigest"], ops[name]["approvalDigest"]);
            }
        }
    }
}

#[test]
fn cli_end_to_end_and_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("k");
    let wit = tmp.path().join("w");
    let (d, w) = (dir.to_str().unwrap(), wit.to_str().unwrap());
    let (c, kg) = pqaa(&["keygen", "--dir", d, "--lms", "H5", "--ots", "W8", "--witness", w]);
    assert_eq!(c, 0);
    assert_eq!((kg["h"].as_u64(), kg["w"].as_u64()), (Some(5), Some(8)));
    let (_, pk) = pqaa(&["pubkey", "--dir", d]);
    assert_eq!(pk["publicKey"], kg["publicKey"]);
    let (_, kid) = pqaa(&["keyid", "--public-key", kg["publicKey"].as_str().unwrap()]);
    assert_eq!(kid["keyId"], kg["keyId"]);

    let (_, r) = pqaa(&["reserve", "--dir", d]);
    let leaf = r["leaf"].to_string();
    let digest = format!("0x{}", "11".repeat(32));
    let (c, s) = pqaa(&["sign", "--dir", d, "--leaf", &leaf, "--digest", &digest]);
    assert_eq!(c, 0);
    let sig = s["signature"].as_str().unwrap();
    let pkx = kg["publicKey"].as_str().unwrap();
    let (_, v) = pqaa(&["verify", "--public-key", pkx, "--digest", &digest, "--signature", sig]);
    assert_eq!((v["valid"].as_bool(), v["index"].as_str()), (Some(true), Some("0")));
    let other = format!("0x{}", "22".repeat(32));
    let (_, v) = pqaa(&["verify", "--public-key", pkx, "--digest", &other, "--signature", sig]);
    assert_eq!(v["valid"].as_bool(), Some(false));

    // Reuse of the leaf for another digest is refused with an explicit error.
    let (c, e) = pqaa(&["sign", "--dir", d, "--leaf", &leaf, "--digest", &other]);
    assert_eq!(c, 1);
    assert!(e["error"].as_str().unwrap().contains("cannot bind leaf 0"), "{e}");
    // Same digest again: idempotent, identical bytes.
    let (_, s2) = pqaa(&["sign", "--dir", d, "--leaf", &leaf, "--digest", &digest]);
    assert_eq!(s2["signature"], s["signature"]);
    // Usage errors exit 2.
    assert_eq!(pqaa(&["sign", "--dir", d, "--leaf", "1", "--digest", "0x1234"]).0, 2);
    assert_eq!(pqaa(&["keygen", "--dir", d, "--lms", "H7"]).0, 2);
    assert_eq!(pqaa(&["frobnicate"]).0, 2);
    // keygen refuses to overwrite (given a witness, so that is what it refuses).
    let (c, e) = pqaa(&["keygen", "--dir", d, "--witness", w]);
    assert_eq!(c, 1);
    assert!(e["error"].as_str().unwrap().contains("refusing to overwrite"), "{e}");
    // sync + status.
    let (_, sy) = pqaa(&["sync", "--dir", d, "--max-used-nonce", "4", "--skip-leaves", "4"]);
    assert_eq!(sy["next"].as_u64(), Some(5));
    let (_, st) = pqaa(&["status", "--dir", d]);
    assert_eq!(st["next"].as_u64(), Some(5));
    assert_eq!(st["replicas"].as_array().unwrap().len(), 2);
}

/// Both replicas' key files.
fn key_files(dirs: [&str; 2]) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut v: Vec<_> = dirs
        .iter()
        .flat_map(|d| std::fs::read_dir(d).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
        .collect();
    v.sort();
    v
}

/// `sync` with a wrong nonce burnt the key: every leaf up to it, for good. The number to state is
/// the one `sync` prints as `burnt`: free leaves and reserved ones, whose nonces the account would
/// still accept.
#[test]
fn cli_sync_burns_nothing_unasked() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, w) = (tmp.path().join("k"), tmp.path().join("w"));
    let (d, w) = (d.to_str().unwrap(), w.to_str().unwrap());
    let (c, e) = pqaa(&["keygen", "--dir", d, "--witness", w, "--lms", "H5", "--ots", "W4"]);
    assert_eq!(c, 0, "{e}");
    let digest = format!("0x{}", "11".repeat(32));
    for leaf in ["0", "1"] {
        assert_eq!(pqaa(&["reserve", "--dir", d]).1["leaf"].to_string().trim_matches('"'), leaf);
    }
    assert_eq!(pqaa(&["sign", "--dir", d, "--leaf", "0", "--digest", &digest]).0, 0);
    let before = key_files([d, w]);
    let sync = |nonce: &str, extra: &[&str]| {
        pqaa(&[&["sync", "--dir", d, "--max-used-nonce", nonce], extra].concat())
    };
    // Leaf 1 is reserved, 2 to 30 are free.
    let (c, e) = sync("30", &[]);
    assert_eq!(c, 1, "the sync burnt the key: {e}");
    let e = e["error"].as_str().unwrap();
    assert!(e.contains("burn 30 leaves") && e.contains("--skip-leaves 30"), "{e}");
    assert!(e.contains("sign nothing"), "a store behind the chain must not go on: {e}");
    assert_eq!(sync("1", &[]).0, 1, "a reserved leaf alone counts");
    for stated in ["0", "29", "31", "4294967295"] {
        assert_eq!(sync("30", &["--skip-leaves", stated]).0, 1, "{stated}");
    }
    assert!(key_files([d, w]) == before, "a refusal wrote to the key store");
    // The usual sync: every nonce up to the last used one was signed here.
    let (c, v) = sync("0", &[]);
    assert_eq!((c, v["next"].as_u64(), v["burnt"].as_u64()), (0, Some(2), Some(0)), "{v}");
    assert_eq!(sync("0", &["--skip-leaves", "1"]).0, 1);
    let (c, v) = sync("30", &["--skip-leaves", "30"]);
    assert_eq!((c, v["next"].as_u64(), v["burnt"].as_u64()), (0, Some(31), Some(30)), "{v}");
}
