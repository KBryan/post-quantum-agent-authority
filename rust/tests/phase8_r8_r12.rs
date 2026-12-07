//! Review findings R8 and R12 (Phase 8 stage 2 independent review; `docs/phase8-r8-r12-notes.md`).
//!
//! * R8: after a G1 burn, a replica that came back binding the burnt leaf was merged silently.
//!   Its digest was dropped with only a generic warning. Now the open names each such binding
//!   (`Warning::BurntLeafBound`), with the replica, including a digest other than the two the
//!   burn named. The leaf stays burnt.
//! * R12: `frame-sign --recovery-floor` did not show what its signature authorises. Now it
//!   prints the chain, the account, the fee cap, the new key and root, and the sponsor.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{KeyStore, KeygenOptions, LeafState, OpenOptions, Warning};
use pqaa_signer::lms::{LmsType, OtsType};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}
fn sp(dir: &Path, ks: &KeyStore) -> PathBuf {
    dir.join(format!("state-{}.bin", hex::encode(ks.key_id())))
}
fn rec(w: &Path) -> KeygenOptions {
    let mut o = KeygenOptions::recovery(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.to_path_buf()];
    o
}
/// The BurntLeafBound bindings of an open's warnings, as (leaf, digest, replica dir name).
fn burnt_bound(ks: &KeyStore) -> Vec<(u32, [u8; 32], String)> {
    ks.take_warnings()
        .into_iter()
        .filter_map(|w| match w {
            Warning::BurntLeafBound { bindings } => Some(bindings),
            _ => None,
        })
        .flatten()
        .map(|(n, d, p)| (n, d, p.file_name().unwrap().to_string_lossy().into_owned()))
        .collect()
}

#[test]
fn r8_a_returning_replica_names_the_digest_it_binds_to_a_burnt_leaf() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let (p0, w0) = (std::fs::read(&pp).unwrap(), std::fs::read(&wp).unwrap());
    // A history A-MONO forbids: leaf 0 signed for dg(3), then every replica rolled back.
    ks.recovery_sign(0, &dg(3)).unwrap();
    drop(ks);
    let with_d3 = std::fs::read(&pp).unwrap();
    std::fs::write(&pp, &p0).unwrap();
    std::fs::write(&wp, &w0).unwrap();
    // The G1 sequence: dg(1) reaches the primary only, the primary is restored, dg(2) binds
    // leaf 0, the backup with dg(1) returns, and the opt-in open burns leaf 0.
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    ks.recovery_sign(0, &dg(1)).unwrap();
    drop(ks);
    std::fs::write(&wp, &w0).unwrap();
    let with_d1 = std::fs::read(&pp).unwrap();
    std::fs::write(&pp, &p0).unwrap();
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    assert_eq!(ks.recovery_sign(0, &dg(2)).unwrap().0, 0);
    drop(ks);
    std::fs::write(&pp, &with_d1).unwrap();
    let burn = OpenOptions { burn_equivocating_leaves: true, ..OpenOptions::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &burn).unwrap();
    assert!(burnt_bound(&ks).is_empty(), "the burn's own pair is named by the burn");
    drop(ks);

    // The backup with dg(1) comes back: one of the burnt pair, named with its replica.
    std::fs::write(&pp, &with_d1).unwrap();
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    assert_eq!(burnt_bound(&ks), vec![(0, dg(1), "p".to_string())]);
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Burnt);
    drop(ks);
    // The other history comes back: a third digest for leaf 0, evidence the burn never saw.
    std::fs::write(&pp, &with_d3).unwrap();
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    let got = burnt_bound(&ks);
    assert_eq!(got, vec![(0, dg(3), "p".to_string())]);
    let shown = Warning::BurntLeafBound { bindings: vec![(0, dg(3), p.clone())] }.to_string();
    assert!(shown.contains(&hex::encode(dg(3))) && shown.contains("leaf 0"), "{shown}");
    assert_eq!(ks.leaf_state(0).unwrap(), LeafState::Burnt);
    assert_ne!(ks.recovery_sign(0, &dg(3)).unwrap().0, 0, "leaf 0 is never signed again");
    drop(ks);
    // Rewritten: the binding is gone, and a plain open reports nothing more.
    let ks = KeyStore::open_dir(&p, &[]).unwrap();
    assert!(burnt_bound(&ks).is_empty());
}

fn cases() -> Vec<Value> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/phase8_r1_rotations.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn pqaa(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_pqaa")).args(args).output().unwrap()
}
fn data(f: &Value) -> Vec<u8> {
    hex::decode(f["data"].as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// R12: the recovery output names the chain, the account, the cap, the new key and root, and
/// the sponsor, as the transaction (and so `Drec`) has them.
#[test]
fn r12_recovery_output_shows_what_it_authorises() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, w) = (tmp.path().join("k"), tmp.path().join("w"));
    let (d, w) = (d.to_str().unwrap(), w.to_str().unwrap());
    let out =
        pqaa(&["keygen", "--dir", d, "--witness", w, "--lms", "H5", "--ots", "W2", "--recovery"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cs = cases();
    for name in ["control", "control_sponsored"] {
        let c = cs.iter().find(|c| c["name"] == name).unwrap();
        let tx = &c["tx"];
        let f = tmp.path().join(format!("{name}.json"));
        std::fs::write(&f, tx.to_string()).unwrap();
        let floor = c["recoveryFloor"].to_string();
        let out = pqaa(&[
            "frame-sign",
            "--dir",
            d,
            "--witness",
            w,
            "--tx",
            f.to_str().unwrap(),
            "--recovery-floor",
            &floor,
            "--retiring-key",
            c["retiringKey"].as_str().unwrap(),
        ]);
        assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        let frames = tx["frames"].as_array().unwrap();
        let (first, last) = (data(&frames[0]), data(frames.last().unwrap()));
        assert_eq!(v["chainId"], tx["chainId"], "{name}");
        assert_eq!(v["sender"].as_str().unwrap(), tx["sender"].as_str().unwrap().to_lowercase());
        assert_eq!(v["cap"].as_str().unwrap(), h(&first[32..64]), "{name}");
        assert_eq!(v["newKey"].as_str().unwrap(), h(&last[4..36]), "{name}");
        assert_eq!(v["newRoot"].as_str().unwrap(), h(&last[36..68]), "{name}");
        let sponsor = if frames.len() == 3 { frames[1]["target"].clone() } else { Value::Null };
        assert_eq!(
            v["sponsor"].as_str().map(str::to_lowercase),
            sponsor.as_str().map(str::to_lowercase),
            "{name}"
        );
        assert_eq!(v["sponsor"].is_null(), name == "control", "{name}: {v}");
    }
}
