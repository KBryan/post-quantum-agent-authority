//! A network relaunched under the same chain ID: the account is there again with the same key, and
//! its nonce, recovery floor or used nonces start over, while the signer's store lives on
//! (orb-devnet-1 did this to orb-devnet-0's keys: docs/stateful-signer-security.md §2.3).
//!
//! The store never learns of the relaunch. Property: no leaf signs two digests across both
//! networks. The last test is the control, a fresh store for the same seed, where one does.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
use std::collections::BTreeMap;
use std::path::Path;

/// What the owner signs on network `net` at `nonce`, variant `v`.
fn dg(net: u8, nonce: u64, v: u8) -> [u8; 32] {
    keccak256(&[&[net, v][..], &nonce.to_be_bytes()].concat())
}

fn create(dir: &Path, mut o: KeygenOptions) -> KeyStore {
    o.seed = Some(([3; 32], [4; 16]));
    o.witnesses = vec![dir.join("witness")];
    KeyStore::create_dir(&dir.join("key"), &o).unwrap()
}

fn reopen(dir: &Path) -> KeyStore {
    KeyStore::open_dir(&dir.join("key"), &[]).unwrap()
}

fn frame(n0: u64) -> KeygenOptions {
    KeygenOptions::frame(LmsType::H5, OtsType::W4, 4, n0)
}

/// Every leaf seen in a released signature, read from the signature, and its digest.
#[derive(Default)]
struct Seen(BTreeMap<u32, [u8; 32]>);

impl Seen {
    fn add(&mut self, ks: &KeyStore, d: [u8; 32], sig: &[u8]) -> u32 {
        let leaf = lms::hss_verify(ks.public_key(), &d, sig).unwrap().levels[0].0;
        let old = self.0.insert(leaf, d);
        assert!(old.is_none_or(|o| o == d), "leaf {leaf} signed two digests");
        leaf
    }
}

/// Network 1 used windows 0 to 2 in part or in full, and one leaf of window 3.
fn first_network(dir: &Path) -> Seen {
    let ks = create(dir, frame(0));
    let mut seen = Seen::default();
    for (nonce, variants) in [(0, 4), (1, 1), (2, 2), (3, 1)] {
        for v in 0..variants {
            let d = dg(1, nonce, v);
            seen.add(&ks, d, &ks.frame_sign(nonce, &d).unwrap().1);
        }
    }
    assert_eq!(ks.status().unwrap().next, 13);
    seen
}

#[test]
fn a_nonce_that_starts_over_reuses_no_leaf_and_is_stuck() {
    let dir = tempfile::tempdir().unwrap();
    let mut seen = first_network(dir.path());
    let ks = reopen(dir.path());
    // The chain says nonce 0: a sync to it lowers nothing.
    assert_eq!(ks.frame_sync(0, 0).unwrap(), 0);
    // Windows 0 to 2 are refused, though windows 1 and 2 have leaves that never signed. So the
    // account cannot move past nonce 0 with this key.
    for nonce in 0..3 {
        for v in 0..4 {
            assert!(matches!(
                ks.frame_sign(nonce, &dg(2, nonce, v)),
                Err(Error::NonceWindowExhausted { next: 13, .. })
            ));
        }
    }
    assert_eq!(ks.status().unwrap().next, 13, "a refusal used a leaf");
    // Were it at nonce 3 or later, the key would go on with its unused leaves.
    for (nonce, want) in [(3, 13), (3, 14), (3, 15), (4, 16), (5, 20)] {
        let d = dg(2, nonce, want as u8);
        assert_eq!(seen.add(&ks, d, &ks.frame_sign(nonce, &d).unwrap().1), want);
    }
    assert_eq!(seen.0.len(), 8 + 5);
}

/// The one thing signed again is what network 1 already saw, byte for byte.
#[test]
fn the_same_digest_gives_the_same_signature() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), frame(0));
    let (leaf, sig, _) = ks.frame_sign(0, &dg(1, 0, 0)).unwrap();
    drop(ks);
    assert_eq!(reopen(dir.path()).frame_sign(0, &dg(1, 0, 0)).unwrap(), (leaf, sig, true));
}

/// A key bound to `n0` on network 1 refuses another `n0`, before using a leaf.
#[test]
fn another_n0_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let o = KeygenOptions::frame_n0_at_first_signature(LmsType::H5, OtsType::W4, 4);
    let ks = create(dir.path(), o);
    ks.frame_sign_with_n0(7, Some(7), 0, &dg(1, 7, 0)).unwrap();
    drop(ks);
    let ks = reopen(dir.path());
    assert!(matches!(
        ks.frame_sign_with_n0(0, Some(0), 0, &dg(2, 0, 0)),
        Err(Error::StartNonceMismatch { bound: 7, given: 0 })
    ));
    assert_eq!(ks.status().unwrap().next, 1);
}

/// LMS recovery keys and ERC-1271 keys take the next leaf, and keep working.
#[test]
fn recovery_and_erc1271_keys_go_on_with_unused_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), KeygenOptions::recovery(LmsType::H5, OtsType::W4));
    let mut seen = Seen::default();
    for floor in 0..2 {
        let d = dg(1, floor.into(), 0);
        seen.add(&ks, d, &ks.recovery_sign(floor, &d).unwrap().1);
    }
    drop(ks);
    let ks = reopen(dir.path());
    assert_eq!(ks.recovery_sync(0, 0).unwrap(), 0);
    let d = dg(2, 0, 0);
    assert_eq!(seen.add(&ks, d, &ks.recovery_sign(0, &d).unwrap().1), 2);

    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), KeygenOptions::new(LmsType::H5, OtsType::W4));
    let mut seen = Seen::default();
    for i in 0..3 {
        let (d, leaf) = (dg(1, i, 0), ks.reserve().unwrap());
        seen.add(&ks, d, &ks.bind_and_sign(leaf, &d).unwrap());
    }
    drop(ks);
    let ks = reopen(dir.path());
    assert_eq!(ks.sync_with_chain(0, 0).unwrap(), 0);
    let (d, leaf) = (dg(2, 0, 0), ks.reserve().unwrap());
    assert_eq!(seen.add(&ks, d, &ks.bind_and_sign(leaf, &d).unwrap()), 3);
}

/// Resetting the signer with the network does not start the key over: without its state files the
/// key does not open, and keygen does not write over it.
#[test]
fn a_key_without_its_state_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    drop(first_network(dir.path()));
    for sub in ["key", "witness"] {
        for f in std::fs::read_dir(dir.path().join(sub)).unwrap() {
            let p = f.unwrap().path();
            if p.file_name().unwrap().to_str().unwrap().starts_with("state-") {
                std::fs::remove_file(p).unwrap();
            }
        }
    }
    let r = KeyStore::open_dir(&dir.path().join("key"), &[]);
    assert!(matches!(r, Err(Error::StateMissing)), "{r:?}");
    let mut o = frame(0);
    o.witnesses = vec![dir.path().join("witness")];
    let r = KeyStore::create_dir(&dir.path().join("key"), &o);
    assert!(matches!(r, Err(Error::AlreadyExists(_))), "{r:?}");
}

/// Control: what the orb-devnet-1 clients that restarted at the first leaf did. A second store for
/// the same seed (possible in the library with `KeygenOptions::seed`, not in the CLI) signs leaf 0
/// again, over another digest.
#[test]
#[should_panic(expected = "leaf 0 signed two digests")]
fn control_a_fresh_store_for_the_same_seed_reuses() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut seen = first_network(a.path());
    let ks = create(b.path(), frame(0));
    let d = dg(2, 0, 0);
    seen.add(&ks, d, &ks.frame_sign(0, &d).unwrap().1);
}
