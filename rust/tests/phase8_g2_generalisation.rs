//! G2b: the "Missing state files" repair (rust/README.md) is unsafe for every key kind, not
//! only recovery keys (Phase 5 G2, `tests/phase5_open_findings.rs`). The documented guard is to
//! compare the `next` in the `ReplicaStateMissing` error with the on-chain nonce. The chain shows
//! only signatures that were included, so a signature that was released but not (yet) included
//! is invisible to it:
//!
//! * a frame key's fee variant for a nonce that has not advanced;
//! * an ERC-1271 signature handed to a relayer and not yet executed.
//!
//! Each test restores the primary to a backup taken before that signature, wipes the witness,
//! checks that the documented comparison passes, follows the documented repair and sync, and
//! shows the same leaf signing a second digest. Both signatures verify under the key.
//!
//! These tests assert the CURRENT, UNSAFE behaviour, so they pass today. A fix must make them
//! fail; then invert each into its regression test (the repair is refused).

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
use std::path::{Path, PathBuf};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}
fn sp(dir: &Path, ks: &KeyStore) -> PathBuf {
    dir.join(format!("state-{}.bin", hex::encode(ks.key_id())))
}
/// The leaf a valid signature over `d` was made with (panics if it does not verify).
fn leaf(ks: &KeyStore, d: &[u8; 32], s: &[u8]) -> u32 {
    lms::hss_verify(ks.public_key(), d, s).unwrap().levels[0].0
}
/// The `next` values the `ReplicaStateMissing` error reports for the replicas that still have a
/// state file: what the documented procedure compares with the chain.
fn present_next(e: &Error) -> Vec<u32> {
    match e {
        Error::ReplicaStateMissing { present, .. } => present.iter().map(|(_, n)| *n).collect(),
        other => panic!("expected ReplicaStateMissing, got {other:?}"),
    }
}

/// Frame key, K = 4, n0 = 0. Nonces 0 and 1 are signed and included, so the chain's account
/// nonce is 2 and its window is [8, 12). A backup of the primary is taken. The signer then signs
/// nonce 2 (leaf 8) and a fee bump of it (leaf 9); neither is included yet, so the chain still
/// shows nonce 2. The primary is restored to the backup and the witness is wiped. The error's
/// `next` (5) is below the first leaf of nonce 2's window, so the store looks consistent with a
/// chain where nonce 2 is unused. After the repair and `frame_sync(2)`, nonce 2 signs a third
/// digest with leaf 8, which already signed the first. A builder can include either.
#[test]
fn h_g2b_frame_fee_variant_is_invisible_to_the_nonce_check() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::frame(LmsType::H5, OtsType::W2, 4, 0);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    assert_eq!(ks.frame_sign(0, &dg(0)).unwrap().0, 0);
    assert_eq!(ks.frame_sign(1, &dg(1)).unwrap().0, 4);
    let chain_nonce = 2u64; // nonces 0 and 1 included
    let backup = std::fs::read(&pp).unwrap();
    let (l1, s1, _) = ks.frame_sign(chain_nonce, &dg(10)).unwrap(); // released, not included
    let (l2, _, _) = ks.frame_sign(chain_nonce, &dg(11)).unwrap(); // fee bump, not included
    assert_eq!((l1, l2), (8, 9));
    drop(ks);

    std::fs::write(&pp, &backup).unwrap(); // primary restored to the backup
    std::fs::remove_file(&wp).unwrap(); // witness wiped
    let e = KeyStore::open_dir(&p, &[]).err().unwrap();
    let next = present_next(&e);
    // Documented comparison: no leaf of the chain's current nonce window is recorded as used.
    let window_start = 4 * chain_nonce as u32;
    assert_eq!(next, vec![5]);
    assert!(next.iter().all(|&n| n <= window_start), "documented check passes");

    let opts = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &opts).unwrap();
    ks.frame_sync(chain_nonce).unwrap(); // `pqaa sync`: raise next to the chain
    let (l3, s3, reused) = ks.frame_sign(chain_nonce, &dg(12)).unwrap();
    assert_eq!((l3, reused), (8, false));
    assert_eq!((leaf(&ks, &dg(10), &s1), leaf(&ks, &dg(12), &s3)), (8, 8), "leaf 8 signed twice");
}

/// ERC-1271 key (leaf = account nonce). Leaf 0 is signed and executed, so the chain's next
/// nonce is 1. A backup of the primary is taken. Leaf 1 is reserved, bound and signed, and the
/// signature is handed to a relayer that has not executed it. The primary is restored to the
/// backup and the witness is wiped. The error's `next` (1) equals the chain's nonce, so the
/// documented comparison passes. After the repair and `sync_with_chain(0)`, leaf 1 is reserved
/// again and signs a second digest. The relayer still holds the first signature.
#[test]
fn h_g2b_erc1271_unexecuted_signature_is_invisible_to_the_nonce_check() {
    let t = tempfile::tempdir().unwrap();
    let (p, w) = (t.path().join("p"), t.path().join("w"));
    let mut o = KeygenOptions::new(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.clone()];
    let ks = KeyStore::create_dir(&p, &o).unwrap();
    let (pp, wp) = (sp(&p, &ks), sp(&w, &ks));
    let n = ks.reserve().unwrap();
    assert_eq!(n, 0);
    ks.bind_and_sign(n, &dg(0)).unwrap(); // executed: chain nonce is now 1
    let chain_nonce = 1u32;
    let backup = std::fs::read(&pp).unwrap();
    let n1 = ks.reserve().unwrap();
    assert_eq!(n1, 1);
    let s1 = ks.bind_and_sign(n1, &dg(20)).unwrap(); // handed to a relayer, not executed
    drop(ks);

    std::fs::write(&pp, &backup).unwrap();
    std::fs::remove_file(&wp).unwrap();
    let e = KeyStore::open_dir(&p, &[]).err().unwrap();
    assert_eq!(present_next(&e), vec![chain_nonce], "documented check passes: next = chain nonce");

    let opts = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    let ks = KeyStore::open_dir_with(&p, &[], &opts).unwrap();
    ks.sync_with_chain(chain_nonce - 1).unwrap(); // `pqaa sync --max-used-nonce 0`
    let n2 = ks.reserve().unwrap();
    assert_eq!(n2, 1);
    let s2 = ks.bind_and_sign(n2, &dg(21)).unwrap();
    assert_eq!((leaf(&ks, &dg(20), &s1), leaf(&ks, &dg(21), &s2)), (1, 1), "leaf 1 signed twice");
}
