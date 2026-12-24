//! Rotation of PqaaFrameAccountR (frame/ROTATION.md): the recovery key in the key store, and
//! the transaction shape it signs. The account itself is tested on EELS and Nethermind
//! (frame/eels_rotation.py, frame/nethermind_run.py rotation); the Rust signer against EELS
//! end to end by frame/rust_signer_e2e.py.
//!
//! Properties checked:
//! * a recovery key hands out leaves at or above the account's recovery floor only, re-signs a
//!   digest it already signed there, and never uses a leaf twice;
//! * one purpose per key: a recovery key refuses nonce windows and the ERC-1271 allocator, and
//!   an operational frame key refuses recovery signing;
//! * the purpose survives reopening, and editing it in key.json never leads to reuse;
//! * `rotate_data` is the account's `rotate(bytes32,bytes32)` call, and `check_rotation`
//!   accepts exactly the shape the account's recovery path accepts.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::frame::{
    rotate_data, Frame, FrameParams, FrameSignature, FrameTx, RotationContext, SignatureBytes,
    WindowBy, RECOVERY_TAG, ROTATE_SELECTOR, STATE_GAS_PER_SLOT,
};
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
use std::collections::BTreeMap;
use std::path::Path;

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}

/// `KeyStore::create_dir` with a witness at `<dir>/witness` when `o` names none: keygen
/// refuses a key without a witness (spec §7.2). Single-replica behaviour is not the subject
/// of these tests.
fn create(dir: &Path, o: &KeygenOptions) -> Result<KeyStore, Error> {
    let mut o = o.clone();
    if o.witnesses.is_empty() {
        o.witnesses = vec![dir.join("witness")];
    }
    KeyStore::create_dir(dir, &o)
}

fn recovery_opts() -> KeygenOptions {
    let mut o = KeygenOptions::recovery(LmsType::H5, OtsType::W2);
    o.seed = Some(([7; 32], [8; 16]));
    o
}

fn leaf_of(ks: &KeyStore, digest: &[u8; 32], sig: &[u8]) -> u32 {
    lms::hss_verify(ks.public_key(), digest, sig).expect("signature verifies").levels[0].0
}

#[test]
fn recovery_leaves_from_the_floor() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &recovery_opts()).unwrap();
    // floor 0: lost races or fee replacements each take the next leaf; there is no fixed
    // per-rotation window to exhaust
    for want in 0..6 {
        let (leaf, sig, reused) = ks.recovery_sign(0, &dg(want)).unwrap();
        assert_eq!((leaf, reused), (want, false));
        assert_eq!(leaf_of(&ks, &dg(want), &sig), want);
    }
    // a retry of a signed rotation at or above the floor: same leaf, same bytes
    let (l1, s1, _) = ks.recovery_sign(0, &dg(2)).unwrap();
    let (l2, s2, reused) = ks.recovery_sign(2, &dg(2)).unwrap();
    assert_eq!((l1, l2, reused), (2, 2, true));
    assert_eq!(s1, s2);
    // a digest bound below the floor is dead on chain: a new leaf, not a re-sign
    let (leaf, _, reused) = ks.recovery_sign(3, &dg(2)).unwrap();
    assert_eq!((leaf, reused), (6, false));
    // the floor jumps ahead (a rotation used leaf 19): leaves below it are burnt
    let r = ks.recovery_sign(20, &dg(20));
    assert!(matches!(r, Err(Error::LeavesSkipped { floor: 20, leaves: 13, stated: 0 })), "{r:?}");
    let (leaf, ..) = ks.recovery_sign_checked(20, 13, &dg(20), |_, _| Ok(())).unwrap();
    assert_eq!(leaf, 20);
    assert_eq!(ks.status().unwrap().next, 21);
    // sync to floor 25 burns 21..25
    assert_eq!(ks.recovery_sync(25, 4).unwrap(), 4);
    assert_eq!(ks.status().unwrap().next, 25);
    // the tree's last leaf (H5: 31), then refusal
    for i in 0..7 {
        let (leaf, ..) = ks.recovery_sign(25, &dg(100 + i)).unwrap();
        assert_eq!(leaf, 25 + i);
    }
    assert!(matches!(
        ks.recovery_sign(25, &dg(200)),
        Err(Error::RecoveryExhausted { floor: 25, next: 32, capacity: 32 })
    ));
    // a floor past the tree: refused, and nothing is signed
    assert!(matches!(ks.recovery_sign(40, &dg(201)), Err(Error::RecoveryExhausted { .. })));
}

#[test]
fn one_purpose_per_key() {
    let dir = tempfile::tempdir().unwrap();
    let rk = create(dir.path(), &recovery_opts()).unwrap();
    assert!(matches!(rk.frame_sign(0, &dg(0)), Err(Error::WrongPurpose(_))));
    assert!(matches!(rk.frame_sync(1, 0), Err(Error::WrongPurpose(_))));
    assert!(matches!(rk.reserve(), Err(Error::WrongPurpose(_))));
    assert!(matches!(rk.sync_with_chain(1, 0), Err(Error::WrongPurpose(_))));
    let dir2 = tempfile::tempdir().unwrap();
    let mut o = KeygenOptions::frame(LmsType::H5, OtsType::W2, 4, 0);
    o.seed = Some(([9; 32], [10; 16]));
    let fk = create(dir2.path(), &o).unwrap();
    assert!(matches!(fk.recovery_sign(0, &dg(0)), Err(Error::WrongPurpose(_))));
    assert!(matches!(fk.recovery_sync(1, 0), Err(Error::WrongPurpose(_))));
    let dir3 = tempfile::tempdir().unwrap();
    let mut e = KeygenOptions::new(LmsType::H5, OtsType::W2);
    e.seed = Some(([11; 32], [12; 16]));
    let ek = create(dir3.path(), &e).unwrap();
    assert!(matches!(ek.recovery_sign(0, &dg(0)), Err(Error::WrongPurpose(_))));
}

#[test]
fn recovery_purpose_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    create(dir.path(), &recovery_opts()).unwrap();
    let ks = KeyStore::open_dir(dir.path(), &[]).unwrap();
    assert_eq!(
        ks.frame_params(),
        Some(FrameParams {
            keys_per_nonce: 1,
            start_nonce: 0,
            window_by: WindowBy::RecoveryFloor,
            n0_at_first_signature: false
        })
    );
    let meta = std::fs::read_to_string(dir.path().join("key.json")).unwrap();
    assert!(meta.contains("\"windowBy\": \"recoveryFloor\""), "{meta}");
}

/// key.json is not authenticated. Switching a key between nonce windows and the recovery floor
/// (or editing K) must never lead to reuse: `next` only rises, so it can only burn leaves.
#[test]
fn tampered_purpose_never_reuses() {
    let dir = tempfile::tempdir().unwrap();
    let ks = create(dir.path(), &recovery_opts()).unwrap();
    let mut used: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    let (l, ..) = ks.recovery_sign_checked(1, 1, &dg(1), |_, _| Ok(())).unwrap();
    used.insert(l, dg(1));
    drop(ks);
    let meta_path = dir.path().join("key.json");
    let mut i = 10;
    for (k, by) in [(4u32, "nonce"), (2, "recoveryFloor"), (1, "nonce"), (4, "recoveryFloor")] {
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        v["frame"] = serde_json::json!({"keysPerNonce": k, "startNonce": 0, "windowBy": by});
        std::fs::write(&meta_path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        let ks = KeyStore::open_dir(dir.path(), &[]).unwrap();
        for w in 0..6 {
            i += 1;
            let r = if by == "nonce" {
                match ks.frame_sign(w, &dg(i)) {
                    Err(Error::WindowsSkipped { windows, .. }) => {
                        ks.frame_sign_with_n0(w, None, windows, &dg(i))
                    }
                    r => r,
                }
            } else {
                match ks.recovery_sign(w as u32, &dg(i)) {
                    Err(Error::LeavesSkipped { leaves, .. }) => {
                        ks.recovery_sign_checked(w as u32, leaves, &dg(i), |_, _| Ok(()))
                    }
                    r => r,
                }
            };
            if let Ok((leaf, sig, reused)) = r {
                assert!(!reused);
                assert_eq!(leaf_of(&ks, &dg(i), &sig), leaf);
                assert!(used.insert(leaf, dg(i)).is_none(), "leaf {leaf} reused (K={k}, {by})");
            }
        }
    }
    assert!(used.len() > 4);
}

#[test]
fn rotate_data_layout() {
    let dir = tempfile::tempdir().unwrap();
    let mut o = KeygenOptions::frame(LmsType::H10, OtsType::W4, 4, 9);
    o.seed = Some(([13; 32], [14; 16]));
    let ks = create(dir.path(), &o).unwrap();
    let pk = ks.lms_public_key();
    let d = rotate_data(&pk);
    assert_eq!(d.len(), 68);
    assert_eq!(d[..4], ROTATE_SELECTOR);
    // word 1: u32 lmsType (6 = H10) || u32 otsType (3 = W4) || I || 8 zero bytes (account slot 0)
    assert_eq!(d[4..8], 6u32.to_be_bytes());
    assert_eq!(d[8..12], 3u32.to_be_bytes());
    assert_eq!(d[12..28], pk.id);
    assert_eq!(d[28..36], [0; 8]);
    // word 2: the root (account slot 1)
    assert_eq!(d[36..68], pk.root);
}

/// A context for `rotation_tx`: a retiring key (H5/W2, `I` = 9s), floor 0, a recovery `I` of 8s.
fn ctx() -> RotationContext {
    let mut k = [0u8; 32];
    k[3] = 5;
    k[7] = 2;
    k[8..24].copy_from_slice(&[9; 16]);
    RotationContext { retiring_key: k, recovery_floor: 0, recovery_id: [8; 16] }
}

fn rotation_tx() -> FrameTx {
    let sender = [0x9a; 20];
    let new = rotate_data(&lms::LmsPublicKey {
        lms: LmsType::H5,
        ots: OtsType::W2,
        id: [1; 16],
        root: [2; 32],
    });
    let frame = |mode, target, data: Vec<u8>| Frame {
        mode,
        flags: if mode == 1 { 3 } else { 0 },
        target,
        execution_gas: 100_000,
        // The rotate frame: three new slots before the first rotation (review finding R1).
        state_gas: if mode == 2 { 3 * STATE_GAS_PER_SLOT } else { 0 },
        value: [0; 32],
        data,
    };
    FrameTx {
        chain_id: 1,
        nonce: 2,
        sender,
        // G5 option 3: RECOVERY_TAG || cap (here 1 wei; maxFee 0 is below it)
        frames: vec![
            frame(1, None, [&RECOVERY_TAG[..], &[0; 31], &[1]].concat()),
            frame(2, None, new),
        ],
        signatures: vec![FrameSignature {
            scheme: 0,
            signer: Vec::new(),
            msg: Vec::new(),
            signature: SignatureBytes::Elided { length: 2352 },
        }],
        max_fee: [0; 32],
        max_priority_fee_per_gas: [0; 32],
        blob_versioned_hashes: Vec::new(),
    }
}

#[test]
fn rotation_shape() {
    let ok = rotation_tx();
    assert_eq!(ok.check_rotation(&ctx()), Ok(()));
    // a sponsor's VERIFY frame between the recovery VERIFY and rotate
    let mut sponsored = ok.clone();
    let mut sponsor = sponsored.frames[0].clone();
    sponsor.target = Some([0xe1; 20]);
    sponsor.flags = 1;
    sponsor.data = Vec::new();
    sponsored.frames.insert(1, sponsor.clone());
    sponsored.frames[0].flags = 2; // the sponsor approves payment
    assert_eq!(sponsored.check_rotation(&ctx()), Ok(()));
    let mut explicit = ok.clone();
    explicit.frames[0].target = Some(explicit.sender);
    explicit.frames[1].target = Some(explicit.sender);
    assert_eq!(explicit.check_rotation(&ctx()), Ok(()));

    let refused = |f: &dyn Fn(&mut FrameTx)| {
        let mut t = ok.clone();
        f(&mut t);
        assert!(t.check_rotation(&ctx()).is_err());
    };
    refused(&|t| t.frames[0].data = Vec::new()); // the operational path
    refused(&|t| t.frames[0].data[31] ^= 1); // not the tag
    refused(&|t| t.frames[0].data.truncate(32)); // the 32-byte recovery frame of before
    refused(&|t| t.frames[0].target = Some([7; 20])); // VERIFY on another account
    refused(&|t| t.frames[0].mode = 0);
    refused(&|t| {
        t.frames.pop(); // no rotate frame
    });
    refused(&|t| t.frames[1].mode = 0); // DEFAULT, not SENDER
    refused(&|t| t.frames[1].target = Some([7; 20])); // SENDER frame calling someone else
    refused(&|t| t.frames[1].data[0] ^= 1); // another function
    refused(&|t| {
        t.frames[1].data.push(0); // 69 bytes
    });
    refused(&|t| t.frames.swap(0, 1));
    refused(&|t| t.frames[1].value[31] = 1); // rotate with value
    refused(&|t| {
        let extra = t.frames[1].clone();
        t.frames.push(extra); // anything after the rotate frame
    });
    refused(&|t| {
        let mut f = t.frames[1].clone();
        f.data = Vec::new();
        t.frames.insert(0, f); // a frame before the recovery VERIFY
    });
    let mut middle_on_sender = sponsored.clone();
    middle_on_sender.frames[1].target = None; // the middle VERIFY on the account itself
    assert!(middle_on_sender.check_rotation(&ctx()).is_err());
    let mut middle_sender_mode = sponsored.clone();
    middle_sender_mode.frames[1].mode = 2; // a SENDER frame in the middle
    assert!(middle_sender_mode.check_rotation(&ctx()).is_err());
    let mut two_sponsors = sponsored.clone();
    two_sponsors.frames.insert(1, sponsor);
    assert!(two_sponsors.check_rotation(&ctx()).is_err());
}
