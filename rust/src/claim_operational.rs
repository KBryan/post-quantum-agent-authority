//! The operational signer of `PqaaClaimAccountR` (docs/claim-operational-signer.md): the
//! account's LMS tree signs its own transactions, in a proof frame at `LmsClaimVerifierD`.
//!
//! The account proves, in its VERIFY frame, the claim
//! `64 || 32 || k0[:24] || T1 || u64 (n - n0) || 32 zero bytes`: the verifier must accept a
//! signature over the transaction's signature hash (its first 32 bytes) by a leaf of window
//! `n - n0`, leaves `[K (n - n0), K (n - n0) + K)`. The key store keeps that window and `n0`
//! ([`KeyStore::frame_sign_fitted`]). This module checks the transaction and the chain state
//! before a leaf is used, and fits the proof frame's gas limit to the leaf: a proof frame is
//! charged its whole limit, and a limit below what the verifier needs makes the transaction
//! invalid and wastes the leaf.

use crate::claim_recovery::{ClaimSnapshot, Tree, MAX_CLOCK_LAG, RUNTIME, TAIL_LEN};
use crate::claim_tx::{ClaimTx, Rules, PROOF, VERIFY};
use crate::eip712::{keccak256, Address};
use crate::frame::WindowBy;
use crate::keystore::{Error, KeyStore};
use crate::lean_recovery::MAX_STATE_AGE;
use crate::lms::{self, LmsType, OtsType};

/// Leaves per window: `PqaaClaimAccountR` and `LmsClaimVerifierD`.
pub const K: u32 = 4;
/// Gas of `LmsClaimVerifierD` per chain hash, and per set bit of the leaf index (the path's
/// right turns).
pub const PER_HASH: u64 = 267;
pub const PER_PATH_BIT: u64 = 15;

/// The rest of the gas a design D proof frame needs, its entry charge included, by LMS and
/// LM-OTS type. Fitted on EELS (c1f411a6) to all 180 design D, m = 32 rows of
/// frame/results/eels-claim-z-c1f411a6/claim-key-frames.csv, which it gives exactly
/// (`tests/claim_operational.rs`). Other heights were not measured, and are refused.
pub fn verifier_base(lms: LmsType, ots: OtsType) -> Option<u64> {
    let i = match ots {
        OtsType::W1 => 0,
        OtsType::W2 => 1,
        OtsType::W4 => 2,
        OtsType::W8 => 3,
    };
    match lms {
        LmsType::H5 => Some([63_139, 35_791, 22_157, 15_287][i]),
        LmsType::H10 => Some([65_400, 38_047, 24_410, 17_538][i]),
        _ => None,
    }
}

/// The proof frame limit `LmsClaimVerifierD` needs for leaf `q`'s signature, whose verifier
/// computes `hashes` chain hashes.
pub fn proof_gas(lms: LmsType, ots: OtsType, q: u32, hashes: u32) -> Option<u64> {
    Some(verifier_base(lms, ots)? + PER_PATH_BIT * q.count_ones() as u64 + PER_HASH * hashes as u64)
}

/// Design D's claim key for window `w`: `k0[:24] || T1 || u64 w`.
pub fn claim_key(tree: &Tree, w: u64) -> [u8; 64] {
    let mut k = [0; 64];
    k[..24].copy_from_slice(&tree.key[..24]);
    k[24..56].copy_from_slice(&tree.root);
    k[56..].copy_from_slice(&w.to_be_bytes());
    k
}

/// The account's LMS verifier, from the code tail, if the code is `PqaaClaimAccountR`'s.
pub fn lms_verifier(code: &[u8]) -> Result<Address, String> {
    let not_it = || "the account's code is not PqaaClaimAccountR".to_string();
    let (runtime, tail) =
        code.split_at_checked(RUNTIME.0).filter(|(_, t)| t.len() == TAIL_LEN).ok_or_else(not_it)?;
    if hex::encode(keccak256(runtime)) != RUNTIME.1 {
        return Err(not_it());
    }
    Ok(tail[..20].try_into().expect("20 bytes"))
}

#[derive(Clone, Copy)]
pub struct OpRequest<'a> {
    /// The transaction to sign: its proof frame's proof empty, or as long as the signature.
    pub tx: &'a ClaimTx,
    /// The chain's view of the account (frame/claim_state.py, for this key).
    pub state: &'a ClaimSnapshot,
    pub rules: Rules,
    /// This computer's clock, Unix seconds.
    pub now: u64,
    /// The whole windows with no used leaf that this signature may skip, exactly: 0 unless the
    /// caller means to burn them.
    pub skip_windows: u32,
}

#[derive(Debug)]
pub struct OpSigned {
    /// The signed transaction.
    pub tx: ClaimTx,
    pub sig_hash: [u8; 40],
    pub leaf: u32,
    pub window: u64,
    pub n0: u64,
    /// The proof frame's limit as given, as signed, and what its signature needs.
    pub given_limit: u64,
    pub limit: u64,
    pub need: u64,
    /// The proof frame's index.
    pub frame: usize,
    /// The digest was signed before with this leaf: the same signature again.
    pub reused: bool,
}

struct Fitted {
    tx: ClaimTx,
    sig_hash: [u8; 40],
    limit: u64,
    need: u64,
}

fn pk_height(ks: &KeyStore) -> u32 {
    ks.lms_public_key().lms.height()
}

/// The tree this key is, if it can sign for the account at all.
fn op_tree(ks: &KeyStore) -> Result<(Tree, LmsType, OtsType), String> {
    match ks.frame_params() {
        Some(fp) if fp.window_by == WindowBy::Nonce && fp.keys_per_nonce == K => {}
        _ => {
            return Err(format!(
                "this is not an operational key of PqaaClaimAccountR: make one with keygen \
                 --frame-k {K}"
            ))
        }
    }
    let pk = ks.lms_public_key();
    if verifier_base(pk.lms, pk.ots).is_none() {
        return Err(format!(
            "no measured verifier gas for {}: only H5 and H10 were measured",
            pk.lms.name()
        ));
    }
    let tree = Tree::from_public_key(ks.public_key())?;
    Ok((tree, pk.lms, pk.ots))
}

/// Checks the chain state against the key and returns `(lms verifier, n0)`. A key whose `n0` is
/// not bound yet binds it from the final block, so the tree's installation must be final.
fn check_state(
    ks: &KeyStore,
    tree: &Tree,
    state: &ClaimSnapshot,
    now: u64,
) -> Result<(Address, u64), String> {
    let verifier = lms_verifier(&state.code)?;
    if state.retired_slot != tree.retired_slot() {
        return Err("the state was fetched for another tree: give claim_state.py this key".into());
    }
    let (h, f) = (&state.head, &state.finalized);
    if f.number > h.number || f.timestamp > h.timestamp {
        return Err("the final block is after the head".into());
    }
    if h.timestamp > now.saturating_add(MAX_CLOCK_LAG) {
        return Err("the chain state is from the future: check this computer's clock".into());
    }
    if now.saturating_sub(h.timestamp) > MAX_STATE_AGE {
        return Err("the chain state is more than an hour old: fetch it again".into());
    }
    if f.nonce > h.nonce {
        return Err("the account's nonce is lower at the head than in the final block".into());
    }
    if h.tree() != *tree {
        return Err("this key is not the account's tree at the head".into());
    }
    if h.retired != [0; 32] {
        return Err("the account records this tree as retired".into());
    }
    let n0 = h.n0()?;
    let bound = ks.frame_start_nonce().map_err(|e| e.to_string())?;
    match bound {
        Some(b) if b != n0 => {
            return Err(format!("the account's n0 is {n0}, and this key's is {b}"));
        }
        Some(_) => {}
        None if f.holds() != h.holds() => {
            return Err("this key's n0 is not bound yet, and binds from the final block: wait \
                        until the rotation that installed it is final"
                .into());
        }
        None => {}
    }
    Ok((verifier, n0))
}

/// The gas limit of proof frame `i` of `tx`, at least `given`, that covers what its signature
/// needs, where `need(d)` is that need for a signature over the digest `d` (the signature hash's
/// first 32 bytes). Returns `(limit, signature hash, need)`.
///
/// Raises the limit to the need until it covers it. This ends, as the limit only rises and no
/// need exceeds the most hashes there are, but it can end well above where it needs to. So it
/// then takes the first limit, from the lowest need seen, that covers its own need.
pub fn fit_proof_limit(
    tx: &ClaimTx,
    i: usize,
    rules: Rules,
    given: u64,
    need: impl Fn(&[u8; 32]) -> u64,
) -> Result<(u64, [u8; 40], u64), String> {
    let mut t = tx.clone();
    let mut at = |limit: u64| -> Result<([u8; 40], u64), String> {
        t.frames[i].execution_gas = limit;
        let sig_hash = t.sig_hash_40(rules)?;
        Ok((sig_hash, need(&sig_hash[..32].try_into().expect("32 bytes"))))
    };
    let (mut limit, mut lowest) = (given, u64::MAX);
    let found = loop {
        let (_, n) = at(limit)?;
        lowest = lowest.min(n);
        if n <= limit {
            break limit;
        }
        limit = n;
    };
    for limit in lowest.max(given)..=found {
        let (sig_hash, n) = at(limit)?;
        if n <= limit {
            return Ok((limit, sig_hash, n));
        }
    }
    Err("no limit covers its need".into()) // found covers its own: unreachable
}

/// Signs `rq.tx` with the key in `ks`, fitting its proof frame's limit to the leaf.
pub fn sign_operational(ks: &KeyStore, rq: &OpRequest) -> Result<OpSigned, String> {
    let (tree, lms_t, ots_t) = op_tree(ks)?;
    let (tx, state) = (rq.tx, rq.state);
    tx.check(rq.rules)?;
    tx.check_known()?;
    if tx.chain_id != state.chain_id {
        return Err("the transaction is for another chain than the state".into());
    }
    if tx.sender != state.account {
        return Err("the transaction's sender is not the state's account".into());
    }
    let (verifier, n0) = check_state(ks, &tree, state, rq.now)?;
    if tx.nonce < state.head.nonce {
        return Err(format!("nonce {} is used: the account is at {}", tx.nonce, state.head.nonce));
    }
    // The account refuses n < n0 (before the tree's first window).
    let window = tx.nonce.checked_sub(n0).ok_or("the nonce is below the account's n0")?;
    let is_self = |t: &[u8]| t.is_empty() || t == tx.sender;
    if !tx.frames.iter().any(|f| f.mode == VERIFY && is_self(&f.target) && f.data.is_empty()) {
        return Err("no VERIFY frame on the account with empty data: it would not approve".into());
    }
    let mine: Vec<usize> = (0..tx.frames.len())
        .filter(|&i| tx.frames[i].mode == PROOF && tx.frames[i].target == verifier)
        .collect();
    let [i] = mine[..] else {
        return Err(format!(
            "{} proof frames at the account's LMS verifier 0x{}: give exactly one",
            mine.len(),
            hex::encode(verifier)
        ));
    };
    let sig_len = lms::hss1_sig_len(lms_t, ots_t);
    let (claim, proof) = tx.frames[i].claim_and_proof()?;
    let want: Vec<u8> = [&[64, 32][..], &claim_key(&tree, window), &[0; 32]].concat();
    if claim != want {
        return Err(format!(
            "the proof frame's claim is not this key's for window {window} (n - n0) with a zero msg"
        ));
    }
    if !(proof.is_empty() || proof.len() == sig_len) {
        return Err(format!("the proof frame's proof is neither empty nor {sig_len} bytes"));
    }
    let given = tx.frames[i].execution_gas;
    let mut blank = tx.clone();
    blank.frames[i].data = [&want[..], &vec![0; sig_len]].concat();

    let fit = |q: u32, hashes: &dyn Fn(&[u8; 32]) -> u32| -> Result<([u8; 32], Fitted), String> {
        let (limit, sig_hash, need) = fit_proof_limit(&blank, i, rq.rules, given, |d| {
            proof_gas(lms_t, ots_t, q, hashes(d)).expect("a measured type")
        })?;
        let mut tx = blank.clone();
        tx.frames[i].execution_gas = limit;
        let d = sig_hash[..32].try_into().expect("32 bytes");
        Ok((d, Fitted { tx, sig_hash, limit, need }))
    };
    let (leaf, sig, reused, fitted) =
        ks.frame_sign_fitted(tx.nonce, Some(n0), rq.skip_windows, fit).map_err(|e| match e {
            Error::TransactionRefused(s) => s,
            e => e.to_string(),
        })?;
    // LmsClaimVerifierD takes the one-level HSS signature, u32 0 || LMS signature.
    if sig.len() != sig_len {
        return Err("the key store's signature has an unexpected length".into());
    }
    let Fitted { mut tx, sig_hash, limit, need } = fitted;
    match lms::hss_verify(ks.public_key(), &sig_hash[..32], &sig) {
        Ok(v) if v.levels == [(leaf, pk_height(ks))] => {}
        _ => return Err("the signature does not verify at its leaf".into()),
    }
    // The need, again from the signature made: q and C are in it.
    let c: [u8; 32] = sig[12..44].try_into().expect("32 bytes");
    let hashes = lms::chain_hashes_at(&tree.id(), ots_t, leaf, &c, &sig_hash[..32]);
    if u32::from_be_bytes(sig[4..8].try_into().expect("4 bytes")) != leaf
        || proof_gas(lms_t, ots_t, leaf, hashes) != Some(need)
    {
        return Err("the signature needs other gas than its limit was fitted to".into());
    }
    tx.frames[i].data = [&want[..], &sig].concat();
    if tx.sig_hash_40(rq.rules)? != sig_hash {
        return Err("the signed transaction's signature hash changed".into());
    }
    Ok(OpSigned {
        tx,
        sig_hash,
        leaf,
        window,
        n0,
        given_limit: given,
        limit,
        need,
        frame: i,
        reused,
    })
}
