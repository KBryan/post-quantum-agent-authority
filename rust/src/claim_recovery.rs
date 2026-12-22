//! The recovery signer of `PqaaClaimAccountR` (docs/claim-recovery-signer.md): its leanSPHINCS
//! recovery key rotates the account to a new LMS tree, with a signature that any sender can
//! submit. It shares [`Store`] and [`Scheme`] with `PqaaLeanAccount`'s signer, so one key keeps
//! one count, and like it never signs a digest it is handed.
//!
//! The account cannot read its own nonce, so it cannot judge `n0`; this signer does
//! (docs/sponsor-sent-rotation-lms-alternative.md §4):
//! 1. it takes the account's nonce, `n0` and code from a final block, with its number and hash;
//! 2. it signs `n0` = that nonce, and no other value;
//! 3. it refuses a tree too small to outlast the old one: `2^h_new / K > n0_old + 2^h_old / K - n0`;
//! 4. it refuses a new tree that the account would refuse: the current one, a retired one;
//! 5. it builds `Drot` itself, and shows the new tree, `n0` and the deadline.

use crate::eip712::{keccak256, Address};
use crate::lean_recovery::{
    checked_signature, hexbytes, Revision, Role, Scheme, Store, LEAN_VERIFIER, MAX_STATE_AGE,
    MAX_VALID_SECONDS,
};
use serde::{Deserialize, Serialize};

/// One-time keys per window: `LmsClaimVerifierD`'s K.
pub const K: u64 = 4;
/// Length and Keccak-256 of `PqaaClaimAccountR`'s runtime without its 105-byte tail: the runtime
/// in frame/out/PqaaClaimAccountR.hex. One runtime serves both leanSPHINCS revisions.
pub const RUNTIME: (usize, &str) =
    (594, "ced03a49f5ba439f205757e6501d0b6ac1f3dd69928fe8e4a8dd44b272fcb781");
pub(crate) const TAIL_LEN: usize = 105;
pub(crate) const MAX_CLOCK_LAG: u64 = 60;

type Result<T> = std::result::Result<T, String>;

fn word(x: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}

/// An LMS tree as the account stores it: slot 0, `k0 = u32 lmsType || u32 otsType || I || 8 zero
/// bytes`, and slot 1, the root T1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tree {
    #[serde(with = "hexbytes")]
    pub key: [u8; 32],
    #[serde(with = "hexbytes")]
    pub root: [u8; 32],
}

impl Tree {
    /// From an LMS public key (56 bytes) or a one-level HSS public key (60), as `pqaa pubkey`
    /// prints it.
    pub fn from_public_key(pk: &[u8]) -> Result<Self> {
        let lms = match pk.len() {
            56 => pk,
            60 if u32_at(pk, 0) == 1 => &pk[4..],
            60 => return Err("an HSS key with more than one level".into()),
            n => return Err(format!("an LMS public key has 56 bytes, not {n}")),
        };
        let mut key = [0; 32];
        key[..24].copy_from_slice(&lms[..24]);
        let t = Self { key, root: lms[24..].try_into().expect("32 bytes") };
        t.check()?;
        Ok(t)
    }

    /// The rules `rotate` applies to a new key, without the account's state.
    pub fn check(&self) -> Result<()> {
        if !(5..=9).contains(&self.lms_type()) {
            return Err(format!("LMS type {} is not H5 to H25 (5 to 9)", self.lms_type()));
        }
        if !(1..=4).contains(&self.ots_type()) {
            return Err(format!("LM-OTS type {} is not W1 to W8 (1 to 4)", self.ots_type()));
        }
        if self.key[24..] != [0; 8] {
            return Err("the key's last 8 bytes are not zero".into());
        }
        if self.root == [0; 32] {
            return Err("the root is zero".into());
        }
        Ok(())
    }

    pub fn lms_type(&self) -> u32 {
        u32_at(&self.key, 0)
    }

    pub fn ots_type(&self) -> u32 {
        u32_at(&self.key, 4)
    }

    /// I, the tree's identifier.
    pub fn id(&self) -> [u8; 16] {
        self.key[8..24].try_into().expect("16 bytes")
    }

    /// The tree's height, 5 to 25.
    pub fn height(&self) -> u32 {
        5 * (self.lms_type() - 4)
    }

    /// Windows the tree has: one per transaction nonce, K leaves each.
    pub fn windows(&self) -> u64 {
        (1u64 << self.height()) / K
    }

    /// The account's record that the tree was retired: keccak256(I as a word || 6).
    pub fn retired_slot(&self) -> [u8; 32] {
        let mut b = [0; 64];
        b[16..32].copy_from_slice(&self.id());
        b[63] = 6;
        keccak256(&b)
    }

    /// What the owner reads on the device that made the tree (`pqaa pubkey`) and types on the
    /// recovery device.
    pub fn fingerprint(&self) -> Result<String> {
        self.check()?;
        let mut b = keccak256(b"PQAA LMS tree fingerprint v1").to_vec();
        b.extend(self.key);
        b.extend(self.root);
        let h = hex::encode(&keccak256(&b)[..8]);
        Ok(format!("{}-{}-{}-{}", &h[..4], &h[4..8], &h[8..12], &h[12..]))
    }

    /// H10/W4 and the identifier, for the owner.
    pub fn describe(&self) -> String {
        let w = [1, 2, 4, 8].get(self.ots_type().wrapping_sub(1) as usize).copied().unwrap_or(0);
        format!("H{}/W{w}, I = 0x{}", self.height(), hex::encode(self.id()))
    }
}

/// One rotation of one account: everything `Drot` covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimRotation {
    pub chain_id: u64,
    #[serde(with = "hexbytes")]
    pub account: Address,
    /// The account's slot 0 when this lands: the tree it replaces.
    #[serde(with = "hexbytes")]
    pub slot0: [u8; 32],
    pub new_tree: Tree,
    pub n0: u64,
    pub deadline: u64,
}

impl ClaimRotation {
    /// keccak256(TAG, chainid, account, slot 0, key, root, n0, deadline).
    pub fn digest(&self) -> Result<[u8; 32]> {
        self.new_tree.check()?;
        let mut b = keccak256(b"PQAA PqaaClaimAccountR rotate v1").to_vec();
        b.extend(word(self.chain_id));
        b.extend([0; 12]);
        b.extend(self.account);
        b.extend(self.slot0);
        b.extend(self.args());
        let d = keccak256(&b);
        if d == [0; 32] {
            return Err("the digest is zero".into()); // would stand for the signature hash
        }
        Ok(d)
    }

    fn args(&self) -> Vec<u8> {
        [&self.new_tree.key[..], &self.new_tree.root, &word(self.n0), &word(self.deadline)].concat()
    }

    /// The `rotate` call.
    pub fn calldata(&self) -> Vec<u8> {
        let mut b = keccak256(b"rotate(bytes32,bytes32,uint256,uint256)")[..4].to_vec();
        b.extend(self.args());
        b
    }
}

/// A block and the account in it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Block {
    pub number: u64,
    #[serde(with = "hexbytes")]
    pub hash: [u8; 32],
    pub timestamp: u64,
    pub nonce: u64,
    #[serde(with = "hexbytes")]
    pub slot0: [u8; 32],
    #[serde(with = "hexbytes")]
    pub slot1: [u8; 32],
    #[serde(with = "hexbytes")]
    pub slot2: [u8; 32],
    /// The new tree's retired record.
    #[serde(with = "hexbytes")]
    pub retired: [u8; 32],
}

impl Block {
    pub(crate) fn tree(&self) -> Tree {
        Tree { key: self.slot0, root: self.slot1 }
    }

    pub(crate) fn n0(&self) -> Result<u64> {
        if self.slot2[..24] != [0; 24] {
            return Err("storage slot 2 is malformed".into());
        }
        Ok(u64::from_be_bytes(self.slot2[24..].try_into().expect("8 bytes")))
    }

    pub(crate) fn holds(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        (self.slot0, self.slot1, self.slot2)
    }
}

/// The chain's view of the account, as `frame/claim_state.py` writes it. This signer is offline
/// and cannot tell whether it is true: docs/claim-recovery-signer.md lists what a lie can do.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimSnapshot {
    pub chain_id: u64,
    #[serde(with = "hexbytes")]
    pub account: Address,
    #[serde(with = "hexbytes")]
    pub code: Vec<u8>,
    /// Where `retired` was read: the new tree's [`Tree::retired_slot`].
    #[serde(with = "hexbytes")]
    pub retired_slot: [u8; 32],
    pub head: Block,
    pub finalized: Block,
}

impl ClaimSnapshot {
    /// The account's LMS verifier, if this is a `PqaaClaimAccountR` whose recovery key is
    /// `recovery`, the state is recent and its final block holds a deployed account.
    pub fn check(&self, recovery: &[u8], tree: &Tree, now: u64) -> Result<Address> {
        let not_it = || "the account's code is not PqaaClaimAccountR".to_string();
        let (runtime, tail) = self
            .code
            .split_at_checked(RUNTIME.0)
            .filter(|(_, t)| t.len() == TAIL_LEN)
            .ok_or_else(not_it)?;
        if hex::encode(keccak256(runtime)) != RUNTIME.1 {
            return Err(not_it());
        }
        let mut want = LEAN_VERIFIER.to_vec();
        want.push(recovery.len() as u8);
        want.extend(recovery);
        want.resize(TAIL_LEN - 20, 0);
        if tail[20..] != want {
            return Err("this is not the account's recovery key".into());
        }
        if self.retired_slot != tree.retired_slot() {
            return Err("the state was fetched for another new tree".into());
        }
        let (h, f) = (&self.head, &self.finalized);
        if f.number > h.number || f.timestamp > h.timestamp {
            return Err("the final block is after the head".into());
        }
        if h.timestamp > now.saturating_add(MAX_CLOCK_LAG) {
            return Err("the chain state is from the future: check this computer's clock".into());
        }
        if now.saturating_sub(h.timestamp) > MAX_STATE_AGE {
            return Err("the chain state is more than an hour old: fetch it again".into());
        }
        if f.slot0 == [0; 32] {
            return Err("the account's deployment is not final yet".into());
        }
        if f.nonce > h.nonce {
            return Err("the account's nonce is lower at the head than in the final block".into());
        }
        h.n0()?;
        f.n0()?;
        f.tree().check().map_err(|e| format!("the account's tree is malformed: {e}"))?;
        Ok(tail[..20].try_into().expect("20 bytes"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimRecord {
    pub rotation: ClaimRotation,
    /// The final block it was signed from. An older one is refused from then on.
    pub final_block: u64,
    #[serde(with = "hexbytes")]
    pub signature: Vec<u8>, // empty: signing was started, and may have happened
}

#[derive(Clone, Copy)]
pub struct ClaimRequest<'a> {
    pub state: &'a ClaimSnapshot,
    pub new_tree: &'a Tree,
    pub valid_seconds: u64,
    /// This computer's clock, Unix seconds.
    pub now: u64,
}

/// What the owner is shown besides the rotation.
#[derive(Debug)]
pub struct Shown<'a> {
    pub final_block: &'a Block,
    pub old_tree: Tree,
    pub lms_verifier: Address,
    pub warnings: &'a [String],
}

/// Shows the rotation to the owner; returns the fingerprint they typed.
pub type ClaimConfirm<'a> = dyn FnMut(&ClaimRotation, &Shown) -> Result<String> + 'a;

#[derive(Debug)]
pub struct ClaimSigned {
    pub rotation: ClaimRotation,
    pub digest: [u8; 32],
    pub signature: Vec<u8>,
    /// The signature was made earlier and is returned again.
    pub repeated: bool,
}

/// Signs the rotation of the account to `new_tree`, or returns the one already signed for it.
/// One at a time: it refuses while an earlier rotation to another tree can still land.
pub fn sign_claim_rotation(
    store: &mut Store,
    scheme: &dyn Scheme,
    rq: &ClaimRequest,
    confirm: &mut ClaimConfirm,
) -> Result<ClaimSigned> {
    let (snap, tree) = (rq.state, rq.new_tree);
    store.check_scheme(Role::Recovery, scheme, snap.chain_id)?;
    let rev: Revision = store.state().lean_sphincs;
    let public_key = store.state().public_key.clone();
    tree.check()?;
    let lms_verifier = snap.check(&public_key, tree, rq.now)?;
    if rq.valid_seconds == 0 || rq.valid_seconds > MAX_VALID_SECONDS {
        return Err(format!("a rotation can be valid for 1 to {MAX_VALID_SECONDS} seconds"));
    }
    let (f, h) = (&snap.finalized, &snap.head);
    let here = |r: &ClaimRecord| {
        (r.rotation.chain_id, r.rotation.account) == (snap.chain_id, snap.account)
    };
    let records = &store.state().claim_rotations;
    if records.iter().any(|r| here(r) && r.final_block > f.number) {
        return Err(
            "a rotation was signed from a later final block than this one: the state is old or \
             wrong"
                .into(),
        );
    }
    // 1. The rotation replaces the tree in the final block, so that tree must be the head's too.
    if f.holds() != h.holds() {
        return Err(
            "the account's last change is not final yet: wait, then fetch the state again".into()
        );
    }
    // 4. A tree the account would refuse.
    let old = f.tree();
    if *tree == old {
        return Err("the account already uses this tree".into());
    }
    if tree.id() == old.id() {
        return Err("the new tree has the identifier of the account's current tree".into());
    }
    if f.retired != [0; 32] || h.retired != [0; 32] {
        return Err("the account has retired this tree: a tree is never installed twice".into());
    }
    // 2. and 3.
    let n0 = f.nonce;
    let (old_n0, old_end) = (f.n0()?, f.n0()?.saturating_add(old.windows()));
    if tree.windows() <= old_end.saturating_sub(n0) {
        return Err(format!(
            "the new tree is too small: its {} windows end at nonce {}, before the current tree's, \
             which runs from n0 = {old_n0} to nonce {old_end}. Use a taller tree",
            tree.windows(),
            n0.saturating_add(tree.windows())
        ));
    }

    // One at a time. A signature over this slot 0 is dead once a final block is past its
    // deadline; one over another slot 0 is dead, as that tree is retired and never returns.
    let records = &store.state().claim_rotations;
    let live = |r: &&ClaimRecord| {
        here(r) && r.rotation.slot0 == f.slot0 && f.timestamp <= r.rotation.deadline
    };
    if let Some(x) = records.iter().filter(live).find(|r| r.rotation.new_tree != *tree) {
        return Err(format!(
            "a rotation to tree {} can still land. Submit it, or wait until a final block is past \
             its deadline, {}",
            x.rotation.new_tree.fingerprint()?,
            x.rotation.deadline
        ));
    }
    // The same request again: the rotation already signed, or the one being signed at a crash.
    let same = |r: &&ClaimRecord| {
        live(r)
            && r.rotation.new_tree == *tree
            && r.rotation.n0 == n0
            && r.rotation.deadline >= rq.now
    };
    let at = records.iter().rposition(|r| same(&r));
    if let Some(i) = at.filter(|&i| !records[i].signature.is_empty()) {
        let r = &records[i];
        let digest = r.rotation.digest()?;
        if !scheme.verify(&public_key, &rev.message(&digest), &r.signature)? {
            return Err("a stored signature does not verify: the store is damaged".into());
        }
        return Ok(ClaimSigned {
            rotation: r.rotation.clone(),
            digest,
            signature: r.signature.clone(),
            repeated: true,
        });
    }

    let mut warnings = vec![format!(
        "the account's operational key is checked by the contract at {}: whoever controls it, or \
         a fault in it, controls the account",
        format_args!("0x{}", hex::encode(lms_verifier))
    )];
    if h.nonce > n0 {
        warnings.push(format!(
            "the account has sent {} transaction(s) since the final block: the new tree starts at \
             window {} if this lands now",
            h.nonce - n0,
            h.nonce - n0
        ));
    }
    if store.state().test_only {
        warnings.push("test signing code: not for an account of value".to_string());
    }
    warnings.extend(store.count_warning());

    let rotation = match at {
        Some(i) => store.state().claim_rotations[i].rotation.clone(),
        None => ClaimRotation {
            chain_id: snap.chain_id,
            account: snap.account,
            slot0: f.slot0,
            new_tree: tree.clone(),
            n0,
            deadline: rq.now + rq.valid_seconds,
        },
    };
    let digest = rotation.digest()?;
    if at.is_none() {
        store.check_count(1)?;
    }
    let shown = Shown { final_block: f, old_tree: old, lms_verifier, warnings: &warnings };
    let typed = confirm(&rotation, &shown)?;
    let plain = |s: &str| s.trim().replace('-', "").to_lowercase();
    if plain(&typed) != plain(&tree.fingerprint()?) {
        return Err("the fingerprint does not match the new tree: nothing was signed".into());
    }

    // Durable before the signature exists, so a crash cannot hide one.
    let i = match at {
        Some(i) => i,
        None => {
            let st = store.state_mut();
            st.claim_rotations.push(ClaimRecord {
                rotation: rotation.clone(),
                final_block: f.number,
                signature: vec![],
            });
            st.used += 1;
            store.save()?;
            store.state().claim_rotations.len() - 1
        }
    };
    let signature = checked_signature(scheme, rev, &public_key, &digest)?;
    store.state_mut().claim_rotations[i].signature = signature.clone();
    store.save()?;
    Ok(ClaimSigned { rotation, digest, signature, repeated: false })
}
