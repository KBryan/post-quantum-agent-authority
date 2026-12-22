//! The recovery signer of `PqaaLeanAccount` (docs/lean-recovery-signer.md), without the
//! signature scheme: leanSPHINCS signing has no vetted implementation yet, so it is the trait
//! [`Scheme`]. Everything that decides *whether* and *what* to sign is here.
//!
//! [`sign_rotation`] never takes a digest. It builds `Drot` from the account's state and the
//! new key, and persists the use of the key and the rotation before it signs.

use crate::eip712::{keccak256, Address};
use crate::vfs::{create_dir_durable, durable_write, LockGuard, Vfs};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// `LEANSPHINCS_VERIFIER` and `SECP256K1_VERIFIER` of EIP-8141 (the same at `c1f411a6` and `9d3f9505`).
pub const LEAN_VERIFIER: Address = protocol_verifier(0xa3);
pub const SECP_VERIFIER: Address = protocol_verifier(0xa1);
const TAIL_LEN: usize = 85;

/// The leanSPHINCS revision of a key, fixed when its store is made. EIP-8141 `c1f411a6` pins
/// lean-sphincs `e03316df`; master `9d3f9505` (EIPs #12932) pins `27c690a`. A store written
/// before revisions were recorded is `e03316df`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Revision {
    #[default]
    #[serde(rename = "e03316df")]
    E03316df,
    #[serde(rename = "27c690a")]
    L27c690a,
}

impl Revision {
    pub const ALL: [Revision; 2] = [Revision::E03316df, Revision::L27c690a];

    pub fn name(self) -> &'static str {
        match self {
            Self::E03316df => "e03316df",
            Self::L27c690a => "27c690a",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|r| r.name() == s)
            .ok_or_else(|| format!("unknown leanSPHINCS revision {s}: e03316df or 27c690a"))
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::E03316df => 36,
            Self::L27c690a => 40,
        }
    }

    /// The claim's `msg`: what the key signs. At `e03316df` the verifier appends four zero
    /// bytes; at `27c690a` it takes exactly 40.
    pub const fn msg_len(self) -> usize {
        match self {
            Self::E03316df => 32,
            Self::L27c690a => 40,
        }
    }

    pub const fn sig_len(self) -> usize {
        match self {
            Self::E03316df => 5646,
            Self::L27c690a => 6772,
        }
    }

    /// Signatures one key is specified for (standard profile). At `27c690a` the EIP counts
    /// every signing request, repeats and requests that return no signature included.
    pub const fn limit(self) -> u64 {
        match self {
            Self::E03316df => 340_000,
            Self::L27c690a => 130_687,
        }
    }

    /// Length and Keccak-256 of `PqaaLeanAccount`'s runtime without its 85-byte tail: the
    /// runtime in frame/out/PqaaLeanAccount.hex, and for `27c690a` the one in
    /// frame/out/PqaaLeanAccountWide.hex (frame/lean_wide.py: a 40-byte key gets a 40-byte msg).
    pub const fn runtime(self) -> (usize, &'static str) {
        match self {
            Self::E03316df => {
                (533, "edfd1843607879f5b755a49dac88077934dccf13ae5349a465860f514f2529d2")
            }
            Self::L27c690a => {
                (571, "e120c31c45e2c744a13c0739451fbe4b07898ff4f014f84ab45db8d9d1f4b36b")
            }
        }
    }

    /// A 32-byte message as the claim's `msg`: zero-padded to [`Revision::msg_len`], as the
    /// account pads the rotation digest.
    pub fn message(self, m: &[u8; 32]) -> Vec<u8> {
        let mut v = m.to_vec();
        v.resize(self.msg_len(), 0);
        v
    }

    fn of_key(key: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.key_len() == key.len())
    }
}

/// Longest life of a signed rotation. Until it ends the owner cannot safely sign another one.
pub const MAX_VALID_SECONDS: u64 = 7 * 24 * 3600;
/// Oldest chain state accepted, by this computer's clock, and how far that clock may be behind.
pub const MAX_STATE_AGE: u64 = 3600;
const MAX_CLOCK_LAG: u64 = 60;
/// Most rotations signed by one request.
const MAX_EPOCHS: u64 = 16;

const STATE_FILE: &str = "lean-key.json";
const LOCK_FILE: &str = ".lean-key.lock";

const fn protocol_verifier(last: u8) -> Address {
    let mut a = [0; 20];
    a[18] = 0x81;
    a[19] = last;
    a
}

type Result<T> = std::result::Result<T, String>;

pub(crate) mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(b)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(
        d: D,
    ) -> Result<T, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        let h = s.strip_prefix("0x").ok_or_else(|| D::Error::custom("hex must start with 0x"))?;
        let b = hex::decode(h).map_err(D::Error::custom)?;
        T::try_from(b).map_err(|_| D::Error::custom("hex value has the wrong length"))
    }
}

/// A claim key and the verifier that checks it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    #[serde(with = "hexbytes")]
    pub verifier: Address,
    #[serde(with = "hexbytes")]
    pub key: Vec<u8>,
}

impl Key {
    /// The rules `rotate` applies, plus the key format of the verifiers known here.
    pub fn check(&self) -> Result<()> {
        if self.verifier == [0; 20] {
            return Err("the verifier is the zero address".into());
        }
        if !(32..=64).contains(&self.key.len()) {
            return Err(format!("the key has {} bytes, not 32 to 64", self.key.len()));
        }
        if self.key.iter().all(|b| *b == 0) {
            return Err("the key is all zero".into());
        }
        if self.verifier == LEAN_VERIFIER && Revision::of_key(&self.key).is_none() {
            return Err("a leanSPHINCS key has 36 bytes (e03316df) or 40 (27c690a)".into());
        }
        if self.verifier == SECP_VERIFIER && (self.key.len() != 32 || self.key[..12] != [0; 12]) {
            return Err("a secp256k1 key is an address left-padded to 32 bytes".into());
        }
        Ok(())
    }

    /// verifier, k, key0, key1: 32 bytes each.
    fn words(&self) -> [u8; 128] {
        let mut w = [0; 128];
        w[12..32].copy_from_slice(&self.verifier);
        w[63] = self.key.len() as u8; // at most 64, by `check`
        w[64..64 + self.key.len()].copy_from_slice(&self.key);
        w
    }

    /// What the owner reads on the device that made the key and types on this one.
    pub fn fingerprint(&self) -> Result<String> {
        self.check()?;
        let mut b = keccak256(b"PQAA lean key fingerprint v1").to_vec();
        b.extend(self.words());
        let h = hex::encode(&keccak256(&b)[..8]);
        Ok(format!("{}-{}-{}-{}", &h[..4], &h[4..8], &h[8..12], &h[12..]))
    }

    /// The message a new key signs to show that its holder can use it. The tag keeps it apart
    /// from `Drot`; a transaction's signature hash has 40 bytes.
    pub fn check_message(&self, chain_id: u64, account: &Address) -> Result<[u8; 32]> {
        self.check()?;
        let mut b = keccak256(b"PQAA lean new key check v1").to_vec();
        b.extend(word(chain_id));
        b.extend([0; 12]);
        b.extend(account);
        b.extend(self.words());
        Ok(keccak256(&b))
    }
}

fn word(x: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// One rotation of one account: everything `Drot` covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rotation {
    pub chain_id: u64,
    #[serde(with = "hexbytes")]
    pub account: Address,
    pub epoch: u64,
    pub new_key: Key,
    pub deadline: u64,
}

impl Rotation {
    /// keccak256(TAG, chainid, account, epoch, verifier, k, key0, key1, deadline).
    pub fn digest(&self) -> Result<[u8; 32]> {
        self.new_key.check()?;
        let mut b = keccak256(b"PQAA PqaaLeanAccount rotate v1").to_vec();
        b.extend(word(self.chain_id));
        b.extend([0; 12]);
        b.extend(self.account);
        b.extend(word(self.epoch));
        b.extend(self.new_key.words());
        b.extend(word(self.deadline));
        let d = keccak256(&b);
        if d == [0; 32] {
            return Err("the digest is zero".into()); // would stand for the signature hash
        }
        Ok(d)
    }

    /// The `rotate` call.
    pub fn calldata(&self) -> Vec<u8> {
        let sig = b"rotate(address,uint256,bytes32,bytes32,uint256)";
        let mut b = keccak256(sig)[..4].to_vec();
        b.extend(self.new_key.words());
        b.extend(word(self.deadline));
        b
    }
}

/// A block, and the account's slot 2 in it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct At {
    pub number: u64,
    pub timestamp: u64,
    #[serde(with = "hexbytes")]
    pub slot2: [u8; 32],
}

/// The chain's view of the account, as `frame/lean_state.py` writes it. This signer is offline
/// and cannot tell whether it is true: docs/lean-recovery-signer.md lists what a lie can do.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub chain_id: u64,
    #[serde(with = "hexbytes")]
    pub account: Address,
    #[serde(with = "hexbytes")]
    pub code: Vec<u8>,
    #[serde(with = "hexbytes")]
    pub slot0: [u8; 32],
    #[serde(with = "hexbytes")]
    pub slot1: [u8; 32],
    pub head: At,
    pub finalized: At,
}

fn epoch(slot2: &[u8; 32]) -> u64 {
    u64::from_be_bytes(slot2[24..].try_into().expect("8 bytes"))
}

impl Snapshot {
    /// The account's epoch in the final block and at the head, if this is a `PqaaLeanAccount`
    /// whose recovery key is `recovery` and the state is recent.
    pub fn check(&self, rev: Revision, recovery: &[u8], now: u64) -> Result<(u64, u64)> {
        let (len, hash) = rev.runtime();
        let not_it =
            || format!("the account's code is not PqaaLeanAccount for leanSPHINCS {}", rev.name());
        let (runtime, tail) = self
            .code
            .split_at_checked(len)
            .filter(|(_, t)| t.len() == TAIL_LEN)
            .ok_or_else(not_it)?;
        if hex::encode(keccak256(runtime)) != hash {
            return Err(not_it());
        }
        let mut want = LEAN_VERIFIER.to_vec();
        want.push(recovery.len() as u8);
        want.extend(recovery);
        want.resize(TAIL_LEN, 0);
        if tail != want {
            return Err("this is not the account's recovery key".into());
        }
        if self.finalized.number > self.head.number
            || self.finalized.timestamp > self.head.timestamp
        {
            return Err("the final block is after the head".into());
        }
        if self.head.timestamp > now.saturating_add(MAX_CLOCK_LAG) {
            return Err("the chain state is from the future: check this computer's clock".into());
        }
        if now.saturating_sub(self.head.timestamp) > MAX_STATE_AGE {
            return Err("the chain state is more than an hour old: fetch it again".into());
        }
        if self.finalized.slot2 == [0; 32] {
            return Err("the account's deployment is not final yet".into());
        }
        let (e, f) = (epoch(&self.head.slot2), epoch(&self.finalized.slot2));
        let malformed = |s: &[u8; 32]| s[..3] != [0; 3] || epoch(s) == 0 || epoch(s) > u64::MAX / 2;
        if malformed(&self.head.slot2) || malformed(&self.finalized.slot2) || f > e {
            return Err("storage slot 2 is malformed".into());
        }
        Ok((f, e))
    }

    fn holds(&self, key: &Key) -> bool {
        let w = key.words();
        self.slot0 == w[64..96]
            && self.slot1 == w[96..]
            && self.head.slot2[3] as usize == key.key.len()
            && self.head.slot2[4..24] == key.verifier
    }
}

/// The signature scheme, to be filled by a vetted leanSPHINCS implementation. Keys, messages and
/// signatures have the lengths of one [`Revision`].
pub trait Scheme {
    /// The public key of the secret key it holds.
    fn public_key(&self) -> Result<Vec<u8>>;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool>;
    /// True for a scheme that must not hold a key of value. It is refused on Ethereum mainnet.
    fn test_only(&self) -> bool;
}

pub(crate) fn checked_signature(
    s: &dyn Scheme,
    rev: Revision,
    key: &[u8],
    msg: &[u8; 32],
) -> Result<Vec<u8>> {
    let msg = rev.message(msg);
    let sig = s.sign(&msg)?;
    if sig.len() != rev.sig_len() || !s.verify(key, &msg, &sig)? {
        return Err("the signing code returned a signature that does not verify".into());
    }
    Ok(sig)
}

/// The two keys of an account come from separate seeds and have separate stores. A store's role
/// decides what its key may sign here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Recovery,
    Operational,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    pub rotation: Rotation,
    /// The account's final epoch when this was signed. An older state is refused from then on.
    pub final_epoch: u64,
    #[serde(with = "hexbytes")]
    pub signature: Vec<u8>, // empty: signing was started, and may have happened
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct State {
    version: u32,
    pub role: Role,
    #[serde(default)]
    pub lean_sphincs: Revision,
    #[serde(with = "hexbytes")]
    pub public_key: Vec<u8>,
    pub test_only: bool,
    /// This device's share of the key's signatures, and how many it may have made.
    pub limit: u64,
    pub used: u64,
    pub rotations: Vec<Record>,
    /// Rotations of `PqaaClaimAccountR` (src/claim_recovery.rs), counted with the others. Left out
    /// while empty, so a store that never signed one stays readable by an older `pqaa-lean`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claim_rotations: Vec<crate::claim_recovery::ClaimRecord>,
}

/// A key's count and signed rotations, held under an exclusive lock. It holds no secret.
pub struct Store<'a> {
    fs: &'a dyn Vfs,
    path: PathBuf,
    state: State,
    _lock: LockGuard,
}

impl<'a> Store<'a> {
    pub fn create(
        fs: &'a dyn Vfs,
        dir: &Path,
        role: Role,
        rev: Revision,
        limit: u64,
        scheme: &dyn Scheme,
    ) -> Result<Self> {
        if limit == 0 || limit > rev.limit() {
            return Err(format!("the limit must be 1 to {}", rev.limit()));
        }
        let public_key = scheme.public_key()?;
        if public_key.len() != rev.key_len() {
            return Err(format!("a leanSPHINCS {} key has {} bytes", rev.name(), rev.key_len()));
        }
        Key { verifier: LEAN_VERIFIER, key: public_key.clone() }.check()?;
        create_dir_durable(fs, dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        let lock = fs.lock(&dir.join(LOCK_FILE)).map_err(|e| format!("locking: {e}"))?;
        let path = dir.join(STATE_FILE);
        if fs.read(&path).map_err(|e| e.to_string())?.is_some() {
            return Err(format!("{} already exists", path.display()));
        }
        let (test_only, rotations) = (scheme.test_only(), vec![]);
        let state = State {
            version: 1,
            role,
            lean_sphincs: rev,
            public_key,
            test_only,
            limit,
            used: 0,
            rotations,
            claim_rotations: vec![],
        };
        let s = Self { fs, path, state, _lock: lock };
        s.save()?;
        Ok(s)
    }

    pub fn open(fs: &'a dyn Vfs, dir: &Path) -> Result<Self> {
        let path = dir.join(STATE_FILE);
        let read = || fs.read(&path).map_err(|e| format!("reading {}: {e}", path.display()));
        let missing = || format!("no key store in {}", dir.display());
        read()?.ok_or_else(missing)?; // before a lock file is created
        let lock = fs.lock(&dir.join(LOCK_FILE)).map_err(|e| format!("locking: {e}"))?;
        let b = read()?.ok_or_else(missing)?;
        let state: State =
            serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display()))?;
        let rev = state.lean_sphincs;
        if state.version != 1
            || state.public_key.len() != rev.key_len()
            || state.limit > rev.limit()
        {
            return Err(format!("{}: unknown version or key", path.display()));
        }
        Ok(Self { fs, path, state, _lock: lock })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub(crate) fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }

    pub(crate) fn save(&self) -> Result<()> {
        let b = serde_json::to_vec_pretty(&self.state).map_err(|e| e.to_string())?;
        durable_write(self.fs, &self.path, &b, 0o600)
            .map_err(|e| format!("writing {}: {e}", self.path.display()))
    }

    pub(crate) fn check_scheme(
        &self,
        role: Role,
        scheme: &dyn Scheme,
        chain_id: u64,
    ) -> Result<()> {
        if self.state.role != role {
            return Err(match role {
                Role::Recovery => "this is an operational key: only the recovery key rotates",
                Role::Operational => "this is a recovery key: it signs rotations only",
            }
            .into());
        }
        if (scheme.test_only() || self.state.test_only) && chain_id == 1 {
            return Err("test signing code is refused on Ethereum mainnet".into());
        }
        if scheme.test_only() != self.state.test_only
            || scheme.public_key()? != self.state.public_key
        {
            return Err("the signing code does not hold this store's key".into());
        }
        Ok(())
    }

    pub(crate) fn check_count(&self, more: u64) -> Result<()> {
        if self.state.used.saturating_add(more) > self.state.limit {
            return Err(format!("the key has used its {} signatures", self.state.limit));
        }
        Ok(())
    }

    /// A warning from 80% of the limit.
    pub fn count_warning(&self) -> Option<String> {
        let (used, limit) = (self.state.used, self.state.limit);
        (used >= limit - limit / 5)
            .then(|| format!("{used} of this key's {limit} signatures are used: replace it"))
    }
}

/// The file that carries a new key to the recovery device.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewKeyFile {
    pub new_key: Key,
    /// Over [`Key::check_message`]; empty if the key was not checked.
    #[serde(with = "hexbytes")]
    pub check_signature: Vec<u8>,
}

/// On the device that holds the new operational key: signs its check message.
pub fn prove_new_key(
    store: &mut Store,
    scheme: &dyn Scheme,
    chain_id: u64,
    account: &Address,
) -> Result<NewKeyFile> {
    store.check_scheme(Role::Operational, scheme, chain_id)?;
    store.check_count(1)?;
    let new_key = Key { verifier: LEAN_VERIFIER, key: store.state.public_key.clone() };
    let msg = new_key.check_message(chain_id, account)?;
    store.state.used += 1;
    store.save()?;
    let rev = store.state.lean_sphincs;
    let check_signature = checked_signature(scheme, rev, &new_key.key, &msg)?;
    Ok(NewKeyFile { new_key, check_signature })
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub state: &'a Snapshot,
    pub new_key: &'a NewKeyFile,
    /// Accept a new key that was not shown to work.
    pub unchecked_new_key: bool,
    /// Sign although an earlier rotation to another key can still land, or the account's last
    /// one is not final: see [`sign_rotation`].
    pub replace: bool,
    pub valid_seconds: u64,
    /// This computer's clock, Unix seconds.
    pub now: u64,
}

/// Shows rotations and warnings to the owner; returns the fingerprint they typed.
pub type Confirm<'a> = dyn FnMut(&[Rotation], &[String]) -> Result<String> + 'a;

#[derive(Debug)]
pub struct Signed {
    pub rotation: Rotation,
    pub digest: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug)]
pub struct Outcome {
    /// One rotation to the new key per epoch, consecutive.
    pub signed: Vec<Signed>,
    /// The signatures were made earlier and are returned again.
    pub repeated: bool,
    /// The last epoch at which an earlier signature can install another key. The new key is
    /// settled when the account holds it at a later epoch, in a final block.
    pub last_other_epoch: Option<u64>,
}

/// Signs the rotation to the new key, or returns what was already signed for it. `confirm`
/// shows the rotations and their warnings to the owner and returns the fingerprint they typed.
///
/// Normally this is one rotation, for the account's epoch, and only if no earlier one to
/// another key can still land. With [`Request::replace`] it is one for every epoch the account
/// can be in: from the final block's to one past the last earlier signature. Whichever of those
/// lands, one to the new key is ready for the next epoch, so the owner has the last word
/// (tla/LeanReplace.tla).
pub fn sign_rotation(
    store: &mut Store,
    scheme: &dyn Scheme,
    rq: &Request,
    confirm: &mut Confirm,
) -> Result<Outcome> {
    let (snap, new_key) = (rq.state, &rq.new_key.new_key);
    let check_signature = &rq.new_key.check_signature;
    store.check_scheme(Role::Recovery, scheme, snap.chain_id)?;
    new_key.check()?;
    let rev = store.state.lean_sphincs;
    if new_key.verifier == LEAN_VERIFIER && new_key.key.len() != rev.key_len() {
        return Err(format!(
            "the new key is not a leanSPHINCS {} key, as this account's are: it has {} bytes, not {}",
            rev.name(),
            new_key.key.len(),
            rev.key_len()
        ));
    }
    let (final_epoch, head_epoch) = snap.check(rev, &store.state.public_key, rq.now)?;
    if new_key.key == store.state.public_key {
        return Err("the new key is the recovery key".into());
    }
    if rq.valid_seconds == 0 || rq.valid_seconds > MAX_VALID_SECONDS {
        return Err(format!("a rotation can be valid for 1 to {MAX_VALID_SECONDS} seconds"));
    }
    let here =
        |r: &Record| (r.rotation.chain_id, r.rotation.account) == (snap.chain_id, snap.account);
    if store.state.rotations.iter().any(|r| here(r) && r.final_epoch > final_epoch) {
        return Err(
            "a rotation was signed from a later state than this one: it is old or wrong".into()
        );
    }
    if !rq.replace {
        if snap.finalized.slot2 != snap.head.slot2 {
            return Err("the account's last change is not final yet: wait, then fetch the state \
                        again, or use --replace if it must not stand"
                .into());
        }
        if snap.holds(new_key) {
            return Err("the account already uses this key".into());
        }
    }

    // A signature is dead once the account's final epoch has passed it, or a final block is past
    // its deadline. The others can still land.
    let live: Vec<usize> = (0..store.state.rotations.len())
        .filter(|&i| {
            let r = &store.state.rotations[i];
            here(r)
                && r.rotation.epoch >= final_epoch
                && snap.finalized.timestamp <= r.rotation.deadline
        })
        .collect();
    let others = || {
        live.iter().map(|&i| &store.state.rotations[i].rotation).filter(|x| x.new_key != *new_key)
    };
    let last_other_epoch = others().map(|x| x.epoch).max();
    let last_other_deadline = others().map(|x| x.deadline).max().unwrap_or(0);
    if let (Some(x), false) = (others().next(), rq.replace) {
        return Err(format!(
            "a rotation to key {} can still land. Submit it, wait until a final block is past its \
             deadline, {}, or use --replace",
            x.new_key.fingerprint()?,
            x.deadline
        ));
    }
    // Both ends are the account's epoch unless this replaces something.
    let last = head_epoch.max(last_other_epoch.map_or(0, |e| e + 1));
    let epochs = final_epoch..=last;
    if last - final_epoch >= MAX_EPOCHS {
        return Err(format!(
            "this needs more than {MAX_EPOCHS} signatures: wait until some of the \
                            earlier rotations are final or past their deadlines"
        ));
    }

    // Signatures already made for this key serve if they cover every epoch and outlast the others.
    let reused: Option<Vec<usize>> = epochs
        .clone()
        .map(|e| {
            live.iter().copied().rev().find(|&i| {
                let x = &store.state.rotations[i].rotation;
                x.epoch == e
                    && x.new_key == *new_key
                    && x.deadline >= rq.now.max(last_other_deadline)
            })
        })
        .collect();

    let mut warnings = Vec::new();
    if new_key.verifier == LEAN_VERIFIER && !check_signature.is_empty() {
        let msg = new_key.check_message(snap.chain_id, &snap.account)?;
        if !scheme.verify(&new_key.key, &rev.message(&msg), check_signature)? {
            return Err("the new key's check signature does not verify".into());
        }
    } else if rq.unchecked_new_key {
        warnings.push(
            "the new key was NOT shown to work: if it does not, only another rotation gives the \
             account back"
                .to_string(),
        );
    } else {
        return Err("the new key was not shown to work: give its check signature, or accept the \
                    risk explicitly"
            .into());
    }
    if new_key.verifier != LEAN_VERIFIER && new_key.verifier != SECP_VERIFIER {
        warnings.push(
            "the verifier is not leanSPHINCS or secp256k1: whoever controls it, or a fault in it, \
             controls the account"
                .to_string(),
        );
    }
    if let Some(e) = last_other_epoch {
        warnings.push(format!(
            "an earlier rotation to another key can still land first. Keep submitting the one for \
             the account's current epoch until the account holds the new key at epoch {} or later",
            e + 1
        ));
    }
    if store.state.test_only {
        warnings.push("test signing code: not for an account of value".to_string());
    }
    warnings.extend(store.count_warning());

    let finish = |store: &Store, at: &[usize], repeated| -> Result<Outcome> {
        let mut signed = Vec::new();
        for r in at.iter().map(|&i| &store.state.rotations[i]) {
            let (rotation, signature) = (r.rotation.clone(), r.signature.clone());
            let digest = rotation.digest()?;
            if !scheme.verify(&store.state.public_key, &rev.message(&digest), &signature)? {
                return Err("a stored signature does not verify: the store is damaged".into());
            }
            signed.push(Signed { rotation, digest, signature });
        }
        Ok(Outcome { signed, repeated, last_other_epoch })
    };
    let unsigned = |store: &Store, at: &[usize]| -> Vec<usize> {
        at.iter().copied().filter(|&i| store.state.rotations[i].signature.is_empty()).collect()
    };
    if let Some(at) = reused.as_ref().filter(|at| unsigned(store, at).is_empty()) {
        return finish(store, at, true);
    }

    // What is missing: the rest of a set that was stopped while signing, unchanged, or a new set.
    let deadline = (rq.now + rq.valid_seconds).max(last_other_deadline);
    let fresh: Vec<Record> = match reused {
        Some(_) => vec![],
        None => epochs
            .map(|epoch| Record {
                rotation: Rotation {
                    chain_id: snap.chain_id,
                    account: snap.account,
                    epoch,
                    new_key: new_key.clone(),
                    deadline,
                },
                final_epoch,
                signature: vec![],
            })
            .collect(),
    };
    let n = store.state.rotations.len();
    let at = reused.unwrap_or_else(|| (n..n + fresh.len()).collect());
    let rotations: Vec<Rotation> = at
        .iter()
        .map(|&i| if i < n { &store.state.rotations[i] } else { &fresh[i - n] }.rotation.clone())
        .collect();
    let digests = rotations.iter().map(Rotation::digest).collect::<Result<Vec<_>>>()?;
    let missing = |i: usize| i >= n || store.state.rotations[i].signature.is_empty();
    let more = at.iter().filter(|&&i| missing(i)).count() as u64;
    store.check_count(more)?;
    let typed = confirm(&rotations, &warnings)?;
    let plain = |s: &str| s.trim().replace('-', "").to_lowercase();
    if plain(&typed) != plain(&new_key.fingerprint()?) {
        return Err("the fingerprint does not match the new key: nothing was signed".into());
    }

    // Durable before any signature exists, so a crash cannot hide one.
    store.state.rotations.extend(fresh);
    store.state.used += more;
    store.save()?;
    for (&i, digest) in at.iter().zip(&digests) {
        if store.state.rotations[i].signature.is_empty() {
            let signature = checked_signature(scheme, rev, &store.state.public_key, digest)?;
            store.state.rotations[i].signature = signature;
        }
    }
    store.save()?;
    finish(store, &at, false)
}
