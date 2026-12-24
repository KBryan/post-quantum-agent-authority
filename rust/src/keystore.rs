//! Crash-safe, rollback-detecting LMS key store (PQAA spec §7).
//!
//! # Leaf states (spec §7.1)
//!
//! `Free ──reserve──▶ Reserved ──bind(D)──▶ Bound(D)`, plus `Burnt` (a leaf below `next`
//! that is neither reserved nor bound: lost to a crash or skipped by chain sync). Nothing
//! ever returns to `Free`, and `Bound(D)` never changes.
//!
//! # Persistence (spec §7.2)
//!
//! Every replica directory (the primary plus one or more witnesses) holds a state file
//! `state-<keyId>.bin` containing `next`, the reserved set and the bound map. Every state
//! change is written with [`vfs::durable_write`] to **all** replicas before the call
//! returns. There is no cached state: each operation takes the in-process mutex and the
//! inter-process lock of every replica, re-reads and merges every replica, repairs
//! diverged replicas, applies the transition and writes it everywhere.
//!
//! # Merge / recovery (spec §7.3)
//!
//! `next = max(next_r)`; bound maps are united, and two different digests for the same
//! leaf is [`Error::Equivocation`] (the store refuses every operation), unless the open
//! names [`OpenOptions::burn_equivocating_leaves`]: then each such leaf is burnt (G1). A
//! leaf burnt that way is recorded in the state file and stays burnt in every later merge,
//! whatever another replica binds it to. A leaf is
//! `Reserved` only if every replica has it `Reserved`; a leaf the replicas disagree on is
//! burnt, never reassigned. Replicas that disagree on `next`
//! produce a [`Warning::RollbackDetected`] and are rewritten from the merged state.
//!
//! A reachable replica with no state file, while another replica has one, is refused with
//! [`Error::ReplicaStateMissing`]: a wiped witness next to a rolled-back primary would
//! otherwise let the store continue from a stale `next`. Opening with
//! [`OpenOptions::repair_missing_replicas`] naming such replicas rewrites them once, during
//! the open. A replica the state files record (one that was written to and has since lost
//! its state file) is rewritten only if a witness they record still has its state file:
//! witnesses are never rolled back (A-MONO), so the merge then contains every acknowledged
//! consumption. If only the primary survives, nothing local can tell whether it was rolled
//! back, and the open fails with [`Error::NoSurvivingWitness`] whatever the options say.
//! A replica the state files do not record (a witness just added) is initialised from the
//! replicas present, as before.
//!
//! Each state file also records the replica set it was written to. A replica recorded by
//! any reachable replica but missing from the configured set (deleted from `key.json`, or
//! a later `--witness` left off) is refused with [`Error::ReplicaDropped`] until the
//! operator retires it explicitly ([`OpenOptions::retire_replicas`]). Without this, the
//! store would open on fewer replicas with no warning, and a rolled-back primary would go
//! unnoticed.
//!
//! # Frame-transaction keys (EIP-8141)
//!
//! A key created with [`KeygenOptions::frame`] serves one `(chainId, sender)` and gives each
//! account nonce `n` the leaf window `[K·(n − n₀), K·(n − n₀) + K)` ([`FrameParams`]). It
//! allocates only through [`KeyStore::frame_sign`] and syncs only through
//! [`KeyStore::frame_sync`]. The ERC-1271 allocator (`reserve`, `sync_with_chain`) refuses it,
//! and the frame calls refuse other keys.
//!
//! The window changes only *which* leaf `next` is moved to, never the state machine:
//! `frame_sign` first raises `next` to the window start (burning anything skipped), then
//! hands out `next`. `next` never decreases, so no leaf is handed out twice whatever nonce
//! is asked for and whatever `K` and `n₀` say. A wrong `K`, `n₀` or nonce can only make the
//! signature inadmissible on chain, or burn leaves.

use crate::eip712::key_id;
use crate::frame::{FrameParams, WindowBy};
use crate::lms::{self, LmsPublicKey, LmsType, OtsType, PrivateKey, Tree};
use crate::vfs::{create_dir_durable, durable_write, durable_write_at, LockGuard, RealFs, Vfs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const META_FILE: &str = "key.json";
pub const SEED_FILE: &str = "seed.bin";
pub const TREE_FILE: &str = "tree.cache";
pub const LOCK_FILE: &str = ".pqaa.lock";
const SEED_MAGIC: &[u8; 8] = b"PQAASD01";
/// State file format v1: no recorded replica set. Still read; rewritten as v2.
const STATE_MAGIC_V1: &[u8; 8] = b"PQAAST01";
/// State file format v2: v1 plus the replica set the state was written to. Still read;
/// rewritten as v3.
const STATE_MAGIC_V2: &[u8; 8] = b"PQAAST02";
/// State file format v3: v2 plus every replica ever recorded as the primary (Phase 8 third
/// review: a former primary must never count as a surviving witness). Still read; rewritten
/// as v4.
const STATE_MAGIC_V3: &[u8; 8] = b"PQAAST03";
/// State file format v4: v3 plus the leaves burnt because the replicas bound them to two
/// digests (Phase 8, G1). The mark is sticky: it wins over a binding on any replica. Still
/// read; rewritten as v5.
const STATE_MAGIC_V4: &[u8; 8] = b"PQAAST04";
/// State file format v5: v4 plus the `n0` a frame key bound at its first signature (Phase 8,
/// G4), if any. Still read; rewritten as v6.
const STATE_MAGIC_V5: &[u8; 8] = b"PQAAST05";
/// State file format v6: v5 plus the identity (inode number) of each replica's directory, as
/// first seen (Phase 8, R13): a retire must mark that directory and no other.
const STATE_MAGIC: &[u8; 8] = b"PQAAST06";
/// A retired replica's state file is overwritten with `RETIRED_MAGIC ‖ keyId` (Phase 8 R3a):
/// the replica can never be used again, and deleting the file only makes it a lost replica.
const RETIRED_MAGIC: &[u8; 8] = b"PQAARTRD";

/// Default exhaustion reserve: the last leaf of a master key is kept for `Rotate`.
pub const DEFAULT_RESERVED_TAIL: u32 = 1;

pub type Digest32 = [u8; 32];

// ---------------------------------------------------------------------------------------
// Errors and warnings
// ---------------------------------------------------------------------------------------

#[derive(Debug)]
pub enum Error {
    Io {
        context: String,
        source: std::io::Error,
    },
    /// A key (or a state file for it) already exists where keygen would write.
    AlreadyExists(PathBuf),
    /// No `key.json` in the directory.
    NotInitialized(PathBuf),
    Corrupt {
        path: PathBuf,
        reason: String,
    },
    /// Seed, public key, key id or tree do not belong together.
    KeyMismatch(String),
    /// A configured witness directory cannot be reached.
    WitnessUnavailable {
        path: PathBuf,
        reason: String,
    },
    /// No replica has a state file for this key.
    StateMissing,
    /// These reachable replicas have no state file while another replica has one (a wiped
    /// or newly added replica), and the open did not name all of them in
    /// [`OpenOptions::repair_missing_replicas`]. No state file was written. `present` gives
    /// `next` for each replica that has a state file, so the operator can check it (for
    /// example against the on-chain nonce) before repairing.
    ReplicaStateMissing {
        missing: Vec<PathBuf>,
        present: Vec<(PathBuf, u32)>,
    },
    /// A replica recorded in the state files has lost its state file, or is being retired,
    /// and no recorded witness that stays has a state file: only the primary survives. The primary may have been rolled back
    /// (a restored backup), and nothing local can tell: neither its `next` nor a comparison
    /// with the on-chain nonce sees a signature that was released but not included (G2,
    /// G2b). Repairing from it could sign a used leaf again, so no option allows it. No
    /// state file was written. The key must not sign again: rotate it (an operational key)
    /// or treat it as lost (a recovery key).
    NoSurvivingWitness {
        lost: Vec<PathBuf>,
        present: Vec<(PathBuf, u32)>,
    },
    /// A configured replica was retired from this key's replica set (its state file is the
    /// tombstone that retiring writes). Its state stopped receiving writes when it was retired, so it is
    /// no evidence of what was consumed since, and a store that uses it is a second store for
    /// the seed (G3). No state file was written. Remove it from the configuration.
    ReplicaRetired {
        replica: PathBuf,
    },
    /// A replica named to be retired cannot be reached, so the open could not mark it with a
    /// tombstone (Phase 8, the open part of G3: `docs/phase8-g3-design.md`, option A). An
    /// unmarked replica that comes back (a disk mounted again, another host) would be a second
    /// store for the seed. No state file or tombstone was written (the open may have rebuilt the
    /// primary's tree cache, which is derived from the seed; review finding R10). Make it
    /// reachable and retry; only if
    /// its medium is destroyed, create an empty directory at that exact path and retire it with
    /// [`OpenOptions::retire_destroyed_replicas`].
    RetireUnreachable {
        replica: PathBuf,
    },
    /// A replica named to be retired (`OpenOptions::retire_replicas`) holds neither this key's
    /// state file nor its tombstone, so the directory at its path is not the replica: for
    /// example the empty mount point of an unmounted disk (review finding R2,
    /// `docs/phase8-r2-design.md`). Marking it would leave the replica itself unmarked, a second
    /// store for the seed when it comes back. No state file or tombstone was written (only the
    /// tree cache may have been rebuilt, R10). Make the replica's medium
    /// reachable at that path and retry; only if the medium is destroyed, retire the directory
    /// with [`OpenOptions::retire_destroyed_replicas`].
    RetireNoEvidence {
        replica: PathBuf,
    },
    /// The directory at a replica's path (to retire) is not the one the store first wrote as that
    /// replica (review finding R13), or no state file records which one that is (`recorded`
    /// empty). Nothing was written.
    RetireWrongDirectory {
        replica: PathBuf,
        recorded: Vec<u64>,
        found: u64,
    },
    /// The replica set has no witness: only the primary. Spec §7.2 requires a primary and at
    /// least one witness on an independent medium, because a single replica can be rolled
    /// back (snapshot, backup restore, VM clone) and then sign a used leaf again. Nothing
    /// was created, read into the store or written. Configure a witness, or pass
    /// [`KeygenOptions::insecure_no_witness`] / [`OpenOptions::insecure_no_witness`].
    NoWitness,
    /// A replica recorded in the state files is not among the configured replicas (it was
    /// deleted from `key.json`, or a witness added with `--witness` was left off). Opening
    /// on fewer replicas would lose the rollback evidence they hold. No state file was
    /// written. Pass the replica again, or retire it explicitly
    /// ([`OpenOptions::retire_replicas`]).
    ReplicaDropped {
        dropped: Vec<PathBuf>,
        configured: Vec<PathBuf>,
    },
    /// Two replicas bind `leaf` to different digests. The store refuses to sign.
    Equivocation {
        leaf: u32,
        a: Digest32,
        b: Digest32,
    },
    /// No leaf can be handed out (`limit` excludes the rotation reserve unless requested).
    Exhausted {
        next: u32,
        limit: u32,
        capacity: u32,
    },
    /// `bind` on a leaf that is not `Reserved` (or `Bound` to the same digest).
    NotReserved {
        leaf: u32,
        state: LeafState,
    },
    /// `sign` on a leaf that is not `Bound(digest)`.
    NotBound {
        leaf: u32,
        state: LeafState,
        digest: Digest32,
    },
    LeafOutOfRange {
        leaf: u32,
        capacity: u32,
    },
    InvalidArgument(String),
    /// The rotation cannot land with the leaf it would use (R20); no leaf was used.
    RotationRefused(String),
    /// The transaction would fail with the leaf it would use; no leaf was used.
    TransactionRefused(String),
    /// A frame-transaction key used through the ERC-1271 allocator, or the reverse.
    WrongPurpose(String),
    /// Every leaf of this nonce's window is already used (`K` variants signed, or the window
    /// was skipped). Retransmit a variant already signed, or recover (spec: rotation).
    NonceWindowExhausted {
        nonce: u64,
        lo: u32,
        hi: u32,
        next: u32,
    },
    /// Signing this nonce, or syncing to it, would skip `windows` whole windows in which no leaf
    /// is used, and burn `leaves` leaves, and the caller stated a skip of `stated` windows.
    /// Nothing was written.
    WindowsSkipped {
        nonce: u64,
        windows: u32,
        leaves: u32,
        stated: u32,
    },
    /// G4: a frame key whose `n0` is bound at its first signature was asked to sign without
    /// the chain's `n0` (`frame-sign --n0`), before any signature bound it.
    StartNonceUnbound,
    /// G4: the `n0` given is not the key's `n0` (bound at keygen or at the first signature).
    /// Nothing was signed and no leaf was used.
    StartNonceMismatch {
        bound: u64,
        given: u64,
    },
    /// G4: two replicas record different `n0` values for this key. The store refuses.
    StartNonceConflict {
        a: u64,
        b: u64,
    },
    /// A chain sync to this used nonce would burn `leaves` free or reserved leaves, and the caller
    /// stated `stated`. No leaf was burnt. If the nonce is right, this store is behind the chain
    /// (restored from a backup, or not the key's only one) and must not sign until synced.
    SyncBurnsLeaves {
        max_used_nonce: u32,
        leaves: u32,
        stated: u32,
    },
    /// Going to this recovery floor would burn `leaves` unused leaves of a recovery key, and the
    /// caller stated a skip of `stated` leaves. Nothing was written.
    LeavesSkipped {
        floor: u32,
        leaves: u32,
        stated: u32,
    },
    /// A recovery key has no free leaf at or above the account's recovery floor.
    RecoveryExhausted {
        floor: u32,
        next: u32,
        capacity: u32,
    },
    /// The nonce has no window in this tree (`nonce < n₀`, or past the last full window).
    NonceOutOfRange {
        nonce: u64,
    },
    /// The freshly produced signature did not verify (corrupted tree cache leaf?).
    /// It has not been released.
    SelfCheckFailed {
        leaf: u32,
        reason: lms::LmsError,
    },
    Random(String),
    /// `key.json` does not record a signing context this implementation supports: a
    /// `version` other than [`META_VERSION`], or a `context` other than [`SIGNING_CONTEXT`].
    /// Signing under another key derivation, randomiser derivation or encoding could produce
    /// a second signature value for a leaf that is already bound (AP2 condition 5), so the
    /// store refuses to open. Nothing was read into the store or written.
    UnsupportedContext(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = |d: &Digest32| format!("0x{}", hex::encode(d));
        match self {
            Self::Io { context, source } => write!(f, "I/O error while {context}: {source}"),
            Self::AlreadyExists(p) => write!(f, "refusing to overwrite existing key material at {}", p.display()),
            Self::NotInitialized(p) => write!(f, "no key in {} (missing {META_FILE}); run keygen first", p.display()),
            Self::Corrupt { path, reason } => write!(f, "corrupt file {}: {reason}", path.display()),
            Self::KeyMismatch(r) => write!(f, "key material mismatch: {r}"),
            Self::WitnessUnavailable { path, reason } => {
                write!(f, "witness replica {} unavailable: {reason}", path.display())
            }
            Self::StateMissing => write!(f, "no replica has a state file for this key; refusing to start from leaf 0"),
            Self::ReplicaStateMissing { missing, present } => {
                write!(f, "replica(s) without a state file for this key while another replica has one: ")?;
                for (i, p) in missing.iter().enumerate() {
                    write!(f, "{}{}", if i > 0 { ", " } else { "" }, p.display())?;
                }
                write!(f, " (replicas with a state file:")?;
                for (p, next) in present {
                    write!(f, " {}: next={next}", p.display())?;
                }
                write!(
                    f,
                    "); refusing to continue. If no replica was rolled back (or a witness was just added), \
                     reopen naming each of them for repair (CLI: status or sync with \
                     --repair-missing-replica DIR) to rewrite them"
                )
            }
            Self::NoSurvivingWitness { lost, present } => {
                write!(f, "replica(s) recorded for this key have lost their state file or are being retired: ")?;
                for (i, p) in lost.iter().enumerate() {
                    write!(f, "{}{}", if i > 0 { ", " } else { "" }, p.display())?;
                }
                write!(f, " (replicas with a state file:")?;
                for (p, next) in present {
                    write!(f, " {}: next={next}", p.display())?;
                }
                write!(
                    f,
                    "); no recorded witness survives, so nothing local can show that the primary \
                     was not rolled back, and a released signature that was never included is \
                     invisible to the on-chain nonce. Refusing to continue; no repair option \
                     overrides this. Do not sign with this key again: rotate it, or for a \
                     recovery key treat recovery as lost"
                )
            }
            Self::ReplicaRetired { replica } => write!(
                f,
                "replica {} was retired from this key's replica set; refusing to use it (it \
                 is no evidence of what was consumed since, and using it would make a second \
                 store for the seed). Remove it from {META_FILE} and from --witness",
                replica.display()
            ),
            Self::RetireUnreachable { replica } => write!(
                f,
                "replica {} (to retire) cannot be reached, so it cannot be marked as retired; \
                 refusing (an unmarked replica that comes back is a second store for the seed). \
                 No state file or tombstone was written (only the primary's tree cache, derived \
                 from the seed, may have been rebuilt). Make it reachable and retry. Only if its \
                 medium is \
                 destroyed, create an empty directory at exactly that path and retire it with \
                 --retire-destroyed-replica: if the original survives anywhere (another host, a \
                 disk mounted over it again), the key forks",
                replica.display()
            ),
            Self::RetireNoEvidence { replica } => write!(
                f,
                "replica {} (to retire) holds neither this key's state file nor its tombstone, \
                 so the directory there is not the replica (an unmounted disk's mount point?); \
                 refusing (marking it would leave the replica unmarked, a second store for the \
                 seed when it comes back). No state file or tombstone was written (only the \
                 primary's tree cache may have been rebuilt). Make the replica reachable at \
                 that path and retry. Only if its medium is destroyed, use \
                 --retire-destroyed-replica: if the original survives anywhere, the key forks",
                replica.display()
            ),
            Self::RetireWrongDirectory { replica, recorded, found } if recorded.is_empty() => {
                write!(
                    f,
                    "no state file records which directory replica {} (to retire) is (the one \
                     there has inode {found}): no open by this version has had it configured. \
                     Refusing. No state file or tombstone was written. Open the key once with \
                     that replica configured and reachable, then retire it",
                    replica.display()
                )
            }
            Self::RetireWrongDirectory { replica, recorded, found } => write!(
                f,
                "the directory at {} (to retire) is not the one this key's replica was written \
                 to: its inode is {found}, recorded {recorded:?}. It may be a copy that an \
                 unmounted disk had hidden; refusing (marking it would leave the replica \
                 unmarked, a second store for the seed when it comes back). No state file or \
                 tombstone was written. Make the replica reachable at that path and retry. Only \
                 if the original directory is destroyed, empty this one and use \
                 --retire-destroyed-replica: if the original survives anywhere, the key forks",
                replica.display()
            ),
            Self::NoWitness => write!(
                f,
                "no witness replica: spec §7.2 requires a primary and at least one witness on an \
                 independent medium, since a single replica can be rolled back and then sign a \
                 used leaf again. Pass --witness DIR (for an existing key, also \
                 --repair-missing-replica DIR once to initialise it), or --insecure-no-witness \
                 to accept that risk for this call only"
            ),
            Self::ReplicaDropped { dropped, configured } => {
                write!(f, "replica(s) recorded in the state files but not configured: ")?;
                for (i, p) in dropped.iter().enumerate() {
                    write!(f, "{}{}", if i > 0 { ", " } else { "" }, p.display())?;
                }
                write!(f, " (configured:")?;
                for p in configured {
                    write!(f, " {}", p.display())?;
                }
                write!(
                    f,
                    "); refusing to continue on fewer replicas. Pass each of them with --witness \
                     (or list it in {META_FILE}), or, if it is really gone and no replica was rolled \
                     back, reopen retiring it (CLI: status or sync with --retire-replica DIR)"
                )
            }
            Self::Equivocation { leaf, a, b } => write!(
                f,
                "EQUIVOCATION: replicas bind leaf {leaf} to different digests {} and {}; refusing to sign \
                 (see rust/README.md \"Equivocation\"; an open with --burn-equivocating-leaves burns the leaf)",
                h(a),
                h(b)
            ),
            Self::Exhausted { next, limit, capacity } => write!(
                f,
                "key exhausted: next leaf {next} >= limit {limit} (capacity {capacity}; the remaining tail is reserved for rotation)"
            ),
            Self::NotReserved { leaf, state } => write!(f, "cannot bind leaf {leaf}: it is {state}, not reserved"),
            Self::NotBound { leaf, state, digest } => {
                write!(f, "cannot sign leaf {leaf} for digest {}: leaf is {state}", h(digest))
            }
            Self::LeafOutOfRange { leaf, capacity } => write!(f, "leaf {leaf} out of range (capacity {capacity})"),
            Self::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
            Self::RotationRefused(s) => write!(f, "not a rotation the account accepts: {s}"),
            Self::TransactionRefused(s) => write!(f, "not a transaction the account accepts: {s}"),
            Self::WrongPurpose(s) => write!(f, "wrong key purpose: {s}"),
            Self::NonceWindowExhausted { nonce, lo, hi, next } => write!(
                f,
                "nonce {nonce}: every leaf of its window [{lo}, {hi}) is used (next = {next}); \
                 retransmit a signed variant or rotate"
            ),
            Self::WindowsSkipped { nonce, windows, leaves, stated } => write!(
                f,
                "going to nonce {nonce} would skip {windows} whole windows with no used leaf and \
                 burn {leaves} leaves for good, and the skip stated is {stated}; nothing was \
                 written. If the nonce is right, state it: --skip-windows {windows}"
            ),
            Self::StartNonceUnbound => write!(
                f,
                "this key binds n0 at its first signature: give --rotated-log FILE, the Rotated \
                 log (or the receipt) of the rotation that installed it, once it is final"
            ),
            Self::StartNonceMismatch { bound, given } => write!(
                f,
                "n0 mismatch: this key's n0 is {bound}, the chain's is {given}; nothing was signed \
                 (a rotation that landed elsewhere needs another rotation, Phase 5 review G4)"
            ),
            Self::StartNonceConflict { a, b } => write!(
                f,
                "replicas record different n0 values ({a} and {b}) for this key; refusing to sign"
            ),
            Self::SyncBurnsLeaves { max_used_nonce, leaves, stated } => write!(
                f,
                "syncing to used nonce {max_used_nonce} would burn {leaves} leaves this store has \
                 not signed with, and the number stated is {stated}; no leaf was burnt. Check the \
                 nonce with another source. If it is right, this store may be behind the chain: \
                 sign nothing with it before a sync with --skip-leaves {leaves}"
            ),
            Self::LeavesSkipped { floor, leaves, stated } => write!(
                f,
                "going to recovery floor {floor} would burn {leaves} unused leaves for good, and \
                 the skip stated is {stated}; nothing was written. If the floor is right, state \
                 it: --skip-leaves {leaves}"
            ),
            Self::RecoveryExhausted { floor, next, capacity } => write!(
                f,
                "recovery key: no free leaf at or above the recovery floor {floor} \
                 (next = {next}, capacity {capacity}); retransmit a signed rotation"
            ),
            Self::NonceOutOfRange { nonce } => {
                write!(f, "nonce {nonce} has no leaf window in this tree")
            }
            Self::SelfCheckFailed { leaf, reason } => write!(
                f,
                "signature for leaf {leaf} failed self-verification ({reason}); not released. Delete {TREE_FILE} to rebuild the tree cache"
            ),
            Self::Random(s) => write!(f, "OS random number generator failed: {s}"),
            Self::UnsupportedContext(r) => write!(f, "unsupported signing context in {META_FILE}: {r}; refusing to open"),
        }
    }
}

impl std::error::Error for Error {}

fn io(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let context = context.into();
    move |source| Error::Io { context, source }
}

/// Non-fatal conditions reported by the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// Replicas disagreed on `next` (`None` = state file absent). The store continued from
    /// the maximum and rewrote every replica. This is also the signature of a crash between
    /// two replica writes, which cannot be distinguished locally.
    RollbackDetected { replicas: Vec<(PathBuf, Option<u32>)>, next: u32 },
    /// Replicas agreed on `next` but differed otherwise (e.g. a crash between two replica
    /// writes of a `bind`); they were rewritten from the merged state.
    ReplicasRepaired { replicas: Vec<PathBuf> },
    /// The tree cache was missing or invalid and was rebuilt from the seed.
    TreeCacheRebuilt { reason: String },
    /// [`OpenOptions::burn_equivocating_leaves`]: the replicas bound each of these leaves to
    /// two digests, so each is now burnt on every replica and never signed again. If both
    /// digests were signed, that leaf's one-time key was used twice: for a recovery key,
    /// rotate so that the account's recovery floor passes it (docs/phase8-g1-g4-design.md).
    EquivocatingLeavesBurnt { leaves: Vec<(u32, Digest32, Digest32)> },
    /// Review finding R8 (`docs/phase8-r8-r12-notes.md`): a replica binds a leaf that another
    /// replica records as burnt, to the digest named. The leaf stays burnt (G1 rule 2) and the
    /// binding is dropped when the replica is rewritten; `burnt_leaf_digests` keeps it (R15). A
    /// digest other than the two a burn named is evidence that the leaf may have signed it too.
    BurntLeafBound { bindings: Vec<(u32, Digest32, PathBuf)> },
    /// [`OpenOptions::retire_destroyed_replicas`]: these replicas were retired on the
    /// operator's statement that their media are destroyed; the store found nothing of them.
    /// If one survives anywhere it is a second store for the seed (A-ONESTORE).
    RetiredAsDestroyed { replicas: Vec<PathBuf> },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RollbackDetected { replicas, next } => {
                write!(f, "RollbackDetected: replicas disagree on next (")?;
                for (i, (p, n)) in replicas.iter().enumerate() {
                    let n = n.map(|n| n.to_string()).unwrap_or_else(|| "missing".into());
                    write!(f, "{}{}={n}", if i > 0 { ", " } else { "" }, p.display())?;
                }
                write!(f, "); continuing from next={next}")
            }
            Self::ReplicasRepaired { replicas } => {
                write!(f, "ReplicasRepaired: rewrote {} diverged replica(s)", replicas.len())
            }
            Self::TreeCacheRebuilt { reason } => write!(f, "TreeCacheRebuilt: {reason}"),
            Self::BurntLeafBound { bindings } => {
                write!(f, "BurntLeafBound:")?;
                for (n, d, p) in bindings {
                    write!(f, " leaf {n} bound to 0x{} on {}", hex::encode(d), p.display())?;
                }
                write!(
                    f,
                    " (the leaf stays burnt; a digest other than those its burn named may have been \
                     signed with it: keep that replica's backups as evidence)"
                )
            }
            Self::EquivocatingLeavesBurnt { leaves } => {
                write!(f, "EquivocatingLeavesBurnt:")?;
                for (n, a, b) in leaves {
                    write!(f, " leaf {n} (0x{} / 0x{})", hex::encode(a), hex::encode(b))?;
                }
                write!(f, "; burnt on every replica, never signed again")
            }
            Self::RetiredAsDestroyed { replicas } => {
                write!(f, "RetiredAsDestroyed:")?;
                for p in replicas {
                    write!(f, " {}", p.display())?;
                }
                write!(
                    f,
                    "; retired as destroyed media, with nothing of them found: if one survives \
                     anywhere, it is a second store for the seed"
                )
            }
        }
    }
}

/// Options for [`KeyStore::open_with`].
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    /// Replica directories (the primary or witnesses) that may be rewritten from the other
    /// replicas if they have no state file, during this open only: a witness just added, or
    /// a replica that lost its state file while a recorded witness kept its own. A missing
    /// replica that is not named here makes the open fail with
    /// [`Error::ReplicaStateMissing`], so adding a witness cannot also repair a wiped one.
    /// A recorded replica can never be repaired from the primary alone
    /// ([`Error::NoSurvivingWitness`]). Every path must be one of the store's replicas.
    pub repair_missing_replicas: Vec<PathBuf>,
    /// Replica directories recorded in the state files that may be dropped from the
    /// replica set, during this open only. Each must be recorded, not configured, and
    /// reachable: the open overwrites its state file with a tombstone, so it can never be
    /// used again (R3a), and a replica that cannot be reached is refused
    /// ([`Error::RetireUnreachable`], G3 option A). The directory must hold this key's state
    /// file or its tombstone, or the open is refused ([`Error::RetireNoEvidence`], review
    /// finding R2): an empty directory at the path, such as a mount point, is not the replica.
    /// A destroyed medium is retired with [`Self::retire_destroyed_replicas`]. Without either,
    /// a recorded replica that is not configured makes the open fail with
    /// [`Error::ReplicaDropped`].
    pub retire_replicas: Vec<PathBuf>,
    /// As [`Self::retire_replicas`], for replicas whose media are destroyed: the operator's
    /// statement, not something the store can check. Each must be recorded, not configured,
    /// and an existing directory at its recorded path (create an empty one) that holds neither
    /// this key's state file nor its tombstone; one that holds either is refused, and is
    /// retired with [`Self::retire_replicas`]. The open warns
    /// ([`Warning::RetiredAsDestroyed`]). Use it only if no copy of the medium survives
    /// anywhere, or the key forks. This open only; never persisted.
    pub retire_destroyed_replicas: Vec<PathBuf>,
    /// Open even if the replica set (recorded witnesses plus `extra_witnesses`) holds no
    /// witness. Insecure: see [`Error::NoWitness`]. It applies to this open only and is
    /// never persisted, so every use must state it again. Without it such an open fails
    /// with [`Error::NoWitness`].
    pub insecure_no_witness: bool,
    /// Burn every leaf that two replicas bind to different digests, instead of failing with
    /// [`Error::Equivocation`] (G1). The burn is written to every replica before the open
    /// returns, and a [`Warning::EquivocatingLeavesBurnt`] names the leaves and digests.
    /// It needs the same surviving witness as a repair ([`Error::NoSurvivingWitness`]), and
    /// it releases nothing: a burnt leaf is never bound or signed again. Every other leaf is
    /// merged as usual. This open only; never persisted.
    pub burn_equivocating_leaves: bool,
}

// ---------------------------------------------------------------------------------------
// Leaf state
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafState {
    Free,
    Reserved,
    Bound(Digest32),
    /// Below `next`, never bound, no longer reserved. Never signed.
    Burnt,
}

impl fmt::Display for LeafState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Free => f.write_str("free (not yet reserved)"),
            Self::Reserved => f.write_str("reserved"),
            Self::Bound(d) => write!(f, "bound to 0x{}", hex::encode(d)),
            Self::Burnt => f.write_str("burnt"),
        }
    }
}

/// Persistent per-key state of one replica.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    next: u32,
    reserved: BTreeSet<u32>,
    bound: BTreeMap<u32, Digest32>,
    /// Canonical paths of the replicas this state was written to (empty in a v1 file).
    replicas: BTreeSet<String>,
    /// Canonical paths of every replica ever recorded as the primary; `None` in a v1 or v2
    /// file, which does not record roles.
    primaries: Option<BTreeSet<String>>,
    /// Leaves burnt because the replicas bound them to two digests (empty before v4).
    /// Below `next`, and neither reserved nor bound.
    burnt: BTreeSet<u32>,
    /// The `n0` a frame key bound at its first signature (G4; `None` before v5, and until
    /// that signature).
    start_nonce: Option<u64>,
    /// Per replica path, the identity of its directory when the store first wrote it (R13;
    /// empty before v6). Never changed while the path stays a replica. More than one if the
    /// files disagree; the path then cannot be retired.
    replica_ids: BTreeMap<String, BTreeSet<u64>>,
}

impl State {
    fn leaf(&self, n: u32) -> LeafState {
        if self.burnt.contains(&n) {
            LeafState::Burnt
        } else if let Some(d) = self.bound.get(&n) {
            LeafState::Bound(*d)
        } else if self.reserved.contains(&n) {
            LeafState::Reserved
        } else if n < self.next {
            LeafState::Burnt
        } else {
            LeafState::Free
        }
    }

    /// The leaf state, without the replica set.
    fn leaves(&self) -> (u32, &BTreeSet<u32>, &BTreeMap<u32, Digest32>, &BTreeSet<u32>) {
        (self.next, &self.reserved, &self.bound, &self.burnt)
    }

    /// `magic ‖ keyId ‖ u32 next ‖ u32 #reserved ‖ u32* ‖ u32 #bound ‖ (u32 ‖ digest)*
    /// ‖ u32 #replicas ‖ (u32 len ‖ utf8 path)* ‖ u32 #primaries ‖ (u32 len ‖ utf8 path)*
    /// ‖ u32 #burnt ‖ u32* ‖ u8 has_n0 ‖ (u64 n0)?
    /// ‖ u32 #ids ‖ (u32 len ‖ utf8 path ‖ u32 #inodes ‖ u64*)* ‖ sha256` (v6)
    fn encode(&self, key_id: &Digest32) -> Vec<u8> {
        let mut b = Vec::with_capacity(84 + 4 * self.reserved.len() + 36 * self.bound.len());
        b.extend_from_slice(STATE_MAGIC);
        b.extend_from_slice(key_id);
        b.extend_from_slice(&self.next.to_be_bytes());
        b.extend_from_slice(&(self.reserved.len() as u32).to_be_bytes());
        for n in &self.reserved {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&(self.bound.len() as u32).to_be_bytes());
        for (n, d) in &self.bound {
            b.extend_from_slice(&n.to_be_bytes());
            b.extend_from_slice(d);
        }
        b.extend_from_slice(&(self.replicas.len() as u32).to_be_bytes());
        for r in &self.replicas {
            b.extend_from_slice(&(r.len() as u32).to_be_bytes());
            b.extend_from_slice(r.as_bytes());
        }
        let primaries = self.primaries.clone().unwrap_or_default();
        b.extend_from_slice(&(primaries.len() as u32).to_be_bytes());
        for r in &primaries {
            b.extend_from_slice(&(r.len() as u32).to_be_bytes());
            b.extend_from_slice(r.as_bytes());
        }
        b.extend_from_slice(&(self.burnt.len() as u32).to_be_bytes());
        for n in &self.burnt {
            b.extend_from_slice(&n.to_be_bytes());
        }
        match self.start_nonce {
            None => b.push(0),
            Some(n0) => {
                b.push(1);
                b.extend_from_slice(&n0.to_be_bytes());
            }
        }
        b.extend_from_slice(&(self.replica_ids.len() as u32).to_be_bytes());
        for (r, ids) in &self.replica_ids {
            b.extend_from_slice(&(r.len() as u32).to_be_bytes());
            b.extend_from_slice(r.as_bytes());
            b.extend_from_slice(&(ids.len() as u32).to_be_bytes());
            for id in ids {
                b.extend_from_slice(&id.to_be_bytes());
            }
        }
        let sum: [u8; 32] = Sha256::digest(&b).into();
        b.extend_from_slice(&sum);
        b
    }

    fn decode(b: &[u8], key_id: &Digest32, capacity: u32) -> Result<Self, String> {
        if b.len() < 8 + 32 + 4 + 4 + 4 + 32 {
            return Err("too short".into());
        }
        let (body, sum) = b.split_at(b.len() - 32);
        if Sha256::digest(body).as_slice() != sum {
            return Err("checksum mismatch".into());
        }
        let version = match &body[..8] {
            m if m == STATE_MAGIC => 6,
            m if m == STATE_MAGIC_V5 => 5,
            m if m == STATE_MAGIC_V4 => 4,
            m if m == STATE_MAGIC_V3 => 3,
            m if m == STATE_MAGIC_V2 => 2,
            m if m == STATE_MAGIC_V1 => 1,
            _ => return Err("bad magic".into()),
        };
        if &body[8..40] != key_id {
            return Err("state file belongs to a different key".into());
        }
        let mut off = 40;
        let take = |off: &mut usize, n: usize| -> Result<&[u8], String> {
            let s = body.get(*off..*off + n).ok_or("truncated")?;
            *off += n;
            Ok(s)
        };
        let u32_at = |off: &mut usize| -> Result<u32, String> {
            Ok(u32::from_be_bytes(take(off, 4)?.try_into().expect("4 bytes")))
        };
        let next = u32_at(&mut off)?;
        if next > capacity {
            return Err(format!("next {next} exceeds capacity {capacity}"));
        }
        let n_res = u32_at(&mut off)? as usize;
        let mut reserved = BTreeSet::new();
        let mut prev: Option<u32> = None;
        for _ in 0..n_res {
            let n = u32_at(&mut off)?;
            if prev.is_some_and(|p| p >= n) || n >= next {
                return Err("reserved set not sorted or not below next".into());
            }
            prev = Some(n);
            reserved.insert(n);
        }
        let n_bound = u32_at(&mut off)? as usize;
        let mut bound = BTreeMap::new();
        let mut prev: Option<u32> = None;
        for _ in 0..n_bound {
            let n = u32_at(&mut off)?;
            if prev.is_some_and(|p| p >= n) || n >= next || reserved.contains(&n) {
                return Err("bound map not sorted, not below next, or overlaps reserved".into());
            }
            prev = Some(n);
            let d = take(&mut off, 32)?;
            bound.insert(n, d.try_into().expect("32 bytes"));
        }
        let paths = |off: &mut usize| -> Result<BTreeSet<String>, String> {
            let n = u32_at(off)? as usize;
            let mut out = BTreeSet::new();
            let mut prev: Option<String> = None;
            for _ in 0..n {
                let len = u32_at(off)? as usize;
                let r = std::str::from_utf8(take(off, len)?)
                    .map_err(|_| "replica path not UTF-8")?
                    .to_string();
                if r.is_empty() || prev.as_ref().is_some_and(|p| p >= &r) {
                    return Err("replica set empty path or not sorted".into());
                }
                prev = Some(r.clone());
                out.insert(r);
            }
            Ok(out)
        };
        let replicas = if version >= 2 { paths(&mut off)? } else { BTreeSet::new() };
        let primaries = if version >= 3 { Some(paths(&mut off)?) } else { None };
        let mut burnt = BTreeSet::new();
        if version >= 4 {
            let n_burnt = u32_at(&mut off)? as usize;
            let mut prev: Option<u32> = None;
            for _ in 0..n_burnt {
                let n = u32_at(&mut off)?;
                if prev.is_some_and(|p| p >= n)
                    || n >= next
                    || reserved.contains(&n)
                    || bound.contains_key(&n)
                {
                    return Err(
                        "burnt set not sorted, not below next, or overlaps reserved or bound"
                            .into(),
                    );
                }
                prev = Some(n);
                burnt.insert(n);
            }
        }
        let start_nonce = if version >= 5 {
            match take(&mut off, 1)?[0] {
                0 => None,
                1 => Some(u64::from_be_bytes(take(&mut off, 8)?.try_into().expect("8 bytes"))),
                _ => return Err("bad n0 flag".into()),
            }
        } else {
            None
        };
        let mut replica_ids = BTreeMap::new();
        if version >= 6 {
            for _ in 0..u32_at(&mut off)? {
                let len = u32_at(&mut off)? as usize;
                let r = String::from_utf8(take(&mut off, len)?.to_vec())
                    .map_err(|_| "replica path not UTF-8")?;
                let mut ids = BTreeSet::new();
                for _ in 0..u32_at(&mut off)? {
                    let id = u64::from_be_bytes(take(&mut off, 8)?.try_into().expect("8 bytes"));
                    if ids.last().is_some_and(|p| *p >= id) {
                        return Err("directory identities not sorted".into());
                    }
                    ids.insert(id);
                }
                let sorted = replica_ids.last_key_value().is_none_or(|(p, _)| *p < r);
                if !sorted || ids.is_empty() || !replicas.contains(&r) {
                    return Err("identity records empty, not sorted, or not of a replica".into());
                }
                replica_ids.insert(r, ids);
            }
        }
        if off != body.len() {
            return Err("trailing bytes".into());
        }
        Ok(Self { next, reserved, bound, replicas, primaries, burnt, start_nonce, replica_ids })
    }
}

/// `next := max(next, target)`; reserved leaves below `target` become burnt. Returns the
/// number of leaves newly burnt. Never lowers `next`.
fn advance(st: &mut State, target: u32) -> u32 {
    let mut burnt = 0;
    if st.next < target {
        burnt += target - st.next;
        st.next = target;
    }
    let before = st.reserved.len();
    st.reserved.retain(|&n| n >= target);
    burnt + (before - st.reserved.len()) as u32
}

/// The allocation of `frame_sign` and `recovery_sign`: a digest already bound in `[lo, hi)` is reused,
/// otherwise `next := max(next, lo)` is bound to `digest`.
fn allocate(
    st: &mut State,
    lo: u32,
    hi: u32,
    digest: &Digest32,
    exhausted: impl Fn(u32) -> Error,
) -> Result<(u32, bool), Error> {
    if let Some((&n, _)) = st.bound.range(lo..hi).find(|(_, d)| *d == digest) {
        return Ok((n, true));
    }
    advance(st, lo);
    if st.next >= hi {
        return Err(exhausted(st.next));
    }
    let n = st.next;
    // `n = next` is never bound or reserved in a decoded state; check it anyway, so a
    // fault that points here at a used leaf fails instead of overwriting its binding
    // (which would be written to every replica, where Equivocation cannot see it).
    if st.leaf(n) != LeafState::Free {
        return Err(Error::NotReserved { leaf: n, state: st.leaf(n) });
    }
    st.next = n + 1;
    st.bound.insert(n, *digest);
    Ok((n, false))
}

/// Moving `next` to `lo`, where the window of `nonce` starts, burns every free leaf before it. If
/// those include whole windows of `k` leaves with no used leaf, `stated` must be their number,
/// whatever nonce the chain is said to be at.
fn check_skip(st: &State, k: u32, nonce: u64, lo: u32, stated: u32) -> Result<(), Error> {
    // Every leaf from `next` on is free, so the windows from the first that starts at or after
    // `next` up to `lo` are whole and unused.
    let windows = (lo / k).saturating_sub(st.next.div_ceil(k));
    if windows != stated {
        let leaves = lo.saturating_sub(st.next);
        return Err(Error::WindowsSkipped { nonce, windows, leaves, stated });
    }
    Ok(())
}

/// [`check_skip`] for a recovery key: moving `next` to `lo`, the account's recovery floor capped at
/// the capacity, burns every free leaf before it, and `stated` must be their number. A key that
/// signed every rotation of its account has `next` at or above the floor, and burns none.
fn check_leaves(st: &State, floor: u32, lo: u32, stated: u32) -> Result<(), Error> {
    let leaves = lo.saturating_sub(st.next);
    if leaves != stated {
        return Err(Error::LeavesSkipped { floor, leaves, stated });
    }
    Ok(())
}

/// The leaf a new signature for `nonce` takes in its window `[lo, hi)` of `k` leaves, if `stated`
/// is the number of windows it skips ([`check_skip`]).
fn window_leaf(
    st: &State,
    k: u32,
    nonce: u64,
    (lo, hi): (u32, u32),
    stated: u32,
) -> Result<u32, Error> {
    let n = st.next.max(lo);
    if n >= hi {
        return Err(Error::NonceWindowExhausted { nonce, lo, hi, next: st.next });
    }
    check_skip(st, k, nonce, lo, stated)?;
    Ok(n)
}

/// The key's `n0` if it is known: from `key.json`, or bound by a first signature (G4).
fn effective_n0_if_bound(fp: &FrameParams, st: &State) -> Option<u64> {
    if fp.n0_at_first_signature {
        st.start_nonce
    } else {
        Some(fp.start_nonce)
    }
}

/// G4: the `n0` to sign with, checking `given` (the chain's) against the key's, and binding
/// it if `bind` and the key is an unbound first-signature key with no leaf used.
fn effective_n0(
    fp: &FrameParams,
    st: &mut State,
    given: Option<u64>,
    bind: bool,
) -> Result<u64, Error> {
    match (effective_n0_if_bound(fp, st), given) {
        (Some(bound), Some(given)) if bound != given => {
            Err(Error::StartNonceMismatch { bound, given })
        }
        (Some(bound), _) => Ok(bound),
        (None, None) => Err(Error::StartNonceUnbound),
        (None, Some(given)) => {
            // Bound with the first leaf: no leaf of the key can have been used yet. A state
            // that says otherwise is refused rather than rebound (RotationBind.tla
            // `RB_Bug_RebindAfterUse`).
            if !bind || st.next != 0 || !st.reserved.is_empty() || !st.bound.is_empty() {
                return Err(Error::StartNonceUnbound);
            }
            st.start_nonce = Some(given);
            Ok(given)
        }
    }
}

/// The equivocating leaves a merge burnt, each with two of its digests.
type NewlyBurnt = Vec<(u32, Digest32, Digest32)>;
/// Bindings a merge dropped because the leaf is burnt: leaf, digest, index in `replicas` (R8).
type BurntBindings = Vec<(u32, Digest32, usize)>;

/// Merge rule of spec §7.3. `None` entries are replicas without a state file.
///
/// G1 (Phase 8): a leaf any replica records as burnt is burnt, whatever another replica
/// binds it to (a restored backup could otherwise bring one of two digests back:
/// `tla/KeyStoreG1.tla`, `G1_Bug_BurnNotSticky_C3`). A leaf that two replicas bind to
/// different digests is [`Error::Equivocation`] or, with `burn_equivocating_leaves`, burnt
/// and returned in the second value.
fn merge(
    replicas: &[Option<State>],
    burn_equivocating_leaves: bool,
) -> Result<(State, NewlyBurnt, BurntBindings), Error> {
    let present: Vec<&State> = replicas.iter().flatten().collect();
    if present.is_empty() {
        return Err(Error::StateMissing);
    }
    let next = present.iter().map(|s| s.next).max().expect("non-empty");
    let mut burnt: BTreeSet<u32> = present.iter().flat_map(|s| s.burnt.iter().copied()).collect();
    let mut bound: BTreeMap<u32, Digest32> = BTreeMap::new();
    let mut newly: NewlyBurnt = Vec::new();
    let mut dropped: BurntBindings = Vec::new();
    for (i, s) in replicas.iter().enumerate().filter_map(|(i, s)| s.as_ref().map(|s| (i, s))) {
        for (&n, d) in &s.bound {
            if burnt.contains(&n) {
                // R8: a binding of a leaf burnt before this merge, or a digest other than the
                // two this merge's burn names, is reported; the burn's own pair is not.
                if !newly.iter().any(|(l, a, b)| *l == n && (a == d || b == d)) {
                    dropped.push((n, *d, i));
                }
                continue;
            }
            match bound.get(&n) {
                Some(e) if e != d => {
                    if !burn_equivocating_leaves {
                        return Err(Error::Equivocation { leaf: n, a: *e, b: *d });
                    }
                    newly.push((n, *e, *d));
                    bound.remove(&n);
                    burnt.insert(n);
                }
                _ => {
                    bound.insert(n, *d);
                }
            }
        }
    }
    // A leaf stays `Reserved` only if every replica records it as `Reserved`. A leaf that
    // some replica has `Reserved` and another has `Free` or `Burnt` is ambiguous: the
    // disagreeing replica may have been rolled back past a binding that no other replica
    // saw. Binding it now could later meet that binding again, when the rolled-back state
    // returns, and the store would halt on Equivocation (TLC: `KSS_AMONO_Adopt`). So it is
    // burnt, never reassigned. `reserve` returns a leaf only after every replica has it, so
    // a returned reservation is lost only when a replica is later rolled back (or a store
    // is repaired from such a replica); the caller then reserves again.
    let reserved = present[0]
        .reserved
        .iter()
        .copied()
        .filter(|n| !bound.contains_key(n) && !burnt.contains(n))
        .filter(|n| present.iter().all(|s| s.reserved.contains(n)))
        .collect();
    let replicas = present.iter().flat_map(|s| s.replicas.iter().cloned()).collect();
    // Roles are known only if every present file records them (v3); then they are united.
    let primaries = present.iter().try_fold(BTreeSet::new(), |mut acc, s| {
        acc.extend(s.primaries.as_ref()?.iter().cloned());
        Some(acc)
    });
    // G4: a bound n0 wins over none (it was bound with the first leaf, so a replica without
    // it was rolled back or not yet written); two different values are refused.
    let mut start_nonce = None;
    for s in &present {
        match (start_nonce, s.start_nonce) {
            (Some(a), Some(b)) if a != b => return Err(Error::StartNonceConflict { a, b }),
            (None, Some(b)) => start_nonce = Some(b),
            _ => {}
        }
    }
    // R13: united, so a disagreement is kept (and refuses a retire of that path).
    let mut replica_ids: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    for (r, ids) in present.iter().flat_map(|s| &s.replica_ids) {
        replica_ids.entry(r.clone()).or_default().extend(ids);
    }
    let merged =
        State { next, reserved, bound, replicas, primaries, burnt, start_nonce, replica_ids };
    Ok((merged, newly, dropped))
}

// ---------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------

/// `key.json` format version. Version 2 adds the signing context; version 1 records none
/// and is refused ([`Error::UnsupportedContext`]).
pub const META_VERSION: u32 = 2;

/// The cryptographic context a signature value depends on, besides the key material and
/// the types (AP2 condition 5). Recorded in `key.json` at keygen and compared on every
/// open: a store whose recorded context differs from what this implementation computes is
/// refused, so an upgrade that changes any of these cannot regenerate a different value
/// for an already bound leaf.
///
/// The identifiers are labels; `known_answer` makes the check behavioural: open recomputes
/// it with the running code, so a changed derivation is refused even if its label was not
/// changed. It covers the LM-OTS layer only; the LMS and HSS framing and the message mapping
/// rest on their labels (and on the committed test vectors, `tests/vectors_cli.rs`).
///
/// The key's other context is already recorded and checked: the LMS and LM-OTS types and
/// the tree identifier `I` (in `publicKey`, checked against the seed file), and the key id.
/// SEED is tied to the public key leaf by leaf: before signing with leaf `q`, `sign`
/// recomputes `q`'s leaf node from SEED and compares it with the tree, which the root
/// authenticates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningContext {
    /// LM-OTS private key derivation from SEED.
    pub key_derivation: String,
    /// Derivation of the LM-OTS randomiser `C`.
    pub randomiser: String,
    /// Public key and signature encoding.
    pub encoding: String,
    /// What is signed for a bound digest `D`: `D` itself, as the LMS message.
    pub message: String,
    /// `0x`-hex [`lms::PrivateKey::context_known_answer`] for the key's types.
    pub known_answer: String,
}

/// The only context this implementation supports (`rust/src/lms.rs`):
/// * `x_q[i] = H(I ‖ u32(q) ‖ u16(i) ‖ u8(0xFF) ‖ SEED)` (RFC 8554 Appendix A);
/// * `C = H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF) ‖ SEED)` (spec §3.3);
/// * one-level HSS encodings of RFC 8554 §6 (spec §3.2);
/// * the bound 32-byte digest is the LMS message, unchanged;
///
/// with the known answer for `lms` and `ots`, computed now by this code.
pub fn signing_context(lms: LmsType, ots: OtsType) -> SigningContext {
    SigningContext {
        key_derivation: "rfc8554-appendix-a".into(),
        randomiser: "pqaa-seed-fffd-v1".into(),
        encoding: "rfc8554-hss-l1".into(),
        message: "digest32-raw".into(),
        known_answer: format!("0x{}", hex::encode(PrivateKey::context_known_answer(lms, ots))),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Meta {
    version: u32,
    context: SigningContext,
    lms_type: String,
    ots_type: String,
    public_key: String,
    key_id: String,
    reserved_tail: u32,
    witnesses: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frame: Option<FrameParams>,
}

fn encode_seed(sk: &PrivateKey) -> Vec<u8> {
    let mut b = SEED_MAGIC.to_vec();
    b.extend_from_slice(&sk.lms.code().to_be_bytes());
    b.extend_from_slice(&sk.ots.code().to_be_bytes());
    b.extend_from_slice(&sk.id);
    b.extend_from_slice(sk.seed());
    b
}

fn decode_seed(b: &[u8]) -> Option<PrivateKey> {
    if b.len() != 8 + 4 + 4 + 16 + 32 || &b[..8] != SEED_MAGIC {
        return None;
    }
    let lms = LmsType::from_code(u32::from_be_bytes(b[8..12].try_into().ok()?))?;
    let ots = OtsType::from_code(u32::from_be_bytes(b[12..16].try_into().ok()?))?;
    Some(PrivateKey::new(lms, ots, b[32..64].try_into().ok()?, b[16..32].try_into().ok()?))
}

fn state_name(key_id: &Digest32) -> String {
    format!("state-{}.bin", hex::encode(key_id))
}
fn state_file(dir: &Path, key_id: &Digest32) -> PathBuf {
    dir.join(state_name(key_id))
}

/// What was seen bound to leaves that are burnt, one JSON object per line (review finding R15).
/// Evidence only: nothing in the store reads it to decide anything.
fn burnt_file(dir: &Path, key_id: &Digest32) -> PathBuf {
    dir.join(format!("burnt-{}.jsonl", hex::encode(key_id)))
}

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

// ---------------------------------------------------------------------------------------
// Key store
// ---------------------------------------------------------------------------------------

/// Options for [`KeyStore::create`].
#[derive(Clone, Debug)]
pub struct KeygenOptions {
    pub lms: LmsType,
    pub ots: OtsType,
    /// Witness replica directories (recorded in `key.json` and used on every open).
    pub witnesses: Vec<PathBuf>,
    /// Number of final leaves that only [`KeyStore::reserve_for_rotation`] may hand out.
    pub reserved_tail: u32,
    /// Fixed `(SEED, I)` for deterministic tests; `None` draws from the OS CSPRNG.
    /// Never set this for a real key, and never create two stores from one seed: each store
    /// tracks its leaves alone, so together they can sign one leaf twice. That is one-time-key
    /// reuse, which enables forgery (spec §7.4).
    pub seed: Option<([u8; 32], [u8; 16])>,
    /// `Some`: a frame-transaction key (EIP-8141 nonce windows); `reserved_tail` must be 0,
    /// because rotating such a key is the recovery key's job, not a leaf of this one.
    pub frame: Option<FrameParams>,
    /// Create the key even with no witness. Insecure: see [`Error::NoWitness`]. It is not
    /// recorded in `key.json`; every later open of the key needs
    /// [`OpenOptions::insecure_no_witness`] until a witness is added. Without it, keygen with
    /// no witness fails with [`Error::NoWitness`].
    pub insecure_no_witness: bool,
}

impl KeygenOptions {
    pub fn new(lms: LmsType, ots: OtsType) -> Self {
        Self {
            lms,
            ots,
            witnesses: Vec::new(),
            reserved_tail: DEFAULT_RESERVED_TAIL,
            seed: None,
            frame: None,
            insecure_no_witness: false,
        }
    }

    /// Options for a frame-transaction key: `K` leaves per nonce from nonce `n0`.
    /// A frame key whose `n0` is bound at its first signature (G4): a key installed by a
    /// rotation, whose landing nonce is not known at keygen.
    pub fn frame_n0_at_first_signature(lms: LmsType, ots: OtsType, keys_per_nonce: u32) -> Self {
        let mut o = Self::frame(lms, ots, keys_per_nonce, 0);
        if let Some(fp) = o.frame.as_mut() {
            fp.n0_at_first_signature = true;
        }
        o
    }

    pub fn frame(lms: LmsType, ots: OtsType, keys_per_nonce: u32, start_nonce: u64) -> Self {
        Self {
            reserved_tail: 0,
            frame: Some(FrameParams {
                keys_per_nonce,
                start_nonce,
                window_by: WindowBy::Nonce,
                n0_at_first_signature: false,
            }),
            ..Self::new(lms, ots)
        }
    }

    /// Options for a recovery key of `PqaaFrameAccountR` (frame/ROTATION.md). It signs
    /// rotations only, at any leaf at or above the account's recovery floor. `keys_per_nonce`
    /// and `start_nonce` are not used by such a key (1 and 0).
    pub fn recovery(lms: LmsType, ots: OtsType) -> Self {
        Self {
            reserved_tail: 0,
            frame: Some(FrameParams {
                keys_per_nonce: 1,
                start_nonce: 0,
                window_by: WindowBy::RecoveryFloor,
                n0_at_first_signature: false,
            }),
            ..Self::new(lms, ots)
        }
    }
}

/// Summary of the merged state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub next: u32,
    pub capacity: u32,
    pub reserved_tail: u32,
    pub reserved: Vec<u32>,
    pub bound: usize,
    pub burnt: u32,
}

/// One replica's persisted state, as returned by [`KeyStore::replica_states`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaState {
    pub next: u32,
    pub reserved: Vec<u32>,
    pub bound: BTreeMap<u32, Digest32>,
    /// The replica set recorded in this file (empty for a v1 file).
    pub replicas: Vec<PathBuf>,
    /// Leaves burnt because the replicas bound them to two digests (G1; empty before v4).
    pub burnt: Vec<u32>,
}

pub struct KeyStore {
    fs: Arc<dyn Vfs>,
    /// Canonical replica directories, primary first.
    replicas: Vec<PathBuf>,
    /// `replicas` as recorded in the state files.
    replica_names: BTreeSet<String>,
    sk: PrivateKey,
    tree: Tree,
    public_key: Vec<u8>,
    key_id: Digest32,
    reserved_tail: u32,
    frame: Option<FrameParams>,
    /// Serialises operations within the process and collects warnings.
    inner: Mutex<Vec<Warning>>,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("replicas", &self.replicas)
            .field("key_id", &hex::encode(self.key_id))
            .finish_non_exhaustive()
    }
}

fn canonical_dirs(
    fs: &dyn Vfs,
    primary: &Path,
    witnesses: &[PathBuf],
    create: bool,
) -> Result<Vec<PathBuf>, Error> {
    let mut out: Vec<PathBuf> = Vec::new();
    for (i, d) in std::iter::once(primary).chain(witnesses.iter().map(|p| p.as_path())).enumerate()
    {
        if create {
            create_dir_durable(fs, d).map_err(io(format!("creating {}", d.display())))?;
        }
        let c = fs.canonicalize(d).map_err(|e| {
            if i == 0 {
                Error::Io { context: format!("opening {}", d.display()), source: e }
            } else {
                Error::WitnessUnavailable { path: d.to_path_buf(), reason: e.to_string() }
            }
        })?;
        if i > 0 && c == out[0] {
            return Err(Error::InvalidArgument(format!(
                "witness {} is the primary directory",
                d.display()
            )));
        }
        if !out.contains(&c) {
            out.push(c);
        }
    }
    Ok(out)
}

/// Replica directories as recorded in a state file (UTF-8 canonical paths).
fn replica_names(replicas: &[PathBuf]) -> Result<BTreeSet<String>, Error> {
    replicas
        .iter()
        .map(|p| {
            p.to_str().map(str::to_string).ok_or_else(|| {
                Error::InvalidArgument(format!("replica path {} is not UTF-8", p.display()))
            })
        })
        .collect()
}

impl KeyStore {
    /// Generates a key in `dir` (which must not already hold one) and initialises the state
    /// in every replica. `key.json` is written last and marks a complete key.
    pub fn create(fs: Arc<dyn Vfs>, dir: &Path, opts: &KeygenOptions) -> Result<Self, Error> {
        // Before any file system effect. A witness that resolves to the primary is refused by
        // `canonical_dirs`, so a non-empty list always yields at least one witness replica.
        if opts.witnesses.is_empty() && !opts.insecure_no_witness {
            return Err(Error::NoWitness);
        }
        let capacity = opts.lms.leaves();
        if opts.reserved_tail >= capacity {
            return Err(Error::InvalidArgument(format!(
                "reserved tail {} must be smaller than the {capacity} leaves",
                opts.reserved_tail
            )));
        }
        if let Some(fp) = opts.frame {
            if opts.reserved_tail != 0 {
                return Err(Error::InvalidArgument(
                    "a frame-transaction key has no rotation reserve (reserved tail must be 0)"
                        .into(),
                ));
            }
            if fp.n0_at_first_signature && fp.start_nonce != 0 {
                return Err(Error::InvalidArgument(
                    "a key that binds n0 at its first signature takes no start nonce".into(),
                ));
            }
            if fp.window(fp.start_nonce, capacity).is_none() {
                return Err(Error::InvalidArgument(format!(
                    "{} leaves per nonce do not fit in {capacity} leaves",
                    fp.keys_per_nonce
                )));
            }
        }
        let replicas = canonical_dirs(fs.as_ref(), dir, &opts.witnesses, true)?;
        let primary = replicas[0].clone();
        let _locks = lock_all(fs.as_ref(), &replicas)?;
        for f in [META_FILE, SEED_FILE] {
            let p = primary.join(f);
            if fs.read(&p).map_err(io(format!("reading {}", p.display())))?.is_some() {
                return Err(Error::AlreadyExists(p));
            }
        }
        let sk = match opts.seed {
            Some((seed, id)) => PrivateKey::new(opts.lms, opts.ots, seed, id),
            None => PrivateKey::generate(opts.lms, opts.ots)
                .map_err(|e| Error::Random(e.to_string()))?,
        };
        let tree = sk.build_tree(threads());
        let public_key = sk.public_key(&tree).to_hss_bytes();
        let kid = key_id(&public_key);
        let names = replica_names(&replicas)?;
        for r in &replicas {
            let p = state_file(r, &kid);
            if fs.read(&p).map_err(io(format!("reading {}", p.display())))?.is_some() {
                return Err(Error::AlreadyExists(p));
            }
        }
        let w = |name: &str, data: &[u8], mode: u32| {
            let p = primary.join(name);
            durable_write(fs.as_ref(), &p, data, mode)
                .map_err(io(format!("writing {}", p.display())))
        };
        w(SEED_FILE, &encode_seed(&sk), 0o600)?;
        w(TREE_FILE, &tree.to_bytes(sk.lms, &sk.id), 0o600)?;
        let store = Self {
            fs: fs.clone(),
            replicas: replicas.clone(),
            replica_names: names.clone(),
            sk,
            tree,
            public_key,
            key_id: kid,
            reserved_tail: opts.reserved_tail,
            frame: opts.frame,
            inner: Mutex::new(Vec::new()),
        };
        let primaries = Some(BTreeSet::from([store.primary_name()?]));
        let mut st = State { replicas: names, primaries, ..State::default() };
        store.record_identities(&mut st)?;
        store.write_all(&st)?;
        let meta = Meta {
            version: META_VERSION,
            context: signing_context(opts.lms, opts.ots),
            lms_type: opts.lms.name().into(),
            ots_type: opts.ots.name().into(),
            public_key: format!("0x{}", hex::encode(&store.public_key)),
            key_id: format!("0x{}", hex::encode(kid)),
            reserved_tail: opts.reserved_tail,
            witnesses: replicas[1..].to_vec(),
            frame: opts.frame,
        };
        let json = serde_json::to_vec_pretty(&meta).expect("serialisable");
        w(META_FILE, &json, 0o644)?;
        Ok(store)
    }

    /// Opens the key in `dir` with the witnesses recorded at keygen plus `extra_witnesses`,
    /// then loads, checks and repairs every replica (spec §7.3). Warnings are available via
    /// [`KeyStore::take_warnings`]. A replica without a state file is refused
    /// ([`Error::ReplicaStateMissing`]); see [`KeyStore::open_with`].
    pub fn open(fs: Arc<dyn Vfs>, dir: &Path, extra_witnesses: &[PathBuf]) -> Result<Self, Error> {
        Self::open_with(fs, dir, extra_witnesses, &OpenOptions::default())
    }

    /// [`KeyStore::open`] with options. Replicas named in `repair_missing_replicas` that have
    /// no state file are rewritten from the others during this open (a `RollbackDetected`
    /// warning names them). The option does not outlive the open: if a state file goes
    /// missing again later, operations are refused.
    pub fn open_with(
        fs: Arc<dyn Vfs>,
        dir: &Path,
        extra_witnesses: &[PathBuf],
        opts: &OpenOptions,
    ) -> Result<Self, Error> {
        let primary = fs.canonicalize(dir).map_err(io(format!("opening {}", dir.display())))?;
        let meta_path = primary.join(META_FILE);
        let meta_bytes = fs
            .read(&meta_path)
            .map_err(io(format!("reading {}", meta_path.display())))?
            .ok_or_else(|| Error::NotInitialized(primary.clone()))?;
        // The version first, so that a version 1 file, which has no context, is refused as
        // unsupported rather than as corrupt.
        let version = serde_json::from_slice::<serde_json::Value>(&meta_bytes)
            .map_err(|e| Error::Corrupt { path: meta_path.clone(), reason: e.to_string() })?
            .get("version")
            .cloned();
        if version != Some(serde_json::json!(META_VERSION)) {
            return Err(Error::UnsupportedContext(format!(
                "version {} (this implementation reads only version {META_VERSION}; version 1 \
                 records no signing context, and its key must be replaced)",
                version.map(|v| v.to_string()).unwrap_or_else(|| "missing".into())
            )));
        }
        let meta: Meta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| Error::Corrupt { path: meta_path.clone(), reason: e.to_string() })?;
        let seed_path = primary.join(SEED_FILE);
        let sk = fs
            .read(&seed_path)
            .map_err(io(format!("reading {}", seed_path.display())))?
            .and_then(|b| decode_seed(&b))
            .ok_or_else(|| Error::Corrupt {
                path: seed_path.clone(),
                reason: "missing or malformed seed file".into(),
            })?;
        let public_key =
            meta.public_key.strip_prefix("0x").and_then(|h| hex::decode(h).ok()).ok_or_else(
                || Error::Corrupt { path: meta_path.clone(), reason: "publicKey".into() },
            )?;
        let pk = lms::HssPublicKey::parse(&public_key)
            .map_err(|e| Error::Corrupt { path: meta_path.clone(), reason: e.to_string() })?;
        if pk.levels != 1 || pk.top.lms != sk.lms || pk.top.ots != sk.ots || pk.top.id != sk.id {
            return Err(Error::KeyMismatch("seed file does not match key.json".into()));
        }
        // Before the tree cache is read or rebuilt, and before any lock, state read or write.
        let context = signing_context(sk.lms, sk.ots);
        if meta.context != context {
            return Err(Error::UnsupportedContext(format!(
                "recorded {:?}, this implementation has {context:?}",
                meta.context
            )));
        }
        let kid = key_id(&public_key);
        if meta.key_id != format!("0x{}", hex::encode(kid)) {
            return Err(Error::KeyMismatch("keyId in key.json does not match publicKey".into()));
        }
        let mut witnesses = meta.witnesses.clone();
        witnesses.extend(extra_witnesses.iter().cloned());
        let replicas = canonical_dirs(fs.as_ref(), &primary, &witnesses, false)?;
        // Before any write (the tree cache rebuild below writes to the primary).
        if replicas.len() < 2 && !opts.insecure_no_witness {
            return Err(Error::NoWitness);
        }

        let mut warnings = Vec::new();
        let tree_path = primary.join(TREE_FILE);
        let cached = fs.read(&tree_path).map_err(io(format!("reading {}", tree_path.display())))?;
        let tree = match cached.map(|b| Tree::from_bytes(&b, sk.lms, &sk.id, &pk.top.root)) {
            Some(Ok(t)) => t,
            other => {
                let reason = match other {
                    Some(Err(e)) => e,
                    _ => "tree cache missing".into(),
                };
                let t = sk.build_tree(threads());
                if t.root() != pk.top.root {
                    return Err(Error::KeyMismatch("seed does not generate the public key".into()));
                }
                let _locks = lock_all(fs.as_ref(), &replicas[..1])?;
                durable_write(fs.as_ref(), &tree_path, &t.to_bytes(sk.lms, &sk.id), 0o600)
                    .map_err(io(format!("writing {}", tree_path.display())))?;
                warnings.push(Warning::TreeCacheRebuilt { reason });
                t
            }
        };
        let store = Self {
            fs,
            replica_names: replica_names(&replicas)?,
            replicas,
            sk,
            tree,
            public_key,
            key_id: kid,
            reserved_tail: meta.reserved_tail,
            frame: meta.frame,
            inner: Mutex::new(warnings),
        };
        let mut repair = Vec::with_capacity(opts.repair_missing_replicas.len());
        for d in &opts.repair_missing_replicas {
            let c = store.fs.canonicalize(d).ok().filter(|c| store.replicas.contains(c));
            repair.push(c.ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "{} (to repair) is not a replica of this key",
                    d.display()
                ))
            })?);
        }
        let mut retire = BTreeSet::new();
        let mut destroyed = BTreeSet::new();
        let named = opts.retire_replicas.iter().map(|d| (d, false));
        for (d, as_destroyed) in
            named.chain(opts.retire_destroyed_replicas.iter().map(|d| (d, true)))
        {
            // Retire only what the open can mark (G3 option A): a replica that cannot be
            // reached gets no tombstone, so it is refused before any replica is written.
            // Whether the directory is the replica is checked under the locks (R2).
            let c = store
                .fs
                .canonicalize(d)
                .map_err(|_| Error::RetireUnreachable { replica: d.clone() })?;
            let name = c.to_str().map(str::to_string).ok_or_else(|| {
                Error::InvalidArgument(format!("{} (to retire) is not UTF-8", d.display()))
            })?;
            if store.replica_names.contains(&name) {
                return Err(Error::InvalidArgument(format!(
                    "{} (to retire) is still a configured replica",
                    d.display()
                )));
            }
            // Plain retires come first, so a path named both ways is found here.
            if as_destroyed {
                if retire.contains(&name) && !destroyed.contains(&name) {
                    return Err(Error::InvalidArgument(format!(
                        "{} is named both to retire and to retire as destroyed",
                        d.display()
                    )));
                }
                destroyed.insert(name.clone());
            }
            retire.insert(name);
        }
        store.transact_inner(
            |_| Ok(()),
            &repair,
            &Retire { all: &retire, destroyed: &destroyed },
            opts.burn_equivocating_leaves,
        )?;
        Ok(store)
    }

    /// [`KeyStore::create`] on the real file system.
    pub fn create_dir(dir: &Path, opts: &KeygenOptions) -> Result<Self, Error> {
        Self::create(Arc::new(RealFs), dir, opts)
    }

    /// [`KeyStore::open`] on the real file system.
    pub fn open_dir(dir: &Path, extra_witnesses: &[PathBuf]) -> Result<Self, Error> {
        Self::open(Arc::new(RealFs), dir, extra_witnesses)
    }

    /// [`KeyStore::open_with`] on the real file system.
    pub fn open_dir_with(
        dir: &Path,
        extra_witnesses: &[PathBuf],
        opts: &OpenOptions,
    ) -> Result<Self, Error> {
        Self::open_with(Arc::new(RealFs), dir, extra_witnesses, opts)
    }

    /// HSS-encoded (L = 1) public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    pub fn key_id(&self) -> Digest32 {
        self.key_id
    }
    pub fn lms_public_key(&self) -> LmsPublicKey {
        self.sk.public_key(&self.tree)
    }
    pub fn capacity(&self) -> u32 {
        self.sk.lms.leaves()
    }
    pub fn replicas(&self) -> &[PathBuf] {
        &self.replicas
    }
    /// `true` if this store runs on its primary alone, which is possible only with the
    /// `insecure_no_witness` opt-in ([`Error::NoWitness`]).
    pub fn insecure_no_witness(&self) -> bool {
        self.replicas.len() < 2
    }
    /// `Some` for a frame-transaction key.
    pub fn frame_params(&self) -> Option<FrameParams> {
        self.frame
    }

    fn require_erc1271(&self, op: &str) -> Result<(), Error> {
        match self.frame {
            Some(_) => Err(Error::WrongPurpose(format!(
                "{op} allocates leaf = nonce for the ERC-1271 path; this is a frame-transaction key"
            ))),
            None => Ok(()),
        }
    }

    fn require_frame(&self, op: &str, by: WindowBy) -> Result<FrameParams, Error> {
        let fp = self.frame.ok_or_else(|| {
            Error::WrongPurpose(format!("{op} needs a frame-transaction key (keygen --frame-k)"))
        })?;
        match (fp.window_by, by) {
            (WindowBy::Nonce, WindowBy::Nonce)
            | (WindowBy::RecoveryFloor, WindowBy::RecoveryFloor) => Ok(fp),
            (WindowBy::RecoveryFloor, WindowBy::Nonce) => Err(Error::WrongPurpose(format!(
                "{op} signs at account nonces; this is a recovery key (rotations only)"
            ))),
            (WindowBy::Nonce, WindowBy::RecoveryFloor) => Err(Error::WrongPurpose(format!(
                "{op} signs rotations with a recovery key; this is an operational frame key"
            ))),
        }
    }

    /// Drains the accumulated warnings.
    pub fn take_warnings(&self) -> Vec<Warning> {
        std::mem::take(&mut *self.inner.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `Free → Reserved` for `n = next`, durably, never touching the rotation reserve.
    pub fn reserve(&self) -> Result<u32, Error> {
        self.reserve_inner(false)
    }

    /// Like [`KeyStore::reserve`] but may hand out the reserved tail (for `Rotate`).
    pub fn reserve_for_rotation(&self) -> Result<u32, Error> {
        self.reserve_inner(true)
    }

    fn reserve_inner(&self, for_rotation: bool) -> Result<u32, Error> {
        self.require_erc1271("reserve")?;
        let capacity = self.capacity();
        let limit = if for_rotation { capacity } else { capacity - self.reserved_tail };
        self.transact(|st| {
            if st.next >= limit {
                return Err(Error::Exhausted { next: st.next, limit, capacity });
            }
            let n = st.next;
            st.reserved.insert(n);
            st.next = n + 1;
            Ok(n)
        })
    }

    /// `Reserved → Bound(digest)`, durably on every replica. Idempotent for the same digest.
    pub fn bind(&self, leaf: u32, digest: &Digest32) -> Result<(), Error> {
        self.require_erc1271("bind")?;
        self.check_leaf(leaf)?;
        self.transact(|st| match st.leaf(leaf) {
            LeafState::Bound(d) if &d == digest => Ok(()),
            LeafState::Reserved => {
                st.reserved.remove(&leaf);
                st.bound.insert(leaf, *digest);
                Ok(())
            }
            state => Err(Error::NotReserved { leaf, state }),
        })
    }

    /// Signature over `digest` with leaf `leaf`, only if the leaf is `Bound(digest)` in the
    /// merged state, which this call has (re)written to every replica. Deterministic.
    pub fn sign(&self, leaf: u32, digest: &Digest32) -> Result<Vec<u8>, Error> {
        self.check_leaf(leaf)?;
        self.transact(|st| match st.leaf(leaf) {
            LeafState::Bound(d) if &d == digest => Ok(()),
            state => Err(Error::NotBound { leaf, state, digest: *digest }),
        })?;
        // Tie SEED to the public key for this leaf before generating anything with it: a seed
        // file that does not belong to the key (same types and `I`) would otherwise produce a
        // value under other secrets, which the check below rejects only after generation.
        if !self.sk.leaf_matches(&self.tree, leaf) {
            return Err(Error::KeyMismatch(format!(
                "the seed does not generate leaf {leaf} of the public key's tree; nothing was signed"
            )));
        }
        let sig = self
            .sk
            .sign_hss(&self.tree, leaf, digest)
            .map_err(|e| Error::SelfCheckFailed { leaf, reason: e })?;
        match lms::hss_verify(&self.public_key, digest, &sig) {
            Ok(v) if v.levels == [(leaf, self.sk.lms.height())] => Ok(sig),
            Ok(_) => Err(Error::SelfCheckFailed { leaf, reason: lms::LmsError::Invalid }),
            Err(e) => Err(Error::SelfCheckFailed { leaf, reason: e }),
        }
    }

    /// `bind` followed by `sign`.
    pub fn bind_and_sign(&self, leaf: u32, digest: &Digest32) -> Result<Vec<u8>, Error> {
        self.bind(leaf, digest)?;
        self.sign(leaf, digest)
    }

    /// Chain sync (spec §7.3): `next := max(next, max_used_nonce + 1)`; reserved leaves at or
    /// below `max_used_nonce` become burnt. Returns the number of leaves newly burnt.
    ///
    /// `skip_leaves` must be that number ([`Error::SyncBurnsLeaves`] otherwise, with no leaf
    /// burnt). It counts reserved leaves: the account accepts nonces in any order, so they were
    /// still usable. It is 0 if this store signed for every nonce up to `max_used_nonce`.
    pub fn sync_with_chain(&self, max_used_nonce: u32, skip_leaves: u32) -> Result<u32, Error> {
        self.require_erc1271("sync")?;
        self.check_leaf(max_used_nonce)?;
        self.transact(|st| {
            let leaves = advance(st, max_used_nonce + 1);
            if leaves != skip_leaves {
                // `transact` drops the changed state.
                return Err(Error::SyncBurnsLeaves { max_used_nonce, leaves, stated: skip_leaves });
            }
            Ok(leaves)
        })
    }

    /// Signs the frame signature hash `digest` for account nonce `nonce` (EIP-8141, empty
    /// `msg`). If a leaf of the nonce's window is already `Bound(digest)`, that leaf is signed
    /// again: the signature is the same bytes (signing is deterministic), so a retry or a
    /// retransmission costs no leaf. Otherwise `next` is raised to the window start (leaves
    /// skipped become burnt) and `next` is bound to `digest` in one durable write, before the
    /// signature is produced. Returns `(leaf, signature, reused)`. A nonce that would skip whole
    /// windows with no used leaf is refused: [`KeyStore::frame_sign_with_n0`] can state the skip.
    pub fn frame_sign(&self, nonce: u64, digest: &Digest32) -> Result<(u32, Vec<u8>, bool), Error> {
        self.frame_sign_with_n0(nonce, None, 0, digest)
    }

    /// [`KeyStore::frame_sign`] given the chain's `n0` (storage slot 2 of the account), G4.
    /// A key bound at keygen refuses an `n0` other than its own, before using any leaf. A key
    /// that binds `n0` at its first signature ([`FrameParams::n0_at_first_signature`]) binds
    /// it to `n0` in the same durable write as that signature's leaf, and refuses any other
    /// value after that; without an `n0` it refuses until bound ([`Error::StartNonceUnbound`]).
    ///
    /// A new leaf burns every free leaf before the nonce's window. If that includes whole windows
    /// with no used leaf, `skip_windows` must be their number ([`Error::WindowsSkipped`]
    /// otherwise, with nothing written); it is 0 for consecutive nonces.
    pub fn frame_sign_with_n0(
        &self,
        nonce: u64,
        n0: Option<u64>,
        skip_windows: u32,
        digest: &Digest32,
    ) -> Result<(u32, Vec<u8>, bool), Error> {
        let fp = self.require_frame("frame-sign", WindowBy::Nonce)?;
        let capacity = self.capacity();
        let (leaf, reused) = self.transact(|st| {
            let eff = effective_n0(&fp, st, n0, true)?;
            let fp = fp.with_start_nonce(eff);
            let (lo, hi) = fp.window(nonce, capacity).ok_or(Error::NonceOutOfRange { nonce })?;
            if !st.bound.range(lo..hi).any(|(_, d)| d == digest) {
                window_leaf(st, fp.keys_per_nonce, nonce, (lo, hi), skip_windows)?;
            }
            allocate(st, lo, hi, digest, |next| Error::NonceWindowExhausted { nonce, lo, hi, next })
        })?;
        Ok((leaf, self.sign(leaf, digest)?, reused))
    }

    /// [`KeyStore::frame_sign_with_n0`] for a digest that depends on the leaf: `fit(leaf,
    /// hashes)` returns the digest to sign with `leaf`, and a value for the caller, where
    /// `hashes(d)` is the number of chain hashes a verifier computes for that leaf's signature
    /// over `d`. `PqaaClaimAccountR`'s operational signer fits its proof frame's gas limit to
    /// the leaf this way (docs/claim-operational-signer.md).
    ///
    /// A leaf of the window already bound to the digest `fit` gives for it is signed again
    /// (`reused`). Otherwise `fit` is asked for the leaf `allocate` would take, and that leaf is
    /// bound to its digest in one durable write before anything is signed. If `fit` fails,
    /// nothing is written and no leaf is used.
    pub fn frame_sign_fitted<T>(
        &self,
        nonce: u64,
        n0: Option<u64>,
        skip_windows: u32,
        mut fit: impl FnMut(u32, &dyn Fn(&Digest32) -> u32) -> Result<(Digest32, T), String>,
    ) -> Result<(u32, Vec<u8>, bool, T), Error> {
        let fp = self.require_frame("frame-sign", WindowBy::Nonce)?;
        let capacity = self.capacity();
        let (leaf, digest, reused, value) = self.transact(|st| {
            let eff = effective_n0(&fp, st, n0, true)?;
            let fp = fp.with_start_nonce(eff);
            let (lo, hi) = fp.window(nonce, capacity).ok_or(Error::NonceOutOfRange { nonce })?;
            let bound: Vec<(u32, Digest32)> =
                st.bound.range(lo..hi).map(|(&n, d)| (n, *d)).collect();
            for (n, d) in bound {
                let (want, value) = fit(n, &|m| self.sk.verifier_chain_hashes(n, m))
                    .map_err(Error::TransactionRefused)?;
                if want == d {
                    return Ok((n, d, true, value));
                }
            }
            let n = window_leaf(st, fp.keys_per_nonce, nonce, (lo, hi), skip_windows)?;
            let (digest, value) = fit(n, &|m| self.sk.verifier_chain_hashes(n, m))
                .map_err(Error::TransactionRefused)?;
            let got = allocate(st, lo, hi, &digest, |next| Error::NonceWindowExhausted {
                nonce,
                lo,
                hi,
                next,
            })?;
            if got != (n, false) {
                // The digest is bound to another leaf of the window, for which it was not fitted.
                return Err(Error::TransactionRefused(format!(
                    "its digest is already bound to leaf {}, fitted to another leaf",
                    got.0
                )));
            }
            Ok((n, digest, false, value))
        })?;
        Ok((leaf, self.sign(leaf, &digest)?, reused, value))
    }

    /// The key's `n0`: from `key.json`, or as bound at the first signature (G4). `None` while
    /// a first-signature key is unbound; `None` for a non-frame key.
    pub fn frame_start_nonce(&self) -> Result<Option<u64>, Error> {
        match self.frame {
            Some(fp) if fp.n0_at_first_signature => self.transact(|st| Ok(st.start_nonce)),
            Some(fp) => Ok(Some(fp.start_nonce)),
            None => Ok(None),
        }
    }

    /// [`KeyStore::frame_sign`] for a recovery key of `PqaaFrameAccountR`: the window is
    /// `[floor, capacity)`, where `floor` is the account's recovery floor (storage slot 5), the
    /// lowest recovery leaf it still admits. The same allocation rules apply: a digest already
    /// bound at or above the floor is signed again, otherwise `next := max(next, floor)` is
    /// bound durably, then signed. A floor above `next` would burn unused leaves, and is refused:
    /// [`KeyStore::recovery_sign_checked`] can state their number.
    pub fn recovery_sign(
        &self,
        floor: u32,
        digest: &Digest32,
    ) -> Result<(u32, Vec<u8>, bool), Error> {
        self.recovery_sign_checked(floor, 0, digest, |_, _| Ok(()))
    }

    /// [`KeyStore::recovery_sign`], with a last check once the leaf is known and before it is
    /// bound (review finding R20): `check(leaf, hashes)`, where `hashes` is the number of chain
    /// hashes a verifier computes for that leaf's signature over `digest`. If it fails, nothing
    /// is written and no leaf is used. Not called for a digest already bound (`reused`): its
    /// leaf is spent, and signing it again gives the same bytes.
    ///
    /// `skip_leaves` must be the number of unused leaves below `floor` that a new leaf burns
    /// ([`Error::LeavesSkipped`] otherwise, with nothing written). It is 0 if this key signed
    /// every rotation of the account.
    pub fn recovery_sign_checked(
        &self,
        floor: u32,
        skip_leaves: u32,
        digest: &Digest32,
        check: impl FnOnce(u32, u32) -> Result<(), String>,
    ) -> Result<(u32, Vec<u8>, bool), Error> {
        self.require_frame("recovery-sign", WindowBy::RecoveryFloor)?;
        let capacity = self.capacity();
        let (leaf, reused) = self.transact(|st| {
            let lo = floor.min(capacity);
            // A leaf is left to take, and the digest has none yet.
            if st.next.max(lo) < capacity && !st.bound.range(lo..capacity).any(|(_, d)| d == digest)
            {
                check_leaves(st, floor, lo, skip_leaves)?;
            }
            let (leaf, reused) = allocate(st, lo, capacity, digest, |next| {
                Error::RecoveryExhausted { floor, next, capacity }
            })?;
            if !reused {
                check(leaf, self.sk.verifier_chain_hashes(leaf, digest))
                    .map_err(Error::RotationRefused)?;
            }
            Ok((leaf, reused))
        })?;
        Ok((leaf, self.sign(leaf, digest)?, reused))
    }

    /// Chain sync for a frame key: the account's current nonce is `account_nonce`, so every
    /// window below it is dead. `next := max(next, K·(account_nonce − n₀))` (capped at the
    /// capacity); reserved leaves below become burnt. No value can reuse a leaf: it only burns.
    /// Use a final nonce to avoid burning a window a reorg could bring back.
    ///
    /// If that burns whole windows with no used leaf, `skip_windows` must be their number
    /// ([`Error::WindowsSkipped`] otherwise, with nothing written). It is 0 if this key signed
    /// for every nonce below `account_nonce`.
    pub fn frame_sync(&self, account_nonce: u64, skip_windows: u32) -> Result<u32, Error> {
        let fp = self.require_frame("frame-sync", WindowBy::Nonce)?;
        let capacity = self.capacity();
        self.transact(|st| {
            // An unbound first-signature key has used no leaf: nothing is dead yet.
            let n0 = effective_n0_if_bound(&fp, st).unwrap_or(account_nonce);
            let dead = account_nonce.saturating_sub(n0) as u128 * fp.keys_per_nonce as u128;
            let dead = dead.min(capacity as u128) as u32;
            check_skip(st, fp.keys_per_nonce, account_nonce, dead, skip_windows)?;
            Ok(advance(st, dead))
        })
    }

    /// [`KeyStore::frame_sync`] for a recovery key: every leaf below the account's recovery
    /// floor is dead. `next := max(next, min(floor, capacity))`. `skip_leaves` must be the number
    /// of unused leaves this burns ([`Error::LeavesSkipped`] otherwise, with nothing written).
    pub fn recovery_sync(&self, floor: u32, skip_leaves: u32) -> Result<u32, Error> {
        self.require_frame("recovery-sync", WindowBy::RecoveryFloor)?;
        let target = floor.min(self.capacity());
        self.transact(|st| {
            check_leaves(st, floor, target, skip_leaves)?;
            Ok(advance(st, target))
        })
    }

    /// Burns every `Reserved` leaf (spec §7.3 "a Reserved leaf with no recorded digest is
    /// never signed after restart"). Reservations persist across processes by default so
    /// that `pqaa reserve` and `pqaa sign` can run as separate processes; a signer that
    /// wants the spec's stricter restart rule calls this once after `open`.
    /// Returns the number of leaves burnt.
    pub fn burn_reserved(&self) -> Result<u32, Error> {
        self.transact(|st| {
            let n = st.reserved.len() as u32;
            st.reserved.clear();
            Ok(n)
        })
    }

    pub fn leaf_state(&self, leaf: u32) -> Result<LeafState, Error> {
        self.check_leaf(leaf)?;
        self.transact(|st| Ok(st.leaf(leaf)))
    }

    pub fn status(&self) -> Result<Status, Error> {
        self.transact(|st| {
            Ok(Status {
                next: st.next,
                capacity: self.capacity(),
                reserved_tail: self.reserved_tail,
                reserved: st.reserved.iter().copied().collect(),
                bound: st.bound.len(),
                burnt: st.next - st.reserved.len() as u32 - st.bound.len() as u32,
            })
        })
    }

    /// Raw per-replica states (no merge, no repair), for diagnostics and tests.
    pub fn replica_states(&self) -> Result<Vec<(PathBuf, Option<ReplicaState>)>, Error> {
        let _g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _locks = lock_all(self.fs.as_ref(), &self.replicas)?;
        self.replicas
            .iter()
            .zip(self.load_replicas()?)
            .map(|(p, s)| {
                Ok((
                    p.clone(),
                    s.map(|s| ReplicaState {
                        next: s.next,
                        reserved: s.reserved.into_iter().collect(),
                        bound: s.bound,
                        replicas: s.replicas.into_iter().map(PathBuf::from).collect(),
                        burnt: s.burnt.into_iter().collect(),
                    }),
                ))
            })
            .collect()
    }

    /// The primary's canonical path as recorded in state files.
    fn primary_name(&self) -> Result<String, Error> {
        self.replicas[0].to_str().map(str::to_string).ok_or_else(|| {
            Error::InvalidArgument(format!("{} is not UTF-8", self.replicas[0].display()))
        })
    }

    /// Reads one replica's state file: `Ok(Err(()))` if it is a retirement tombstone.
    fn load_dir(&self, dir: &Path) -> Result<Result<Option<State>, ()>, Error> {
        let p = state_file(dir, &self.key_id);
        self.parse_state(&p, self.fs.read(&p))
    }

    /// Records the identity of every configured replica's directory that has none (R13).
    fn record_identities(&self, st: &mut State) -> Result<(), Error> {
        for (dir, name) in self.replicas.iter().filter_map(|d| Some((d, d.to_str()?))) {
            if !st.replica_ids.contains_key(name) {
                let id = self.fs.open_dir(dir).and_then(|d| d.identity());
                let id = id.map_err(io(format!("identifying {}", dir.display())))?;
                st.replica_ids.insert(name.to_string(), BTreeSet::from([id]));
            }
        }
        Ok(())
    }

    fn parse_state(
        &self,
        p: &Path,
        read: std::io::Result<Option<Vec<u8>>>,
    ) -> Result<Result<Option<State>, ()>, Error> {
        let bytes = read.map_err(io(format!("reading {}", p.display())))?;
        if let Some(b) = &bytes {
            if b.len() == 40 && &b[..8] == RETIRED_MAGIC && b[8..] == self.key_id[..] {
                return Ok(Err(()));
            }
        }
        let st = bytes
            .map(|b| State::decode(&b, &self.key_id, self.capacity()))
            .transpose()
            .map_err(|reason| Error::Corrupt { path: p.to_path_buf(), reason })?;
        Ok(Ok(st))
    }

    fn load_replicas(&self) -> Result<Vec<Option<State>>, Error> {
        let mut loaded = Vec::with_capacity(self.replicas.len());
        for r in &self.replicas {
            match self.load_dir(r)? {
                Ok(st) => loaded.push(st),
                Err(()) => return Err(Error::ReplicaRetired { replica: r.clone() }),
            }
        }
        Ok(loaded)
    }

    fn check_leaf(&self, leaf: u32) -> Result<(), Error> {
        if leaf >= self.capacity() {
            return Err(Error::LeafOutOfRange { leaf, capacity: self.capacity() });
        }
        Ok(())
    }

    /// Lock, load + merge + repair every replica, apply `f`, write the result everywhere.
    fn transact<R>(&self, f: impl FnOnce(&mut State) -> Result<R, Error>) -> Result<R, Error> {
        let none = BTreeSet::new();
        self.transact_inner(f, &[], &Retire { all: &none, destroyed: &none }, false)
    }

    /// `transact`, rewriting the replicas in `repair` if they have no state file (any other
    /// replica without one is refused) and dropping the replicas in `retire` from the
    /// recorded set (any other recorded replica that is not configured is refused).
    fn transact_inner<R>(
        &self,
        f: impl FnOnce(&mut State) -> Result<R, Error>,
        repair: &[PathBuf],
        retire: &Retire<'_>,
        burn_equivocating_leaves: bool,
    ) -> Result<R, Error> {
        let Retire { all: retire, destroyed } = *retire;
        let mut warnings = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Replicas being retired: locked in the same sorted pass as the configured ones (no
        // lock-order deadlock between keys sharing directories, Phase 8 second review A4),
        // read, merged and marked below. Each must still be reachable (G3 option A; `open`
        // checked it): one that has gone since fails closed here, before any write.
        let retiring: Vec<PathBuf> = retire.iter().map(PathBuf::from).collect();
        for d in &retiring {
            if self.fs.canonicalize(d).is_err() {
                return Err(Error::RetireUnreachable { replica: d.clone() });
            }
        }
        let mut to_lock = self.replicas.clone();
        to_lock.extend(retiring.iter().cloned());
        let _locks = lock_all(self.fs.as_ref(), &to_lock)?;
        let loaded = self.load_replicas()?;
        // A replica being retired is still evidence of what it was written: its state is
        // merged (more burnt, never less; a conflict is Equivocation), so retiring an intact
        // witness can never lose its bindings (second review A2).
        let mut evidence = loaded.clone();
        // Retiring directories that hold neither this key's state file nor its tombstone.
        let mut nothing_found = Vec::new();
        // R18: each retired directory is opened once. It is read, checked and marked through
        // this handle, so an unmount in between cannot put the tombstone in another directory.
        let mut handles = Vec::with_capacity(retiring.len());
        for d in &retiring {
            let dir =
                self.fs.open_dir(d).map_err(|_| Error::RetireUnreachable { replica: d.clone() })?;
            let p = state_file(d, &self.key_id);
            let found = self.parse_state(&p, dir.read(&state_name(&self.key_id)))?;
            handles.push(dir);
            if matches!(found, Ok(None)) {
                nothing_found.push(d.clone());
            }
            // A tombstone (a retire interrupted before the new replica set was written)
            // holds nothing more.
            evidence.push(found.unwrap_or(None));
        }
        let (mut st, newly_burnt, burnt_bound) = merge(&evidence, burn_equivocating_leaves)?;
        // Every replica any file records as a former primary. `st.primaries` is `None` if a
        // file records no roles (so no witness counts), but what the other files recorded is
        // kept and written back, never erased (fourth review).
        let known_primaries: BTreeSet<String> = evidence
            .iter()
            .flatten()
            .filter_map(|s| s.primaries.as_ref())
            .flatten()
            .cloned()
            .collect();
        let missing: Vec<PathBuf> = self
            .replicas
            .iter()
            .zip(&loaded)
            .filter(|(_, s)| s.is_none())
            .map(|(p, _)| p.clone())
            .collect();
        let present = || {
            self.replicas
                .iter()
                .zip(&loaded)
                .filter_map(|(p, s)| s.as_ref().map(|s| (p.clone(), s.next)))
                .collect()
        };
        // A replica is recorded if the state files name it. v1 files record no set; then
        // every replica counts as recorded, so a missing one is treated as lost.
        let recorded = |p: &PathBuf| {
            st.replicas.is_empty() || p.to_str().is_some_and(|n| st.replicas.contains(n))
        };
        // G2 (Phase 8 R2): a recorded replica lost its state file. The merge reads the
        // replicas present; it holds every acknowledged consumption only if one of them
        // is a witness (A-MONO: never rolled back) that was in the write set. The primary
        // is replicas[0].
        let lost: Vec<PathBuf> = missing.iter().filter(|p| recorded(p)).cloned().collect();
        // With only v1 files nothing records the replica set, so no witness can be shown to
        // have been written to: none counts as surviving (second review A3).
        // A replica ever recorded as the primary is no witness, whatever it is configured
        // as now: A-MONO never covered it (third review). Without recorded roles (a v1 or v2
        // file present) no witness can be shown not to be a former primary: none counts.
        let former_primary = |p: &PathBuf| {
            p.to_str().is_some_and(|n| st.primaries.as_ref().is_some_and(|s| s.contains(n)))
        };
        let witness_survives = !st.replicas.is_empty()
            && st.primaries.is_some()
            && self
                .replicas
                .iter()
                .zip(&loaded)
                .skip(1)
                .any(|(p, s)| s.is_some() && recorded(p) && !former_primary(p));
        if !lost.is_empty() && !witness_survives {
            return Err(Error::NoSurvivingWitness { lost, present: present() });
        }
        // G1: burning is a repair, so it needs what a repair needs: a recorded witness that
        // was never the primary and still has its state file (A-MONO). Without one the merge
        // the burn rests on could be a rolled-back one.
        if !newly_burnt.is_empty() && !witness_survives {
            return Err(Error::NoSurvivingWitness { lost: Vec::new(), present: present() });
        }
        if missing.iter().any(|p| !repair.contains(p)) {
            return Err(Error::ReplicaStateMissing { missing, present: present() });
        }
        if let Some(r) = retire.iter().find(|r| !st.replicas.contains(*r)) {
            return Err(Error::InvalidArgument(format!(
                "{r} (to retire) is not recorded as a replica of this key (name it as \
                 `status` lists it)"
            )));
        }
        // Retiring shrinks the read set too (AP1-reconfig): the same surviving witness is
        // required, whatever the options (G2 through retire, Phase 8 review F1). A retired
        // replica is never configured, so it cannot be the surviving witness.
        if !retire.is_empty() && !witness_survives {
            return Err(Error::NoSurvivingWitness {
                lost: retire.iter().map(PathBuf::from).collect(),
                present: present(),
            });
        }
        // R2 (`docs/phase8-r2-design.md`): a plain retire needs this key's state file or its
        // tombstone in the directory, or the directory is not the replica (an unmounted
        // disk's mount point) and marking it would leave the replica unmarked. A tombstone
        // counts: a retire interrupted after its tombstones is retried. A retire as destroyed
        // needs the opposite. Checked under the locks, after the checks above, before any
        // write.
        // R13 (`docs/phase8-r13-r18-design.md`): and that directory must be the one the store
        // first wrote as that replica. A copy of it (left beneath a mount point, say) holds the
        // same files but is another directory.
        let mut retired_as_destroyed = Vec::new();
        for (d, dir) in retiring.iter().zip(&handles) {
            let empty = nothing_found.contains(d);
            if destroyed.contains(d.to_str().unwrap_or_default()) {
                if !empty {
                    return Err(Error::InvalidArgument(format!(
                        "{} (to retire as destroyed) holds this key's state file or tombstone: \
                         it is reachable, so retire it with --retire-replica",
                        d.display()
                    )));
                }
                retired_as_destroyed.push(d.clone());
            } else if empty {
                return Err(Error::RetireNoEvidence { replica: d.clone() });
            } else {
                let found = dir.identity().map_err(io(format!("identifying {}", d.display())))?;
                let recorded = d.to_str().and_then(|n| st.replica_ids.get(n));
                if recorded != Some(&BTreeSet::from([found])) {
                    return Err(Error::RetireWrongDirectory {
                        replica: d.clone(),
                        recorded: recorded.into_iter().flatten().copied().collect(),
                        found,
                    });
                }
            }
        }
        let dropped: Vec<PathBuf> = st
            .replicas
            .iter()
            .filter(|r| !self.replica_names.contains(*r) && !retire.contains(*r))
            .map(PathBuf::from)
            .collect();
        if !dropped.is_empty() {
            return Err(Error::ReplicaDropped { dropped, configured: self.replicas.clone() });
        }
        // R3a: mark every retired replica that still exists, before the replica set that
        // drops it is written, so it can never count as a replica again (Phase 8 review F2;
        // G3 when the originals are reachable). A retire that cannot mark fails closed.
        let mut primaries = known_primaries;
        primaries.insert(self.primary_name()?);
        // R15: the writes below drop what the replicas bind to burnt leaves. Record it first, so
        // that a command that fails, or is killed, after them does not lose it.
        // `evidence` is the configured replicas in order, then the ones being retired.
        let path = |i: usize| match self.replicas.get(i) {
            Some(p) => p.clone(),
            None => retiring[i - self.replicas.len()].clone(),
        };
        let burnt_bound: Vec<(u32, Digest32, PathBuf)> =
            burnt_bound.into_iter().map(|(n, d, i)| (n, d, path(i))).collect();
        self.record_burnt(&newly_burnt, &burnt_bound)?;
        // Before any tombstone: persist the merge, which includes the retiring replicas'
        // state, to every configured replica, still recording the retiring replicas. A crash
        // after a tombstone then loses nothing, and the retry still finds them recorded
        // (fourth review).
        self.record_identities(&mut st)?;
        if !retiring.is_empty() {
            let mut keep = st.clone();
            keep.replicas.extend(self.replica_names.iter().cloned());
            keep.primaries = Some(primaries.clone());
            self.write_all(&keep)?;
        }
        for (d, dir) in retiring.iter().zip(&handles) {
            let mut tomb = RETIRED_MAGIC.to_vec();
            tomb.extend_from_slice(&self.key_id);
            durable_write_at(dir.as_ref(), &state_name(&self.key_id), &tomb, 0o600)
                .map_err(io(format!("marking {} as retired", d.display())))?;
        }
        st.replicas = self.replica_names.clone();
        st.replica_ids.retain(|r, _| self.replica_names.contains(r));
        st.primaries = Some(primaries);
        let diverged = |s: &Option<State>| s.as_ref().map(State::leaves) != Some(st.leaves());
        if loaded.iter().any(diverged) {
            if loaded.iter().any(|s| s.as_ref().map(|s| s.next) != Some(st.next)) {
                warnings.push(Warning::RollbackDetected {
                    replicas: self
                        .replicas
                        .iter()
                        .cloned()
                        .zip(loaded.iter().map(|s| s.as_ref().map(|s| s.next)))
                        .collect(),
                    next: st.next,
                });
            } else {
                warnings.push(Warning::ReplicasRepaired {
                    replicas: self
                        .replicas
                        .iter()
                        .zip(&loaded)
                        .filter(|(_, s)| diverged(s))
                        .map(|(p, _)| p.clone())
                        .collect(),
                });
            }
        }
        // Also rewrites replicas whose leaves agree but whose recorded set differs (a v1
        // file, an added witness or a retired replica), without a warning.
        if loaded.iter().any(|s| s.as_ref() != Some(&st)) {
            self.write_all(&st)?;
        }
        // Reported only once the burn is on every replica: a burnt leaf makes every replica
        // that still binds it diverge, so the write above has run.
        if !newly_burnt.is_empty() {
            warnings.push(Warning::EquivocatingLeavesBurnt { leaves: newly_burnt });
        }
        if !burnt_bound.is_empty() {
            warnings.push(Warning::BurntLeafBound { bindings: burnt_bound }); // R8
        }
        // Reported once the tombstones and the new replica set are written.
        if !retired_as_destroyed.is_empty() {
            warnings.push(Warning::RetiredAsDestroyed { replicas: retired_as_destroyed });
        }
        let before = st.clone();
        let r = f(&mut st)?;
        if st != before {
            self.write_all(&st)?;
        }
        Ok(r)
    }

    /// Adds these bindings of burnt leaves to every replica's [`burnt_file`].
    fn record_burnt(
        &self,
        pairs: &[(u32, Digest32, Digest32)],
        bound: &[(u32, Digest32, PathBuf)],
    ) -> Result<(), Error> {
        let line = |n: &u32, d: &Digest32, p: Option<&PathBuf>| {
            let d = format!("0x{}", hex::encode(d));
            serde_json::json!({"leaf": n, "digest": d, "replica": p.map(|p| p.display().to_string())})
                .to_string()
        };
        let new: BTreeSet<String> = pairs
            .iter()
            .flat_map(|(n, a, b)| [line(n, a, None), line(n, b, None)])
            .chain(bound.iter().map(|(n, d, p)| line(n, d, Some(p))))
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        for dir in &self.replicas {
            let mut lines = self.burnt_lines(dir)?;
            lines.extend(new.iter().cloned());
            let text: String = lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect();
            let p = burnt_file(dir, &self.key_id);
            durable_write(self.fs.as_ref(), &p, text.as_bytes(), 0o600)
                .map_err(io(format!("writing {}", p.display())))?;
        }
        Ok(())
    }

    fn burnt_lines(&self, dir: &Path) -> Result<BTreeSet<String>, Error> {
        let p = burnt_file(dir, &self.key_id);
        let b = self.fs.read(&p).map_err(io(format!("reading {}", p.display())))?;
        let text = String::from_utf8_lossy(&b.unwrap_or_default()).into_owned();
        Ok(text.lines().map(str::to_owned).collect())
    }

    /// Every digest the store has seen bound to a burnt leaf: one JSON object per entry, with
    /// `leaf`, `digest` and `replica` (null for the pair that a burn named). R8, R15.
    pub fn burnt_leaf_digests(&self) -> Result<Vec<String>, Error> {
        let mut all = BTreeSet::new();
        for dir in &self.replicas {
            all.extend(self.burnt_lines(dir)?);
        }
        Ok(all.into_iter().collect())
    }

    fn write_all(&self, st: &State) -> Result<(), Error> {
        let bytes = st.encode(&self.key_id);
        for r in &self.replicas {
            let p = state_file(r, &self.key_id);
            durable_write(self.fs.as_ref(), &p, &bytes, 0o600)
                .map_err(io(format!("writing {}", p.display())))?;
        }
        Ok(())
    }
}

/// The replicas an open retires (canonical paths): `all`, of which `destroyed` were named
/// with [`OpenOptions::retire_destroyed_replicas`].
#[derive(Clone, Copy)]
struct Retire<'a> {
    all: &'a BTreeSet<String>,
    destroyed: &'a BTreeSet<String>,
}

/// Exclusive locks on every replica, in sorted path order (no lock-order deadlocks).
fn lock_all(fs: &dyn Vfs, replicas: &[PathBuf]) -> Result<Vec<LockGuard>, Error> {
    let mut sorted: Vec<&PathBuf> = replicas.iter().collect();
    sorted.sort();
    sorted
        .into_iter()
        .map(|d| {
            let p = d.join(LOCK_FILE);
            fs.lock(&p).map_err(io(format!("locking {}", p.display())))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(next: u32, res: &[u32], bound: &[(u32, u8)]) -> State {
        State {
            next,
            reserved: res.iter().copied().collect(),
            bound: bound.iter().map(|&(n, d)| (n, [d; 32])).collect(),
            replicas: BTreeSet::new(),
            primaries: Some(BTreeSet::new()),
            burnt: BTreeSet::new(),
            start_nonce: None,
            replica_ids: BTreeMap::new(),
        }
    }

    fn with_replicas(mut s: State, r: &[&str]) -> State {
        s.replicas = r.iter().map(|x| x.to_string()).collect();
        s
    }

    #[test]
    fn replica_set_roundtrip_and_v1_compat() {
        let k = [3u8; 32];
        let mut s = with_replicas(st(4, &[3], &[(1, 7)]), &["/a/p", "/b/w"]);
        s.primaries = Some(BTreeSet::from(["/a/p".to_string()]));
        assert_eq!(State::decode(&s.encode(&k), &k, 32).unwrap(), s);
        // v1 to v5 files are the v6 encoding without the trailing sections (empty here: 4
        // bytes each, and 1 byte for v5's unbound n0), under their own magic. v1 and v2
        // record no roles.
        let v6 = st(4, &[3], &[(1, 7)]).encode(&k);
        let older = |magic: &[u8; 8], cut: usize| {
            let mut b = v6[..v6.len() - 32 - cut].to_vec();
            b[..8].copy_from_slice(magic);
            let sum: [u8; 32] = Sha256::digest(&b).into();
            b.extend_from_slice(&sum);
            b
        };
        let no_roles = State { primaries: None, ..st(4, &[3], &[(1, 7)]) };
        assert_eq!(State::decode(&older(STATE_MAGIC_V1, 17), &k, 32).unwrap(), no_roles);
        assert_eq!(State::decode(&older(STATE_MAGIC_V2, 13), &k, 32).unwrap(), no_roles);
        for (magic, cut) in [(STATE_MAGIC_V3, 9), (STATE_MAGIC_V4, 5), (STATE_MAGIC_V5, 4)] {
            assert_eq!(State::decode(&older(magic, cut), &k, 32).unwrap(), st(4, &[3], &[(1, 7)]));
        }
        // Unsorted, duplicate or empty replica paths are rejected.
        let v2 = older(STATE_MAGIC_V2, 13);
        let with_paths = |paths: &[&str]| {
            let mut b = v2[..v2.len() - 32 - 4].to_vec();
            b.extend_from_slice(&(paths.len() as u32).to_be_bytes());
            for p in paths {
                b.extend_from_slice(&(p.len() as u32).to_be_bytes());
                b.extend_from_slice(p.as_bytes());
            }
            let sum: [u8; 32] = Sha256::digest(&b).into();
            b.extend_from_slice(&sum);
            b
        };
        assert!(State::decode(&with_paths(&["/a", "/b"]), &k, 32).is_ok());
        for bad in [&["/b", "/a"][..], &["/a", "/a"], &[""]] {
            assert!(State::decode(&with_paths(bad), &k, 32).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn merge_unites_replica_sets() {
        let a = with_replicas(st(2, &[], &[]), &["/p", "/w"]);
        let b = with_replicas(st(2, &[], &[]), &["/p", "/w2"]);
        let m = merge(&[Some(a.clone()), Some(b.clone()), None], false).unwrap().0;
        assert_eq!(m.replicas, ["/p", "/w", "/w2"].iter().map(|x| x.to_string()).collect());
        // Recorded primaries are united; one file without roles makes them unknown.
        let pa = State { primaries: Some(BTreeSet::from(["/p".to_string()])), ..a };
        let pb = State { primaries: Some(BTreeSet::from(["/q".to_string()])), ..b.clone() };
        let m = merge(&[Some(pa.clone()), Some(pb)], false).unwrap().0;
        assert_eq!(m.primaries, Some(BTreeSet::from(["/p".to_string(), "/q".to_string()])));
        let legacy = State { primaries: None, ..b };
        assert_eq!(merge(&[Some(pa), Some(legacy)], false).unwrap().0.primaries, None);
    }

    #[test]
    fn encode_decode_roundtrip_and_strictness() {
        let k = [3u8; 32];
        let s = st(9, &[2, 7], &[(0, 1), (5, 2)]);
        let b = s.encode(&k);
        assert_eq!(State::decode(&b, &k, 32).unwrap(), s);
        assert!(State::decode(&b, &[4u8; 32], 32).is_err());
        assert!(State::decode(&b, &k, 8).is_err());
        let mut c = b.clone();
        c[45] ^= 1;
        assert!(State::decode(&c, &k, 32).is_err());
        let mut c = b.clone();
        c.push(0);
        assert!(State::decode(&c, &k, 32).is_err());
    }

    #[test]
    fn merge_rules() {
        // next = max, union of bindings, bound beats everything, and a leaf stays reserved
        // only if every replica has it reserved.
        let a = st(6, &[5], &[(1, 1)]);
        let b = st(10, &[], &[(1, 1), (5, 9)]);
        let m = merge(&[Some(a.clone()), Some(b)], false).unwrap().0;
        assert_eq!(m, st(10, &[], &[(1, 1), (5, 9)]));
        let c = st(10, &[8], &[]);
        let m = merge(&[Some(a.clone()), Some(c), None], false).unwrap().0;
        // Leaf 5 is burnt in c (5 < 10, not reserved there). Leaf 8 is reserved in c but
        // free in a (8 >= 6): ambiguous, so burnt too (until Phase 4 it stayed reserved).
        assert_eq!(m, st(10, &[], &[(1, 1)]));
        // Reserved on every replica: stays reserved, whatever else differs.
        let m =
            merge(&[Some(st(9, &[4, 8], &[])), Some(st(9, &[4, 8], &[(2, 3)]))], false).unwrap().0;
        assert_eq!(m, st(9, &[4, 8], &[(2, 3)]));
        // The Phase 3 trace: the primary was restored to genesis, the witness has leaf 0
        // reserved. Leaf 0 must not be reservable, so no other digest can be bound to it.
        let m = merge(&[Some(st(0, &[], &[])), Some(st(1, &[0], &[]))], false).unwrap().0;
        assert_eq!(m.leaf(0), LeafState::Burnt);
        // Missing replicas do not burn anything.
        assert_eq!(merge(&[Some(a.clone()), None], false).unwrap().0, a);
        assert!(matches!(merge(&[None, None], false), Err(Error::StateMissing)));
        let e = merge(&[Some(st(3, &[], &[(2, 1)])), Some(st(3, &[], &[(2, 2)]))], false);
        assert!(matches!(e, Err(Error::Equivocation { leaf: 2, .. })));
    }

    fn burnt(mut s: State, b: &[u32]) -> State {
        s.burnt = b.iter().copied().collect();
        s
    }

    #[test]
    fn v4_burnt_set_roundtrip_and_strictness() {
        let k = [3u8; 32];
        let s = burnt(st(9, &[7], &[(1, 1)]), &[0, 4]);
        assert_eq!(State::decode(&s.encode(&k), &k, 32).unwrap(), s);
        assert_eq!(s.leaf(4), LeafState::Burnt);
        // A burnt leaf at or above next, also reserved, or also bound is refused.
        for bad in [
            burnt(st(9, &[7], &[]), &[9]),
            burnt(st(9, &[7], &[]), &[7]),
            burnt(st(9, &[], &[(1, 1)]), &[1]),
        ] {
            assert!(State::decode(&bad.encode(&k), &k, 32).is_err(), "{bad:?}");
        }
        // Unsorted: swap the two entries of [0, 4] in the encoding (before v5's n0 byte and
        // v6's empty identity section).
        let mut b = s.encode(&k);
        let end = b.len() - 32 - 5;
        b[end - 8..end].copy_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0]);
        let body = b[..end + 5].to_vec();
        let sum: [u8; 32] = Sha256::digest(&body).into();
        b[end + 5..].copy_from_slice(&sum);
        assert!(State::decode(&b, &k, 32).is_err());
    }

    #[test]
    fn v5_start_nonce_roundtrip_and_merge() {
        let k = [3u8; 32];
        let bound = State { start_nonce: Some(7), ..st(2, &[], &[(0, 1)]) };
        assert_eq!(State::decode(&bound.encode(&k), &k, 32).unwrap(), bound);
        let unbound = st(0, &[], &[]);
        assert_eq!(State::decode(&unbound.encode(&k), &k, 32).unwrap(), unbound);
        // A flag byte other than 0 or 1 is refused.
        let mut b = unbound.encode(&k);
        let flag = b.len() - 37;
        b[flag] = 2;
        let body = b[..flag + 5].to_vec();
        let sum: [u8; 32] = Sha256::digest(&body).into();
        b[flag + 5..].copy_from_slice(&sum);
        assert_eq!(State::decode(&b, &k, 32).unwrap_err(), "bad n0 flag");
        // Merge: a bound n0 wins over none (a rolled-back replica); two values are refused.
        let (m, ..) = merge(&[Some(unbound.clone()), Some(bound.clone())], false).unwrap();
        assert_eq!(m.start_nonce, Some(7));
        let other = State { start_nonce: Some(8), ..bound.clone() };
        assert!(matches!(
            merge(&[Some(bound), Some(other)], false),
            Err(Error::StartNonceConflict { a: 7, b: 8 })
        ));
    }

    /// R13: identity records round-trip, are strict, and unite when the files disagree.
    #[test]
    fn v6_identity_records_roundtrip_strictness_and_merge() {
        let k = [3u8; 32];
        let ids = |v: &[(&str, &[u64])]| -> BTreeMap<String, BTreeSet<u64>> {
            v.iter().map(|(p, i)| (p.to_string(), i.iter().copied().collect())).collect()
        };
        let with = |v: &[(&str, &[u64])]| State {
            replica_ids: ids(v),
            ..with_replicas(st(2, &[], &[]), &["/p", "/w"])
        };
        let a = with(&[("/p", &[2]), ("/w", &[7, u64::MAX])]);
        assert_eq!(State::decode(&a.encode(&k), &k, 32).unwrap(), a);
        for bad in [with(&[("/x", &[1])]), with(&[("/p", &[])])] {
            assert!(State::decode(&bad.encode(&k), &k, 32).is_err(), "{bad:?}");
        }
        // Unsorted identities: swap 7 and u64::MAX.
        let mut b = a.encode(&k);
        let end = b.len() - 32;
        b[end - 16..end].rotate_left(8);
        let sum: [u8; 32] = Sha256::digest(&b[..end]).into();
        b[end..].copy_from_slice(&sum);
        assert!(State::decode(&b, &k, 32).is_err());
        let m = merge(&[Some(with(&[("/p", &[2])])), Some(with(&[("/p", &[3])]))], false);
        assert_eq!(m.unwrap().0.replica_ids, ids(&[("/p", &[2, 3])]));
        let m = merge(&[Some(with(&[])), Some(with(&[("/w", &[9])]))], false);
        assert_eq!(m.unwrap().0.replica_ids, ids(&[("/w", &[9])]));
    }

    #[test]
    fn merge_burns_equivocating_leaves_only_when_asked_and_the_mark_is_sticky() {
        let a = st(3, &[], &[(0, 1), (2, 5)]);
        let b = st(3, &[], &[(0, 2), (2, 5)]);
        assert!(matches!(
            merge(&[Some(a.clone()), Some(b.clone())], false),
            Err(Error::Equivocation { leaf: 0, .. })
        ));
        let (m, newly, bb) = merge(&[Some(a.clone()), Some(b)], true).unwrap();
        assert_eq!(newly, vec![(0, [1; 32], [2; 32])]);
        assert!(bb.is_empty(), "the burn's own pair is not reported again: {bb:?}");
        assert_eq!(m, burnt(st(3, &[], &[(2, 5)]), &[0]));
        // Rule 2: a replica that still binds leaf 0 (a restored backup) does not bring the
        // binding back, with or without the option, and nothing is reported as new. R8: the
        // dropped binding is reported, with the replica's index.
        for opt in [false, true] {
            let (m2, newly, bb) = merge(&[Some(m.clone()), Some(a.clone())], opt).unwrap();
            assert_eq!(m2.leaf(0), LeafState::Burnt);
            assert!(newly.is_empty());
            assert_eq!(bb, vec![(0, [1; 32], 1)]);
        }
        // R8: a third digest in the merge that burns the leaf is reported; the burnt pair is not.
        let c = st(3, &[], &[(0, 3), (2, 5)]);
        let b = st(3, &[], &[(0, 2), (2, 5)]);
        let (_, newly, bb) = merge(&[Some(a.clone()), Some(b), Some(c)], true).unwrap();
        assert_eq!(newly, vec![(0, [1; 32], [2; 32])]);
        assert_eq!(bb, vec![(0, [3; 32], 2)]);
        // A burnt leaf is never reserved, even if every replica had it reserved.
        let r = st(3, &[1], &[]);
        let (m3, ..) = merge(&[Some(burnt(st(3, &[], &[]), &[1])), Some(r)], false).unwrap();
        assert_eq!(m3.leaf(1), LeafState::Burnt);
    }
}
