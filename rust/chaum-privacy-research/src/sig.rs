//! In-memory LMS signing for the prototype, reusing `pqaa_signer::lms` read-only.
//!
//! **Not AP1/AP2-safe.** The leaf counter lives in memory. A crash or a copy of a [`Signer`]
//! reuses leaves, which both enables forgery and links the two signatures. Production signing
//! goes through `pqaa_signer::keystore`, which this crate does not use.

use crate::Error;
use pqaa_signer::lms::{LmsPublicKey, LmsType, OtsType, PrivateKey, Tree};

/// Parameter set of every key in the prototype: `LMS_SHA256_M32_H5`, `LMOTS_SHA256_N32_W4`.
pub const LMS: LmsType = LmsType::H5;
pub const OTS: OtsType = OtsType::W4;

/// A one-tree LMS signer with an in-memory leaf counter (32 leaves).
pub struct Signer {
    key: PrivateKey,
    tree: Tree,
    next: u32,
}

impl Signer {
    /// A signer from a seed and a key identifier `I`. Both must be fresh and secret-random for
    /// real use. A shared `I` links keys (`docs/research/private-agent-authority.md` §3.5).
    pub fn new(seed: [u8; 32], id: [u8; 16]) -> Self {
        let key = PrivateKey::new(LMS, OTS, seed, id);
        let tree = key.build_tree(1);
        Signer { key, tree, next: 0 }
    }

    /// The LMS public key `lms_type ‖ lmots_type ‖ I ‖ T1` (56 bytes).
    pub fn public_bytes(&self) -> Vec<u8> {
        self.key.public_key(&self.tree).to_bytes()
    }

    /// Leaves used so far.
    pub fn used(&self) -> u32 {
        self.next
    }

    /// Signs `msg` with the next leaf and returns `(q, signature)`.
    pub fn sign(&mut self, msg: &[u8]) -> Result<(u32, Vec<u8>), Error> {
        let q = self.next;
        if q >= LMS.leaves() {
            return Err(Error::Signature);
        }
        let s = self.key.sign_lms(&self.tree, q, msg).map_err(|_| Error::Signature)?;
        self.next = q + 1;
        Ok((q, s))
    }
}

/// Verifies an LMS signature and returns its leaf index `q`.
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<u32, Error> {
    let pk = LmsPublicKey::parse(public).map_err(|_| Error::Signature)?;
    pk.verify(msg, sig).map_err(|_| Error::Signature)
}

/// The key identifier `I` carried by an LMS public key.
pub fn key_identifier(public: &[u8]) -> Result<[u8; 16], Error> {
    Ok(LmsPublicKey::parse(public).map_err(|_| Error::Signature)?.id)
}

/// The leaf index `q` carried in the clear by an LMS signature (its first four bytes).
pub fn leaf_index(sig: &[u8]) -> Result<u32, Error> {
    let b: [u8; 4] = sig.get(..4).ok_or(Error::Length)?.try_into().map_err(|_| Error::Length)?;
    Ok(u32::from_be_bytes(b))
}
