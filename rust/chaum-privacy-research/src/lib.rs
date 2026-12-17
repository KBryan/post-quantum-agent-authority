//! **Research prototype only.** A small reconstruction of the constructions in D. L. Chaum,
//! *Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms*, UCB/ERL M79/9
//! (1979), with modern primitives, for the experiments of `docs/research/`.
//!
//! What it is:
//!
//! - [`layer`]: one sealed layer: ML-KEM-768 (FIPS 203) + HKDF-SHA-256 + ChaCha20-Poly1305.
//! - [`cascade`]: a cascade of mixes (M79/9 equations (2)–(4)), with fixed item sizes, a
//!   replay cache, lexicographically ordered batch output and signed batch lists.
//! - [`reply`]: untraceable one-use return addresses (equations (5)–(8)).
//! - [`roster`]: pseudonym rosters, and an isolated authority-verification interface.
//! - [`sig`]: in-memory LMS signing, reusing the repository's RFC 8554 code read-only.
//! - [`window`]: the roster check window: sender inclusion checks and receipts.
//! - [`registry`]: removing a mix proven by a receipt.
//!
//! What it is not:
//!
//! - Not a mixnet design. No claim of anonymity follows from these tests; they show message
//!   transformations and specific attacks.
//! - Not post-quantum secure as a whole. The composition and the nesting are not assessed
//!   (`docs/research/privacy-threat-model.md` CP7).
//! - Not AP1/AP2-safe. [`sig::Signer`] keeps its leaf counter in memory, with none of the
//!   production key store's durability.
#![forbid(unsafe_code)]

pub mod cascade;
pub mod layer;
pub mod registry;
pub mod reply;
pub mod roster;
pub mod sig;
pub mod window;

use sha2::{Digest, Sha256};

/// SHA-256 of the concatenation of `parts`, each prefixed with its length so that
/// different splits cannot collide.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Deterministic test material. **Public** values: use only in tests and fixtures.
pub fn fixture(label: &str, i: u64) -> [u8; 32] {
    sha256(&[b"chaum-research fixture", label.as_bytes(), &i.to_be_bytes()])
}

/// 64 bytes of deterministic test material (an ML-KEM seed).
pub fn fixture64(label: &str, i: u64) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&fixture(label, i));
    out[32..].copy_from_slice(&fixture(label, i ^ 0x8000_0000_0000_0000));
    out
}

/// 32 bytes from the operating system's CSPRNG.
pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS RNG");
    b
}

/// Errors from building or processing items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A message longer than the fixed payload.
    TooLong,
    /// A key, ciphertext or item of the wrong length.
    Length,
    /// Authenticated decryption failed: wrong key, wrong epoch, or a modified item.
    Open,
    /// An LMS error, or a signer with no leaves left.
    Signature,
    /// Malformed encoding.
    Encoding,
}
