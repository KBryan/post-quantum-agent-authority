//! One sealed layer: the modern stand-in for Chaum's `K(R, X)` (M79/9 p. 2).
//!
//! `seal(ek, aad, X, m) = c ‖ AEAD_k(X)`, where:
//!
//! - `(c, ss) = ML-KEM-768.Encaps_deterministic(ek, m)`;
//! - `(k, nonce) = HKDF-SHA-256(salt = "chaum-research/v1/layer", ikm = ss, info = H(c) ‖ aad)`;
//! - AEAD is ChaCha20-Poly1305, with `aad` as associated data.
//!
//! This is the usual KEM–DEM pattern built from standard primitives. No new primitive is
//! introduced, and its security in this nested setting is **not** assessed here
//! (`docs/research/privacy-threat-model.md` CP7).
//!
//! Why the encapsulation is deterministic in `m`: Chaum's receipts need anyone to recompute a
//! sealed input from what the sender retained (`R₁` in M79/9 p. 3). A KEM's randomness is
//! normally internal. Making it an explicit, sender-held `m` restores the property. `m` must be
//! fresh and uniform for every layer ([`crate::random32`]); reusing it is catastrophic (FIPS 203
//! notes this for the derandomised interface).

use crate::{sha256, Error};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::Seed;
use sha2::Sha256;

/// ML-KEM-768 ciphertext length (FIPS 203).
pub const KEM_CT_LEN: usize = 1088;
/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const EK_LEN: usize = 1184;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Bytes one layer adds.
pub const LAYER_OVERHEAD: usize = KEM_CT_LEN + TAG_LEN;

/// A layer key pair from a 64-byte seed. Returns the decapsulation key and the encoded
/// encapsulation key.
pub fn keypair(seed: [u8; 64]) -> (DecapsulationKey, Vec<u8>) {
    let dk = DecapsulationKey::from_seed(Seed::from(seed));
    let ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();
    (dk, ek)
}

fn derive(ss: &[u8], c: &[u8], aad: &[u8]) -> ([u8; 32], [u8; 12]) {
    let hk = Hkdf::<Sha256>::new(Some(b"chaum-research/v1/layer"), ss);
    let info = [&sha256(&[c])[..], aad].concat();
    let mut okm = [0u8; 44];
    hk.expand(&info, &mut okm).expect("44 bytes is a valid HKDF-SHA-256 length");
    let mut k = [0u8; 32];
    let mut n = [0u8; 12];
    k.copy_from_slice(&okm[..32]);
    n.copy_from_slice(&okm[32..]);
    (k, n)
}

/// Seals `pt` for the holder of `ek`.
pub fn seal(ek: &[u8], aad: &[u8], pt: &[u8], m: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let ek_arr = ek.try_into().map_err(|_| Error::Length)?;
    let ek = EncapsulationKey::new(&ek_arr).map_err(|_| Error::Length)?;
    let (c, ss) = ek.encapsulate_deterministic(&(*m).into());
    let (k, n) = derive(ss.as_slice(), c.as_slice(), aad);
    let aead = ChaCha20Poly1305::new_from_slice(&k).map_err(|_| Error::Length)?;
    let body = aead.encrypt(&n.into(), Payload { msg: pt, aad }).map_err(|_| Error::Open)?;
    let mut out = c.as_slice().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a sealed layer. Any change to `ct`, a wrong key or a wrong `aad` gives
/// [`Error::Open`]. ML-KEM's implicit rejection yields an unrelated key, and the tag then fails.
pub fn open(dk: &DecapsulationKey, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
    if ct.len() < LAYER_OVERHEAD {
        return Err(Error::Length);
    }
    let c = Ciphertext::try_from(&ct[..KEM_CT_LEN]).map_err(|_| Error::Length)?;
    let ss = dk.decapsulate(&c);
    let (k, n) = derive(ss.as_slice(), &ct[..KEM_CT_LEN], aad);
    let aead = ChaCha20Poly1305::new_from_slice(&k).map_err(|_| Error::Length)?;
    aead.decrypt(&n.into(), Payload { msg: &ct[KEM_CT_LEN..], aad }).map_err(|_| Error::Open)
}

/// Symmetric single-use encryption under a 32-byte key with a zero nonce: the "conventional"
/// encryption M79/9 p. 4 allows for return-address message parts.
///
/// Safe only if each key encrypts one message. The single-use rule for return addresses
/// (M79/9 p. 4) is therefore also a nonce-uniqueness rule here.
pub fn sym_encrypt(key: &[u8; 32], pt: &[u8]) -> Vec<u8> {
    let aead = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    aead.encrypt(&[0u8; 12].into(), pt).expect("in-memory encryption")
}

/// Inverse of [`sym_encrypt`].
pub fn sym_decrypt(key: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, Error> {
    let aead = ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Length)?;
    aead.decrypt(&[0u8; 12].into(), ct).map_err(|_| Error::Open)
}
