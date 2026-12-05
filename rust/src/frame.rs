//! EIP-8141 frame transactions: the canonical signature hash and the nonce-bound leaf window.
//!
//! Reference: EIP-8141 at ethereum/EIPs `dc5d5fa6` ("Signature Hash") and EELS
//! `eips/bogota/eip-8141` @ `52ca492`, `compute_frame_signature_hash`:
//!
//! ```text
//! sig_hash = keccak256(0x06 ‖ rlp([chain_id, nonce, sender, frames, signatures, fees,
//!                                  blob_versioned_hashes]))
//! frames     = [[mode, flags, target, [execution, state], value, data], ...]
//! signatures = [[scheme, signer, msg, signature], ...]   (signature → its length if msg empty)
//! fees       = [max_fee, max_priority_fee_per_gas]
//! ```
//!
//! An empty `target` (the sender) is the empty byte string. Integers are RLP unsigned integers
//! (minimal big-endian, zero is the empty string).
//!
//! # Leaf window
//!
//! A key used for frame transactions gives each nonce `K` leaves:
//! `[K·(n − n₀), K·(n − n₀) + K)`, where `n₀` is the nonce at which the key was installed in
//! the account. This must match the account's admissibility check exactly
//! (`frame/yul/PqaaFrameAccount.yul`: `K = 4`, `n₀ = 0`).

use crate::eip712::{keccak256, Address, U256};

/// EIP-2718 type byte of a frame transaction.
pub const FRAME_TX_TYPE: u8 = 0x06;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub mode: u8,
    pub flags: u8,
    /// `None` = the sender (encoded as the empty string).
    pub target: Option<Address>,
    pub execution_gas: u64,
    pub state_gas: u64,
    pub value: U256,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureBytes {
    /// The entry signs the canonical hash (empty `msg`): only its committed length is hashed.
    Elided { length: usize },
    /// The entry carries an explicit 32-byte `msg`: its raw bytes are hashed.
    Raw(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameSignature {
    pub scheme: u8,
    pub signer: Vec<u8>,
    /// Empty, or exactly 32 bytes.
    pub msg: Vec<u8>,
    pub signature: SignatureBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub sender: Address,
    pub frames: Vec<Frame>,
    pub signatures: Vec<FrameSignature>,
    pub max_fee: U256,
    pub max_priority_fee_per_gas: U256,
    pub blob_versioned_hashes: Vec<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    /// `msg` is neither empty nor 32 bytes.
    BadMsgLength(usize),
    /// An empty-`msg` entry was given raw bytes, or an explicit-`msg` entry only a length.
    ElisionMismatch(usize),
    /// `nonce` is at or above the consensus bound `2^64 - 1` (EELS `NonceOverflowError`).
    NonceTooHigh,
    /// Strategy B version 1 accepts only `ARBITRARY` (scheme 0) signature entries.
    NotArbitrary(usize),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMsgLength(n) => write!(f, "signature msg must be empty or 32 bytes, got {n}"),
            Self::ElisionMismatch(i) => write!(
                f,
                "signature entry {i}: an empty msg takes a length, an explicit msg takes raw bytes"
            ),
            Self::NonceTooHigh => write!(f, "nonce must be below 2^64 - 1"),
            Self::NotArbitrary(i) => write!(
                f,
                "signature entry {i}: the fee-agnostic digest (v1) accepts only ARBITRARY entries"
            ),
        }
    }
}

impl std::error::Error for FrameError {}

// ---------------------------------------------------------------------------------------
// RLP (encoding only)
// ---------------------------------------------------------------------------------------

fn rlp_len_prefix(out: &mut Vec<u8>, len: usize, short: u8) {
    if len < 56 {
        out.push(short + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        out.push(short + 55 + (8 - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

fn rlp_bytes(out: &mut Vec<u8>, b: &[u8]) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        rlp_len_prefix(out, b.len(), 0x80);
        out.extend_from_slice(b);
    }
}

/// Minimal big-endian bytes of an unsigned integer given big-endian (zero → empty).
fn minimal(be: &[u8]) -> &[u8] {
    let skip = be.iter().take_while(|&&b| b == 0).count();
    &be[skip..]
}

fn rlp_uint(out: &mut Vec<u8>, be: &[u8]) {
    rlp_bytes(out, minimal(be));
}

fn rlp_list(out: &mut Vec<u8>, items: &[Vec<u8>]) {
    let len: usize = items.iter().map(Vec::len).sum();
    rlp_len_prefix(out, len, 0xc0);
    for i in items {
        out.extend_from_slice(i);
    }
}

fn enc(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut v = Vec::new();
    f(&mut v);
    v
}

impl FrameTx {
    /// `0x06 ‖ rlp(tx)` with every empty-`msg` signature replaced by its length.
    pub fn signing_payload(&self) -> Result<Vec<u8>, FrameError> {
        if self.nonce == u64::MAX {
            return Err(FrameError::NonceTooHigh);
        }
        let frames: Vec<Vec<u8>> = self
            .frames
            .iter()
            .map(|fr| {
                let limits = enc(|o| {
                    rlp_list(
                        o,
                        &[
                            enc(|o| rlp_uint(o, &fr.execution_gas.to_be_bytes())),
                            enc(|o| rlp_uint(o, &fr.state_gas.to_be_bytes())),
                        ],
                    )
                });
                enc(|o| {
                    rlp_list(
                        o,
                        &[
                            enc(|o| rlp_uint(o, &[fr.mode])),
                            enc(|o| rlp_uint(o, &[fr.flags])),
                            enc(|o| rlp_bytes(o, fr.target.as_ref().map_or(&[][..], |a| &a[..]))),
                            limits,
                            enc(|o| rlp_uint(o, &fr.value)),
                            enc(|o| rlp_bytes(o, &fr.data)),
                        ],
                    )
                })
            })
            .collect();
        let mut sigs = Vec::with_capacity(self.signatures.len());
        for (i, s) in self.signatures.iter().enumerate() {
            if !(s.msg.is_empty() || s.msg.len() == 32) {
                return Err(FrameError::BadMsgLength(s.msg.len()));
            }
            let sig_field = match (&s.signature, s.msg.is_empty()) {
                (SignatureBytes::Elided { length }, true) => {
                    enc(|o| rlp_uint(o, &(*length as u64).to_be_bytes()))
                }
                (SignatureBytes::Raw(b), false) => enc(|o| rlp_bytes(o, b)),
                _ => return Err(FrameError::ElisionMismatch(i)),
            };
            sigs.push(enc(|o| {
                rlp_list(
                    o,
                    &[
                        enc(|o| rlp_uint(o, &[s.scheme])),
                        enc(|o| rlp_bytes(o, &s.signer)),
                        enc(|o| rlp_bytes(o, &s.msg)),
                        sig_field,
                    ],
                )
            }));
        }
        let fees = enc(|o| {
            rlp_list(
                o,
                &[
                    enc(|o| rlp_uint(o, &self.max_fee)),
                    enc(|o| rlp_uint(o, &self.max_priority_fee_per_gas)),
                ],
            )
        });
        let blobs: Vec<Vec<u8>> =
            self.blob_versioned_hashes.iter().map(|h| enc(|o| rlp_bytes(o, h))).collect();
        let body = enc(|o| {
            rlp_list(
                o,
                &[
                    enc(|o| rlp_uint(o, &self.chain_id.to_be_bytes())),
                    enc(|o| rlp_uint(o, &self.nonce.to_be_bytes())),
                    enc(|o| rlp_bytes(o, &self.sender)),
                    enc(|o| rlp_list(o, &frames)),
                    enc(|o| rlp_list(o, &sigs)),
                    fees,
                    enc(|o| rlp_list(o, &blobs)),
                ],
            )
        });
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(FRAME_TX_TYPE);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// The canonical signature hash, `TXPARAM(0x08)`.
    pub fn sig_hash(&self) -> Result<[u8; 32], FrameError> {
        Ok(keccak256(&self.signing_payload()?))
    }

    /// Strategy B: the fee-agnostic digest `D` that `frame/yul/PqaaFrameAccountB.yul` verifies
    /// (frame/STRATEGY_B.md). One 32-byte word per item:
    ///
    /// `TAG, chainId, sender, nonce, F, F × [mode, flags, resolvedTarget, executionGas,
    ///  stateGas, value, keccak256(data)], S, S × [scheme, msg, signatureLength], B, B × hash`
    ///
    /// `maxFee` and `maxPriorityFeePerGas` are not in `D`; the account instead requires
    /// `maxFee ≤ cap`, where `cap` is its VERIFY frame's 32-byte data (committed in `D`).
    pub fn fee_agnostic_digest(&self) -> Result<[u8; 32], FrameError> {
        if self.nonce == u64::MAX {
            return Err(FrameError::NonceTooHigh);
        }
        let word_u64 = |v: u64| {
            let mut w = [0u8; 32];
            w[24..].copy_from_slice(&v.to_be_bytes());
            w
        };
        let word_addr = |a: &Address| {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(a);
            w
        };
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&FEE_AGNOSTIC_TAG);
        buf.extend_from_slice(&word_u64(self.chain_id));
        buf.extend_from_slice(&word_addr(&self.sender));
        buf.extend_from_slice(&word_u64(self.nonce));
        buf.extend_from_slice(&word_u64(self.frames.len() as u64));
        for fr in &self.frames {
            buf.extend_from_slice(&word_u64(fr.mode as u64));
            buf.extend_from_slice(&word_u64(fr.flags as u64));
            buf.extend_from_slice(&word_addr(fr.target.as_ref().unwrap_or(&self.sender)));
            buf.extend_from_slice(&word_u64(fr.execution_gas));
            buf.extend_from_slice(&word_u64(fr.state_gas));
            buf.extend_from_slice(&fr.value);
            buf.extend_from_slice(&keccak256(&fr.data));
        }
        buf.extend_from_slice(&word_u64(self.signatures.len() as u64));
        for (i, s) in self.signatures.iter().enumerate() {
            if s.scheme != 0 {
                return Err(FrameError::NotArbitrary(i));
            }
            let length = match (&s.signature, s.msg.len()) {
                (SignatureBytes::Elided { length }, 0) => *length,
                (SignatureBytes::Raw(b), 32) => b.len(),
                (_, 0 | 32) => return Err(FrameError::ElisionMismatch(i)),
                (_, n) => return Err(FrameError::BadMsgLength(n)),
            };
            buf.extend_from_slice(&[0u8; 32]);
            let mut msg = [0u8; 32];
            msg[..s.msg.len()].copy_from_slice(&s.msg); // empty msg reads as 0 (SIGPARAM)
            buf.extend_from_slice(&msg);
            buf.extend_from_slice(&word_u64(length as u64));
        }
        buf.extend_from_slice(&word_u64(self.blob_versioned_hashes.len() as u64));
        for h in &self.blob_versioned_hashes {
            buf.extend_from_slice(h);
        }
        Ok(keccak256(&buf))
    }

    /// The fee cap a strategy-B account reads: the data of the first VERIFY frame that targets
    /// the sender, if it is exactly 32 bytes.
    pub fn fee_cap(&self) -> Option<U256> {
        let f = self
            .frames
            .iter()
            .find(|f| f.mode == 1 && f.target.is_none_or(|t| t == self.sender))?;
        f.data.as_slice().try_into().ok()
    }
}

/// `keccak256("PQAA frame transaction, fee-agnostic digest, v1")`.
pub const FEE_AGNOSTIC_TAG: [u8; 32] = [
    0x85, 0x5c, 0x67, 0xc0, 0xf3, 0x3c, 0xd4, 0x62, 0xa3, 0x7e, 0x80, 0x76, 0x83, 0x27, 0x57, 0xfa,
    0x7a, 0xfe, 0xe7, 0x43, 0xa0, 0x27, 0xbd, 0xb6, 0x27, 0xac, 0x36, 0xfe, 0x6c, 0x21, 0xc1, 0xf4,
];

// ---------------------------------------------------------------------------------------
// JSON form (read by `pqaa frame-hash` and `pqaa frame-sign`)
// ---------------------------------------------------------------------------------------
//
// {"chainId": 1, "nonce": 2, "sender": "0x..20",
//  "frames": [{"mode": 1, "flags": 3, "target": null | "0x..20", "executionGas": 290000,
//              "stateGas": 0, "value": "0x0", "data": "0x"}],
//  "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": 4464}
//               | {"scheme": 1, "signer": "0x..", "msg": "0x..32", "signature": "0x.."}],
//  "maxFee": "0x..", "maxPriorityFeePerGas": "0x..", "blobVersionedHashes": []}
//
// Integers are JSON numbers (u64 fields) or decimal / 0x-hex strings (256-bit fields).

mod json {
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Frame {
        pub mode: u8,
        pub flags: u8,
        pub target: Option<String>,
        pub execution_gas: u64,
        pub state_gas: u64,
        pub value: String,
        pub data: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Signature {
        pub scheme: u8,
        pub signer: String,
        pub msg: String,
        pub signature_length: Option<usize>,
        pub signature: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct Tx {
        pub chain_id: u64,
        pub nonce: u64,
        pub sender: String,
        pub frames: Vec<Frame>,
        pub signatures: Vec<Signature>,
        pub max_fee: String,
        pub max_priority_fee_per_gas: String,
        #[serde(default)]
        pub blob_versioned_hashes: Vec<String>,
    }
}

fn hex_bytes(field: &str, s: &str) -> Result<Vec<u8>, String> {
    let h = s.strip_prefix("0x").ok_or_else(|| format!("{field}: must be 0x-prefixed hex"))?;
    hex::decode(h).map_err(|e| format!("{field}: {e}"))
}

fn hex_n<const N: usize>(field: &str, s: &str) -> Result<[u8; N], String> {
    let b = hex_bytes(field, s)?;
    let n = b.len();
    b.try_into().map_err(|_| format!("{field}: must be {N} bytes, got {n}"))
}

impl FrameTx {
    /// Parses the JSON form above. Unknown fields are rejected.
    pub fn from_json(s: &str) -> Result<Self, String> {
        let j: json::Tx = serde_json::from_str(s).map_err(|e| format!("frame tx JSON: {e}"))?;
        let u256 = |f: &str, v: &str| crate::eip712::parse_u256(v).map_err(|e| format!("{f}: {e}"));
        let frames = j
            .frames
            .iter()
            .enumerate()
            .map(|(i, f)| {
                Ok(Frame {
                    mode: f.mode,
                    flags: f.flags,
                    target: f
                        .target
                        .as_deref()
                        .map(|t| hex_n::<20>(&format!("frames[{i}].target"), t))
                        .transpose()?,
                    execution_gas: f.execution_gas,
                    state_gas: f.state_gas,
                    value: u256(&format!("frames[{i}].value"), &f.value)?,
                    data: hex_bytes(&format!("frames[{i}].data"), &f.data)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let signatures = j
            .signatures
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let msg = hex_bytes(&format!("signatures[{i}].msg"), &s.msg)?;
                let signature = match (s.signature_length, &s.signature) {
                    (Some(length), None) => SignatureBytes::Elided { length },
                    (None, Some(b)) => {
                        SignatureBytes::Raw(hex_bytes(&format!("signatures[{i}].signature"), b)?)
                    }
                    _ => {
                        return Err(format!(
                            "signatures[{i}]: give exactly one of signatureLength and signature"
                        ))
                    }
                };
                Ok(FrameSignature {
                    scheme: s.scheme,
                    signer: hex_bytes(&format!("signatures[{i}].signer"), &s.signer)?,
                    msg,
                    signature,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(FrameTx {
            chain_id: j.chain_id,
            nonce: j.nonce,
            sender: hex_n::<20>("sender", &j.sender)?,
            frames,
            signatures,
            max_fee: u256("maxFee", &j.max_fee)?,
            max_priority_fee_per_gas: u256("maxPriorityFeePerGas", &j.max_priority_fee_per_gas)?,
            blob_versioned_hashes: j
                .blob_versioned_hashes
                .iter()
                .enumerate()
                .map(|(i, h)| hex_n::<32>(&format!("blobVersionedHashes[{i}]"), h))
                .collect::<Result<Vec<_>, String>>()?,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Leaf window
// ---------------------------------------------------------------------------------------

/// Nonce binding of a frame-transaction key: `K` leaves per nonce from nonce `n0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FrameParams {
    pub keys_per_nonce: u32,
    pub start_nonce: u64,
}

impl FrameParams {
    /// Leaves `[lo, hi)` for `nonce`, or `None` if `nonce < n0`, `K = 0`, or the window does
    /// not fit in a tree of `capacity` leaves. All arithmetic is checked (u128), so no
    /// overflow can wrap a window into range.
    pub fn window(&self, nonce: u64, capacity: u32) -> Option<(u32, u32)> {
        if self.keys_per_nonce == 0 || nonce < self.start_nonce {
            return None;
        }
        let k = self.keys_per_nonce as u128;
        let lo = k * (nonce - self.start_nonce) as u128;
        let hi = lo + k;
        if hi > capacity as u128 {
            return None;
        }
        Some((lo as u32, hi as u32))
    }

    /// The nonce whose window contains `leaf`, `n0 + ⌊leaf / K⌋`.
    pub fn nonce_of(&self, leaf: u32) -> u64 {
        self.start_nonce + (leaf / self.keys_per_nonce.max(1)) as u64
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn fee_agnostic_tag() {
        assert_eq!(
            super::FEE_AGNOSTIC_TAG,
            crate::eip712::keccak256(b"PQAA frame transaction, fee-agnostic digest, v1")
        );
    }

    use super::*;

    fn rlp(b: &[u8]) -> Vec<u8> {
        enc(|o| rlp_bytes(o, b))
    }

    #[test]
    fn rlp_basics() {
        // Ethereum wiki RLP examples.
        assert_eq!(rlp(b"dog"), [0x83, b'd', b'o', b'g']);
        assert_eq!(rlp(b""), [0x80]);
        assert_eq!(rlp(&[0x0f]), [0x0f]);
        assert_eq!(rlp(&[0x04, 0x00]), [0x82, 0x04, 0x00]);
        assert_eq!(enc(|o| rlp_uint(o, &0u64.to_be_bytes())), [0x80]);
        assert_eq!(enc(|o| rlp_uint(o, &1024u64.to_be_bytes())), [0x82, 0x04, 0x00]);
        let cat_dog = enc(|o| rlp_list(o, &[rlp(b"cat"), rlp(b"dog")]));
        assert_eq!(cat_dog, [0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']);
        assert_eq!(enc(|o| rlp_list(o, &[])), [0xc0]);
        let long = vec![b'a'; 56];
        let e = rlp(&long);
        assert_eq!(&e[..2], &[0xb8, 56]);
        let big = vec![0u8; 1024];
        assert_eq!(&rlp(&big)[..3], &[0xb9, 0x04, 0x00]);
    }

    #[test]
    fn window_bounds() {
        let p = FrameParams { keys_per_nonce: 4, start_nonce: 0 };
        assert_eq!(p.window(0, 32), Some((0, 4)));
        assert_eq!(p.window(2, 32), Some((8, 12)));
        assert_eq!(p.window(7, 32), Some((28, 32)));
        assert_eq!(p.window(8, 32), None); // tree exhausted
        assert_eq!(p.window(u64::MAX, 1 << 25), None); // no overflow into range
        let p = FrameParams { keys_per_nonce: 4, start_nonce: 10 };
        assert_eq!(p.window(9, 32), None); // before the tree was installed
        assert_eq!(p.window(10, 32), Some((0, 4)));
        assert_eq!(p.nonce_of(5), 11);
        assert_eq!(FrameParams { keys_per_nonce: 0, start_nonce: 0 }.window(0, 32), None);
    }

    #[test]
    fn elision_must_match_msg() {
        let mut tx = FrameTx {
            chain_id: 1,
            nonce: 0,
            sender: [0; 20],
            frames: vec![],
            signatures: vec![FrameSignature {
                scheme: 0,
                signer: vec![],
                msg: vec![],
                signature: SignatureBytes::Raw(vec![1]),
            }],
            max_fee: [0; 32],
            max_priority_fee_per_gas: [0; 32],
            blob_versioned_hashes: vec![],
        };
        assert_eq!(tx.sig_hash(), Err(FrameError::ElisionMismatch(0)));
        tx.signatures[0].msg = vec![0; 31];
        assert_eq!(tx.sig_hash(), Err(FrameError::BadMsgLength(31)));
        tx.signatures[0].msg = vec![];
        tx.signatures[0].signature = SignatureBytes::Elided { length: 2352 };
        tx.nonce = u64::MAX;
        assert_eq!(tx.sig_hash(), Err(FrameError::NonceTooHigh));
    }
}
