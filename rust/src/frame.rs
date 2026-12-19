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
use crate::lms::{LmsType, OtsType};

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
    /// Entry `i` has an explicit all-zero `msg`, which EELS refuses (`validate_signature`).
    ZeroMsg(usize),
    /// An empty-`msg` entry was given raw bytes, or an explicit-`msg` entry only a length.
    ElisionMismatch(usize),
    /// `nonce` is at or above the consensus bound `2^64 - 1` (EELS `NonceOverflowError`).
    NonceTooHigh,
    /// Entry `i` has a scheme the protocol does not define (EELS: 0, 1 and 2).
    UnknownScheme(usize),
    /// Entry `i`'s signer is wrong for its scheme: empty for `ARBITRARY`, empty or 20 bytes for
    /// a protocol-validated scheme (EELS `validate_signature`).
    BadSigner(usize),
    /// Entry `i` is protocol-validated but its length is not the scheme's (65 or 128 bytes).
    BadSignatureLength(usize),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMsgLength(n) => write!(f, "signature msg must be empty or 32 bytes, got {n}"),
            Self::ZeroMsg(i) => {
                write!(f, "signature entry {i}: an explicit msg cannot be all zeros")
            }
            Self::ElisionMismatch(i) => write!(
                f,
                "signature entry {i}: an empty msg takes a length, an explicit msg takes raw bytes"
            ),
            Self::NonceTooHigh => write!(f, "nonce must be below 2^64 - 1"),
            Self::UnknownScheme(i) => write!(f, "signature entry {i}: unknown scheme"),
            Self::BadSigner(i) => write!(
                f,
                "signature entry {i}: signer must be empty (ARBITRARY) or empty or 20 bytes"
            ),
            Self::BadSignatureLength(i) => write!(
                f,
                "signature entry {i}: secp256k1 signatures are 65 bytes, P256 signatures 128"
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

    /// The fee cap of a recovery transaction: frame 0's data is `RECOVERY_TAG || cap`.
    pub fn recovery_cap(&self) -> Option<U256> {
        let d = &self.frames.first()?.data;
        if d.len() != 64 || d[..32] != RECOVERY_TAG {
            return None;
        }
        d[32..].try_into().ok()
    }

    /// Strategy B: the fee-agnostic digest `D` that `frame/yul/PqaaFrameAccountB.yul` verifies
    /// (frame/STRATEGY_B.md). One 32-byte word per item:
    ///
    /// `TAG, chainId, sender, nonce, F, F × [mode, flags, resolvedTarget, executionGas,
    ///  stateGas, value, keccak256(data)], S, S × [scheme, resolvedSigner, msg, signatureLength],
    ///  B, B × hash`
    ///
    /// Version 2. An `ARBITRARY` entry contributes resolved signer 0 and its length; a
    /// protocol-validated one (secp256k1, P256) its resolved signer (`signer`, or the sender if
    /// empty) and length 0. Those are the words `SIGPARAM` can read for each scheme.
    ///
    /// `maxFee` and `maxPriorityFeePerGas` are not in `D`; the account instead requires
    /// `maxFee ≤ cap`, where `cap` is its VERIFY frame's 32-byte data (committed in `D`).
    pub fn fee_agnostic_digest(&self) -> Result<[u8; 32], FrameError> {
        if self.nonce == u64::MAX {
            return Err(FrameError::NonceTooHigh);
        }
        let mut nonce = [0u8; 32];
        nonce[24..].copy_from_slice(&self.nonce.to_be_bytes());
        self.digest_with(&FEE_AGNOSTIC_TAG, &nonce)
    }

    /// The recovery digest `Drec` that `PqaaFrameAccountR` and `PqaaFrameAccountRB` verify on
    /// their recovery path (G5 option 3, docs/phase8-g5-option3-design.md): `D` with tag
    /// [`RECOVERY_DIGEST_TAG`] and, in place of the nonce, `retiring`, the account's slot 0 (the
    /// operational key the rotation retires). The nonce and the fees are not in it, so the
    /// same signature serves at any nonce and fee until a rotation changes slot 0; the fee
    /// bound is the cap in frame 0's data (`RECOVERY_TAG || cap`), which `Drec` commits.
    pub fn recovery_digest(&self, retiring: &[u8; 32]) -> Result<[u8; 32], FrameError> {
        self.digest_with(&RECOVERY_DIGEST_TAG, retiring)
    }

    /// `D`'s words, with `tag` first and `word4` as the fourth word.
    fn digest_with(&self, tag: &[u8; 32], word4: &[u8; 32]) -> Result<[u8; 32], FrameError> {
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
        buf.extend_from_slice(tag);
        buf.extend_from_slice(&word_u64(self.chain_id));
        buf.extend_from_slice(&word_addr(&self.sender));
        buf.extend_from_slice(word4);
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
            let length = match (&s.signature, s.msg.len()) {
                (SignatureBytes::Elided { length }, 0) => *length,
                (SignatureBytes::Raw(b), 32) => b.len(),
                (_, 0 | 32) => return Err(FrameError::ElisionMismatch(i)),
                (_, n) => return Err(FrameError::BadMsgLength(n)),
            };
            if s.msg.len() == 32 && s.msg.iter().all(|&b| b == 0) {
                return Err(FrameError::ZeroMsg(i));
            }
            let (resolved, committed_length) = match s.scheme {
                0 if s.signer.is_empty() => ([0u8; 32], length),
                0 => return Err(FrameError::BadSigner(i)),
                1 | 2 => {
                    if length != if s.scheme == 1 { 65 } else { 128 } {
                        return Err(FrameError::BadSignatureLength(i));
                    }
                    let signer: Address = match s.signer.len() {
                        0 => self.sender,
                        20 => s.signer[..].try_into().expect("20 bytes"),
                        _ => return Err(FrameError::BadSigner(i)),
                    };
                    (word_addr(&signer), 0)
                }
                _ => return Err(FrameError::UnknownScheme(i)),
            };
            buf.extend_from_slice(&word_u64(s.scheme as u64));
            buf.extend_from_slice(&resolved);
            let mut msg = [0u8; 32];
            msg[..s.msg.len()].copy_from_slice(&s.msg); // empty msg reads as 0 (SIGPARAM)
            buf.extend_from_slice(&msg);
            buf.extend_from_slice(&word_u64(committed_length as u64));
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

/// `keccak256("PQAA frame transaction, fee-agnostic digest, v2")`.
pub const FEE_AGNOSTIC_TAG: [u8; 32] = [
    0x95, 0xca, 0xa9, 0x38, 0x1f, 0x0b, 0xc1, 0x28, 0xf5, 0x71, 0xb1, 0x4e, 0xa4, 0x95, 0x0d, 0xd3,
    0x43, 0x7e, 0x96, 0x49, 0xe2, 0xb8, 0x99, 0x0b, 0x0b, 0x50, 0xb7, 0xfd, 0x91, 0x29, 0x4d, 0x12,
];

/// `keccak256("PQAA frame transaction, recovery digest, v1")`: the tag of `Drec`.
pub const RECOVERY_DIGEST_TAG: [u8; 32] = [
    0x6d, 0xfd, 0x76, 0x5b, 0x92, 0x58, 0x05, 0xb8, 0x78, 0xd1, 0x3e, 0x1d, 0x90, 0x6f, 0xea, 0x08,
    0x90, 0x6e, 0xb2, 0x8a, 0x4f, 0x45, 0x40, 0xb5, 0x97, 0x61, 0x18, 0x2b, 0x8c, 0x65, 0x5c, 0x07,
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
// Rotation (PqaaFrameAccountR, frame/ROTATION.md)
// ---------------------------------------------------------------------------------------

/// `keccak256("PQAA frame account: recovery approval, v1")`: the first word of the data of a
/// VERIFY frame that asks `PqaaFrameAccountR` or `PqaaFrameAccountRB` for its recovery path.
/// The data is `RECOVERY_TAG || cap` (64 bytes, G5 option 3); the account requires
/// `maxFee <= cap` and verifies [`FrameTx::recovery_digest`]. The 32-byte form of before is
/// refused.
pub const RECOVERY_TAG: [u8; 32] = [
    0xfd, 0x63, 0x97, 0xc7, 0x3c, 0xdc, 0x4a, 0xb6, 0x02, 0x92, 0x2d, 0xa2, 0x3a, 0x7c, 0xca, 0x58,
    0xc8, 0xa7, 0x54, 0xa8, 0x94, 0x3f, 0x31, 0x27, 0x1c, 0x8d, 0xa7, 0x56, 0xa3, 0x54, 0xab, 0x98,
];

/// `bytes4(keccak256("rotate(bytes32,bytes32)"))`.
pub const ROTATE_SELECTOR: [u8; 4] = [0xed, 0x29, 0x6e, 0x9c];

/// The data of the SENDER frame that installs `pk` as the operational tree:
/// `rotate(u32 lmsType || u32 otsType || I || 0^8, T1)`.
pub fn rotate_data(pk: &crate::lms::LmsPublicKey) -> Vec<u8> {
    let mut d = ROTATE_SELECTOR.to_vec();
    d.extend_from_slice(&pk.lms.code().to_be_bytes());
    d.extend_from_slice(&pk.ots.code().to_be_bytes());
    d.extend_from_slice(&pk.id);
    d.extend_from_slice(&[0; 8]);
    d.extend_from_slice(&pk.root);
    d
}

/// `keccak256("Rotated(uint256,uint256,bytes32,bytes32)")`: topic 0 of the event `rotate` emits
/// in `PqaaFrameAccountR` and `RB`. Topics 1 and 2 are `n0` and `recoveryFloor`; the data is the
/// installed key's word (`lmsType ‖ otsType ‖ I ‖ 0⁸`) and its root.
pub fn rotated_topic() -> [u8; 32] {
    keccak256(b"Rotated(uint256,uint256,bytes32,bytes32)")
}

fn json_hex(v: &serde_json::Value, field: &str) -> Result<Vec<u8>, String> {
    let s = v
        .get(field)
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("a log has no {field:?} hex string"))?;
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(h).map_err(|e| format!("a log's {field:?} is not hex: {e}"))
}

/// Review finding R3 (`docs/phase8-r3-design.md`, option A): the `n0` of the rotation that
/// installed `pk` on `account`, read from its `Rotated` log. `v` is one log (`address`, `topics`,
/// `data`) or a transaction receipt with a `logs` array, as `eth_getTransactionReceipt` returns
/// them. Exactly one `Rotated` log must name `pk`'s word and root, and it must come from
/// `account`. The account refuses to install a current or retired `I` (G5-R), so at most one
/// such log exists per account; the log must come from a final block, which the signer cannot
/// see.
pub fn rotated_n0(
    v: &serde_json::Value,
    account: &Address,
    pk: &crate::lms::LmsPublicKey,
) -> Result<RotatedLog, String> {
    let logs: Vec<&serde_json::Value> = if let Some(logs) = v.get("logs") {
        if let Some(st) = v.get("status").and_then(|x| x.as_str()) {
            if matches!(st, "0x0" | "0x00" | "0") {
                return Err("the receipt's status is 0: the rotation failed".into());
            }
        }
        logs.as_array().ok_or("the receipt's \"logs\" is not an array")?.iter().collect()
    } else if v.get("topics").is_some() {
        vec![v]
    } else {
        return Err("not a log (address, topics, data) or a receipt with \"logs\"".into());
    };
    let word = &rotate_data(pk)[4..36];
    let topic = rotated_topic();
    let (mut here, mut elsewhere) = (Vec::new(), Vec::new());
    for log in logs {
        let topics = log
            .get("topics")
            .and_then(|t| t.as_array())
            .ok_or("a log has no \"topics\" array")?
            .iter()
            .map(|t| {
                let s = t.as_str().ok_or("a topic is not a string")?;
                let b = hex::decode(s.trim_start_matches("0x"))
                    .map_err(|e| format!("a topic is not hex: {e}"))?;
                <[u8; 32]>::try_from(b.as_slice())
                    .map_err(|_| "a topic is not 32 bytes".to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        if topics.first() != Some(&topic) {
            continue;
        }
        let data = json_hex(log, "data")?;
        if topics.len() != 3 || data.len() != 64 {
            return Err("a Rotated log does not have 3 topics and 64 bytes of data".into());
        }
        if data[..32] != *word || data[32..] != pk.root {
            continue;
        }
        if log.get("removed").and_then(|x| x.as_bool()) == Some(true) {
            return Err("the Rotated log for this key is marked removed (reorganised out)".into());
        }
        let addr = json_hex(log, "address")?;
        if addr.len() != 20 {
            return Err("a log's address is not 20 bytes".into());
        }
        if addr == account {
            here.push((topics[1], log));
        } else {
            elsewhere.push(addr);
        }
    }
    match here.as_slice() {
        [(n0, log)] => {
            if n0[..24].iter().any(|&b| b != 0) {
                return Err("the Rotated log's n0 does not fit in 64 bits".into());
            }
            Ok(RotatedLog {
                n0: u64::from_be_bytes(n0[24..].try_into().unwrap()),
                block: Block::from_json(log, "blockNumber", "blockHash"),
            })
        }
        [] if !elsewhere.is_empty() => Err(format!(
            "the Rotated log for this key is from 0x{}, not the transaction's sender 0x{}",
            hex::encode(&elsewhere[0]),
            hex::encode(account)
        )),
        [] => Err("no Rotated log names this key (its word and root)".into()),
        _ => Err("more than one Rotated log names this key on this account".into()),
    }
}

/// A block's number and hash, as an RPC node names them in a log or a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub number: u64,
    pub hash: [u8; 32],
}

impl Block {
    fn from_json(v: &serde_json::Value, number: &str, hash: &str) -> Result<Self, String> {
        let n = v.get(number).and_then(|x| x.as_str()).and_then(|s| s.strip_prefix("0x"));
        let number = n
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| format!("no {number:?} (a 0x-hex string)"))?;
        let hash =
            json_hex(v, hash)?.try_into().map_err(|_| format!("{hash:?} is not 32 bytes"))?;
        Ok(Self { number, hash })
    }
}

/// The `Rotated` log that installed a key: the account's `n0`, and the block the log names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedLog {
    pub n0: u64,
    block: Result<Block, String>,
}

impl RotatedLog {
    /// `Ok` if the log is in the canonical chain at a final height (review finding R14): `block`
    /// is the block the chain now has at the log's height (`eth_getBlockByNumber`), fetched once
    /// `finalized`, the number of a finalized block, had reached that height. The number alone
    /// is not enough: a block that a reorg removed has the same number as the one in its place.
    pub fn check_final(&self, block: &serde_json::Value, finalized: u64) -> Result<(), String> {
        let log = self.block.as_ref().map_err(|e| format!("the Rotated log has {e}"))?;
        let chain = Block::from_json(block, "number", "hash")
            .map_err(|e| format!("--rotation-block has {e}"))?;
        if chain.number != log.number {
            return Err(format!(
                "--rotation-block is block {}, but the Rotated log is from block {}",
                chain.number, log.number
            ));
        }
        if chain.hash != log.hash {
            return Err(format!(
                "the Rotated log is from block 0x{}, but the chain's block {} is 0x{}: the log's \
                 block was reorganised out",
                hex::encode(log.hash),
                log.number,
                hex::encode(chain.hash)
            ));
        }
        if log.number > finalized {
            return Err(format!(
                "the Rotated log's block {} is not final: the finalized block is {finalized}",
                log.number
            ));
        }
        Ok(())
    }
}

/// `rotate_exec_min()` of `PqaaFrameAccountR` and `RB`: the rotate frame's minimum execution
/// gas limit (G5-R; assumption A-GAS). `tests/data/phase8_r1_rotations.json` (from EELS) ties it
/// to the accounts' bytecode.
pub const ROTATE_EXEC_MIN: u64 = 58_000;
/// EIP-8037 state gas for one new storage slot (64 bytes x 1,530), as the accounts use it.
pub const STATE_GAS_PER_SLOT: u64 = 97_920;
const APPROVE_PAYMENT: u8 = 1;
const APPROVE_EXECUTION: u8 = 2;
const ATOMIC_BATCH: u8 = 4;
/// The protocol's static rules a rotation can break (review finding R16): EELS `52ca492`
/// `validate_frame_transaction` and `GasCosts`. `tests/data/phase8_r1_rotations.json` (from
/// EELS) ties the gas cap to the gas unit, and each other rule to a rejected transaction.
const TX_MAX_GAS_LIMIT: u128 = 16_777_216;
const BLOB_COUNT_LIMIT: usize = 6;
const VERSIONED_HASH_VERSION_KZG: u8 = 1;
const EXPIRY_VERIFIER: Address = [
    0x81, 0x41, 0x3f, 0x0c, 0xf1, 0x2e, 0x9b, 0x6a, 0x49, 0xb1, 0xd0, 0x43, 0x9e, 0x08, 0x1c, 0x57,
    0x7d, 0x57, 0xff, 0xff,
];

/// What a recovery signer knows of the account a rotation is for (review finding R1,
/// `docs/phase8-r1-design.md`): its slot 0 (`--retiring-key`), its recovery floor (slot 5,
/// `--recovery-floor`) and the recovery key's own `I` (slot 3's).
#[derive(Clone, Copy, Debug)]
pub struct RotationContext {
    pub retiring_key: [u8; 32],
    pub recovery_floor: u32,
    pub recovery_id: [u8; 16],
}

/// `Ok` if `w` has the layout of an account's key slot that the account can verify:
/// `u32 lmsType` 5..9 (H5..H25) `|| u32 otsType` 1..4 (W1..W8) `|| I || 0^8`, as
/// `check_new_key` in `PqaaFrameAccountR.yul` requires of a new key.
pub fn check_key_word(w: &[u8; 32]) -> Result<(), String> {
    let lms = u32::from_be_bytes(w[0..4].try_into().unwrap());
    let ots = u32::from_be_bytes(w[4..8].try_into().unwrap());
    if !(5..=9).contains(&lms) {
        return Err(format!("lmsType {lms} is not 5..9 (H5..H25)"));
    }
    if !(1..=4).contains(&ots) {
        return Err(format!("otsType {ots} is not 1..4 (W1..W8)"));
    }
    if w[24..] != [0; 8] {
        return Err("the low 8 bytes are not zero".into());
    }
    Ok(())
}

impl FrameTx {
    /// The gas that the per-transaction cap bounds (EIP-7825; EELS `52ca492`
    /// `calculate_frame_transaction_intrinsic_cost` and `validate_frame_transaction`): the
    /// larger of the intrinsic cost plus the frames' execution gas, and the calldata floor.
    /// For a transaction whose frames carry no value (a value transfer costs more).
    fn capped_gas(&self) -> u128 {
        let tokens = |b: &[u8]| b.iter().map(|&x| if x == 0 { 1 } else { 4 }).sum::<u128>();
        let (mut std, mut bytes, mut gas) = (0u128, 0u128, 12_000u128);
        for f in &self.frames {
            std += tokens(&f.data);
            bytes += f.data.len() as u128;
            gas += 475;
        }
        for s in &self.signatures {
            gas += match s.scheme {
                1 => 2_800,
                2 => 6_700,
                _ => 100,
            };
            let length = match &s.signature {
                SignatureBytes::Elided { length } => {
                    std += 4 * *length as u128; // priced as if no byte is zero
                    *length
                }
                SignatureBytes::Raw(b) => {
                    std += tokens(b);
                    b.len()
                }
            };
            std += tokens(&s.signer) + tokens(&s.msg);
            bytes += (s.signer.len() + s.msg.len() + length) as u128;
        }
        let execution: u128 = self.frames.iter().map(|f| f.execution_gas as u128).sum();
        (gas + 4 * std + execution).max(gas + 16 * 4 * bytes)
    }

    /// The execution gas frame 0 of this rotation uses in `PqaaFrameAccountR`'s recovery VERIFY
    /// (review finding R20), for a signature by `leaf` of an `lms`/`ots` key that costs the
    /// verifier `chain_hashes` chain hashes. `PqaaFrameAccountRB` uses 12 less.
    ///
    /// Exact for the bytecode in `frame/out` under EELS `52ca492`'s gas schedule (assumption
    /// A-GAS), for a transaction that [`FrameTx::check_rotation`] accepts. The constants are
    /// fitted to EELS runs; `tests/data/phase8_r20_gas.json` ties them to it.
    pub fn recovery_verify_gas(
        &self,
        lms: LmsType,
        ots: OtsType,
        leaf: u32,
        chain_hashes: u32,
    ) -> u64 {
        let words = |bytes: u64| bytes.div_ceil(32);
        let (h, p) = (lms.height() as u64, ots.p() as u64);
        // Everything that depends only on the LM-OTS type: the checks, its p chains' overhead
        // and the checksum.
        let fixed = match ots {
            OtsType::W1 => 70_976,
            OtsType::W2 => 44_848,
            OtsType::W4 => 31_722,
            OtsType::W8 => 25_080,
        };
        // Drec's words, after the signature in memory, then the longest frame's data.
        let (nf, ns) = (self.frames.len() as u64, self.signatures.len() as u64);
        let nb = self.blob_versioned_hashes.len() as u64;
        let sponsor_data = if nf == 3 { self.frames[1].data.len() as u64 } else { 0 };
        let drec = 398 * nf.saturating_sub(2)
            + 9 * words(sponsor_data)
            + 255 * ns.saturating_sub(1)
            + 91 * nb;
        let scratch = 224 + 32 * (p + h);
        let lms_end = scratch + 86 + 32 * p;
        let drec_end = scratch + 160 + 32 * (7 * nf + 4 * ns + 2 + nb) + sponsor_data.max(68);
        let m = words(lms_end.max(drec_end));
        let memory = 3 * m + m * m / 512;
        fixed + 459 * h + 15 * leaf.count_ones() as u64 + 267 * chain_hashes as u64 + drec + memory
    }

    /// `Ok` if frame 0 has the execution gas its VERIFY needs ([`FrameTx::recovery_verify_gas`];
    /// review finding R20). `Drec` commits to that gas, so with too little the leaf would be lost.
    pub fn check_recovery_verify_gas(
        &self,
        lms: LmsType,
        ots: OtsType,
        leaf: u32,
        chain_hashes: u32,
    ) -> Result<(), String> {
        let has = self.frames.first().ok_or("no frames")?.execution_gas;
        let need = self.recovery_verify_gas(lms, ots, leaf, chain_hashes);
        if has >= need {
            return Ok(());
        }
        let all_ones = lms.leaves() - 1;
        let enough = self.recovery_verify_gas(lms, ots, all_ones, ots.max_verifier_chain_hashes());
        Err(format!(
            "frame 0's execution gas {has} is below the {need} its VERIFY needs at leaf {leaf}. \
             The need changes with every edit of the transaction; {enough} is enough for any \
             signature by this key on a rotation of this shape"
        ))
    }

    /// `Ok` if `PqaaFrameAccountR` and `RB` would accept this transaction from their recovery
    /// key, as far as the signer can see (review finding R1, `docs/phase8-r1-design.md`). A
    /// recovery signer refuses anything else rather than spend a leaf on it.
    ///
    /// The shape: frame 0 a VERIFY frame on the sender whose data is `RECOVERY_TAG || cap`, with
    /// `maxFee <= cap`; optionally frame 1 a VERIFY frame on another account (a sponsor paying
    /// for the rotation); as the last frame a SENDER frame on the sender calling `rotate` (68
    /// bytes) with no value; and no ARBITRARY signature entry after entry 0, since `Drec` does
    /// not commit such an entry's bytes (S1b).
    ///
    /// The account's G5-R checks: the new key has the layout `check_new_key` requires, a
    /// non-zero root, and an `I` other than the retiring key's and the recovery key's; the
    /// rotate frame has at least [`ROTATE_EXEC_MIN`] execution gas and at least
    /// [`STATE_GAS_PER_SLOT`] x (2 + [F = 0]) state gas. The account needs one slot less when its
    /// slot 2 (n0) is non-zero, which the signer cannot see; unused state gas is refunded.
    ///
    /// The protocol's approval rules (EIP-8141, EELS `attempt_approval`): frame 0 approves
    /// execution, and payment is approved once: by frame 0 (flags 3) with no sponsor, or by the
    /// sponsor (frame 0's flags 2, the sponsor's include `APPROVE_PAYMENT`). No `ATOMIC_BATCH`.
    ///
    /// The protocol's static rules, which reject a transaction before execution (review finding
    /// R16): the sponsor does not approve execution, no frame carries value, the blob hashes are at most 6 and of
    /// version 1, the frames' gas fits in 64 bits, and the transaction is within the gas cap.
    /// `Drec` commits to all of these, so the leaf would be lost. Not checked: the nonce and
    /// fee bounds, which `Drec` leaves out, and a sponsor's signature. Frame 0's gas is checked
    /// apart, once the leaf is known: [`FrameTx::check_recovery_verify_gas`] (R20).
    ///
    /// Stricter than the account (review finding R19): the accounts accept the protocol's expiry
    /// verifier in the sponsor's place, with no flags. The signer refuses it there. The public
    /// mempool takes an expiry only at the front, where the accounts refuse a rotation, it
    /// leaves no room for a sponsor, and at the deadline the leaf is lost.
    ///
    /// `--retiring-key` must have the key layout too (R5): `Drec` names slot 0.
    ///
    /// Not seen, so not checked: the account's retired trees, whether the retiring key is the
    /// account's slot 0, the sponsor's code and balance, the account's balance, and an
    /// EIP-7702-delegated account (review finding R4).
    pub fn check_rotation(&self, ctx: &RotationContext) -> Result<(), String> {
        check_key_word(&ctx.retiring_key).map_err(|e| format!("--retiring-key: {e}"))?;
        let on_sender = |f: &Frame| f.target.is_none_or(|t| t == self.sender);
        let first = self.frames.first().ok_or("no frames")?;
        if !(first.mode == 1 && on_sender(first)) {
            return Err("frame 0 is not a VERIFY frame on the sender".into());
        }
        let cap = self.recovery_cap().ok_or(
            "frame 0's data is not RECOVERY_TAG || cap (64 bytes; the 32-byte recovery frame \
             is no longer accepted)",
        )?;
        if self.max_fee > cap {
            return Err("maxFee is above the cap in frame 0's data".into());
        }
        if self.signatures.iter().skip(1).any(|s| s.scheme == 0) {
            return Err(
                "an ARBITRARY signature entry after entry 0 (Drec does not commit its bytes)"
                    .into(),
            );
        }
        match self.frames.len() {
            2 => {}
            3 => {
                let s = &self.frames[1];
                if s.target == Some(EXPIRY_VERIFIER) {
                    return Err("the frame between the recovery VERIFY and rotate is the expiry \
                         verifier: a rotation with a deadline is not supported (it cannot use \
                         the public mempool, and its leaf is lost at the deadline)"
                        .into());
                }
                if s.mode != 1 || on_sender(s) {
                    return Err(
                        "the frame between the recovery VERIFY and rotate must be a sponsor's \
                         VERIFY frame on another account"
                            .into(),
                    );
                }
            }
            1 => return Err("the recovery VERIFY frame is the last frame".into()),
            _ => {
                return Err(
                    "a rotation has the recovery VERIFY, at most one sponsor VERIFY, and rotate \
                     as the last frame"
                        .into(),
                )
            }
        }
        let last = self.frames.last().expect("at least 2 frames");
        if last.mode != 2 || !on_sender(last) {
            return Err("the last frame is not a SENDER frame on the sender".into());
        }
        if last.data.len() != 68 || last.data[..4] != ROTATE_SELECTOR {
            return Err("the last frame is not rotate(bytes32,bytes32)".into());
        }
        if last.value != [0; 32] {
            return Err("the rotate frame carries value".into());
        }

        // Approval (EELS attempt_approval): frame 0 approves execution, and payment once.
        let first = &self.frames[0];
        if self.frames.len() == 2 && first.flags != APPROVE_EXECUTION | APPROVE_PAYMENT {
            return Err(format!(
                "frame 0's flags are {}: with no sponsor they must be 3 (approve execution and \
                 payment)",
                first.flags
            ));
        }
        if self.frames.len() == 3 {
            if first.flags != APPROVE_EXECUTION {
                return Err(format!(
                    "frame 0's flags are {}: with a sponsor they must be 2 (approve execution; \
                     the sponsor approves payment)",
                    first.flags
                ));
            }
            let s = &self.frames[1];
            if s.flags & APPROVE_PAYMENT == 0 || s.flags & ATOMIC_BATCH != 0 {
                return Err(format!(
                    "the sponsor frame's flags are {}: they must allow approving payment, \
                     without ATOMIC_BATCH",
                    s.flags
                ));
            }
        }
        if last.flags & ATOMIC_BATCH != 0 {
            return Err("the rotate frame has ATOMIC_BATCH".into());
        }

        // The protocol's static rules (R16). The rotate frame's value is checked above.
        if let Some(s) = self.frames[1..self.frames.len() - 1].first() {
            if s.flags & APPROVE_EXECUTION != 0 {
                return Err(format!(
                    "the sponsor frame's flags are {}: only a frame on the sender may approve \
                     execution",
                    s.flags
                ));
            }
        }
        if self.frames.iter().any(|f| f.value != [0; 32]) {
            return Err("a VERIFY frame carries value".into());
        }
        if self.blob_versioned_hashes.len() > BLOB_COUNT_LIMIT {
            return Err(format!("more than {BLOB_COUNT_LIMIT} blob hashes"));
        }
        if self.blob_versioned_hashes.iter().any(|h| h[0] != VERSIONED_HASH_VERSION_KZG) {
            return Err("a blob hash's version is not 1".into());
        }
        let total = |f: &Frame| f.execution_gas as u128 + f.state_gas as u128;
        if self.frames.iter().map(total).sum::<u128>() > u64::MAX as u128 {
            return Err("the frames' gas does not fit in 64 bits".into());
        }
        let gas = self.capped_gas();
        if gas > TX_MAX_GAS_LIMIT {
            return Err(format!(
                "the transaction's execution gas {gas} is above the protocol's cap \
                 {TX_MAX_GAS_LIMIT}"
            ));
        }

        // The new key (check_new_key).
        let key: [u8; 32] = last.data[4..36].try_into().unwrap();
        let root = &last.data[36..68];
        check_key_word(&key).map_err(|e| format!("the new key: {e}"))?;
        if root == [0; 32] {
            return Err("the new key's root is zero".into());
        }
        if key[8..24] == ctx.retiring_key[8..24] {
            return Err("the new key's I is the retiring key's: it is not a new tree".into());
        }
        if key[8..24] == ctx.recovery_id {
            return Err("the new key's I is the recovery key's".into());
        }

        // The rotate frame's gas (G5-R).
        if last.execution_gas < ROTATE_EXEC_MIN {
            return Err(format!(
                "the rotate frame's execution gas {} is below {ROTATE_EXEC_MIN}",
                last.execution_gas
            ));
        }
        let slots = 2 + u64::from(ctx.recovery_floor == 0);
        let want = STATE_GAS_PER_SLOT * slots;
        if last.state_gas < want {
            return Err(format!(
                "the rotate frame's state gas {} is below {want} ({slots} new slots at \
                 {STATE_GAS_PER_SLOT}; the signer cannot see slot 2, so it assumes it may be \
                 zero; unused state gas is refunded)",
                last.state_gas
            ));
        }
        Ok(())
    }

    /// Whether a VERIFY frame on the sender carries the recovery frame's data,
    /// `RECOVERY_TAG || cap` (64 bytes): `PqaaFrameAccountR` and `RB` route 64-byte VERIFY data
    /// to the recovery path, which an operational key can never satisfy (review finding R7).
    /// Only that shape: RB's operational data is a 32-byte cap, which may equal the tag.
    pub fn has_recovery_verify_data(&self) -> bool {
        self.frames.iter().any(|f| {
            f.mode == 1
                && f.target.is_none_or(|t| t == self.sender)
                && f.data.len() == 64
                && f.data[..32] == RECOVERY_TAG
        })
    }
}

// ---------------------------------------------------------------------------------------
// Leaf window
// ---------------------------------------------------------------------------------------

/// What a frame key's window index is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WindowBy {
    /// The account nonce: an operational key (`PqaaFrameAccount*`).
    #[default]
    Nonce,
    /// The account's recovery floor: a recovery key (`PqaaFrameAccountR`, frame/ROTATION.md),
    /// whose window is `[floor, capacity)`.
    RecoveryFloor,
}

impl WindowBy {
    fn is_nonce(&self) -> bool {
        *self == WindowBy::Nonce
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Binding of a frame-transaction key: `K` leaves per nonce from nonce `n0` for an operational
/// key. For a recovery key (`windowBy: recoveryFloor`) the window is the account's
/// `[floor, capacity)`, and `K`, `n0` are unused (1 and 0). `key.json` written before recovery
/// keys existed has no `windowBy`: it is a nonce key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FrameParams {
    pub keys_per_nonce: u32,
    /// `n0`. Unused (0) when `n0_at_first_signature` is set.
    pub start_nonce: u64,
    #[serde(default, skip_serializing_if = "WindowBy::is_nonce")]
    pub window_by: WindowBy,
    /// G4 (Phase 8): `n0` is not known at keygen (a key installed by a rotation, which can land
    /// at any nonce). The first signature binds it to the chain's `n0`, durably and in the same
    /// write as its leaf, and it never changes after that (the state file holds it, v5).
    #[serde(default, skip_serializing_if = "is_false")]
    pub n0_at_first_signature: bool,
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

    /// These parameters with `n0` set (for a key that binds `n0` at its first signature).
    pub fn with_start_nonce(self, n0: u64) -> Self {
        Self { start_nonce: n0, ..self }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rotation_constants() {
        assert_eq!(
            super::RECOVERY_TAG,
            crate::eip712::keccak256(b"PQAA frame account: recovery approval, v1")
        );
        assert_eq!(
            super::ROTATE_SELECTOR,
            crate::eip712::keccak256(b"rotate(bytes32,bytes32)")[..4]
        );
    }

    #[test]
    fn recovery_digest_tag() {
        assert_eq!(
            super::RECOVERY_DIGEST_TAG,
            crate::eip712::keccak256(b"PQAA frame transaction, recovery digest, v1")
        );
    }

    #[test]
    fn fee_agnostic_tag() {
        assert_eq!(
            super::FEE_AGNOSTIC_TAG,
            crate::eip712::keccak256(b"PQAA frame transaction, fee-agnostic digest, v2")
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
        let p = FrameParams {
            keys_per_nonce: 4,
            start_nonce: 0,
            window_by: WindowBy::Nonce,
            n0_at_first_signature: false,
        };
        assert_eq!(p.window(0, 32), Some((0, 4)));
        assert_eq!(p.window(2, 32), Some((8, 12)));
        assert_eq!(p.window(7, 32), Some((28, 32)));
        assert_eq!(p.window(8, 32), None); // tree exhausted
        assert_eq!(p.window(u64::MAX, 1 << 25), None); // no overflow into range
        let p = FrameParams {
            keys_per_nonce: 4,
            start_nonce: 10,
            window_by: WindowBy::Nonce,
            n0_at_first_signature: false,
        };
        assert_eq!(p.window(9, 32), None); // before the tree was installed
        assert_eq!(p.window(10, 32), Some((0, 4)));
        assert_eq!(p.nonce_of(5), 11);
        let p = FrameParams {
            keys_per_nonce: 0,
            start_nonce: 0,
            window_by: WindowBy::Nonce,
            n0_at_first_signature: false,
        };
        assert_eq!(p.window(0, 32), None);
    }

    #[test]
    fn window_by_defaults_to_nonce() {
        // key.json from before recovery keys: no windowBy, read as a nonce key, written back
        // without the field.
        let old: FrameParams =
            serde_json::from_str(r#"{"keysPerNonce":4,"startNonce":3}"#).unwrap();
        assert_eq!(old.window_by, WindowBy::Nonce);
        assert_eq!(serde_json::to_string(&old).unwrap(), r#"{"keysPerNonce":4,"startNonce":3}"#);
        let rec: FrameParams =
            serde_json::from_str(r#"{"keysPerNonce":1,"startNonce":0,"windowBy":"recoveryFloor"}"#)
                .unwrap();
        assert_eq!(rec.window_by, WindowBy::RecoveryFloor);
        assert!(serde_json::from_str::<FrameParams>(
            r#"{"keysPerNonce":4,"startNonce":0,"windowBy":"x"}"#
        )
        .is_err());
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
