//! EIP-8141 frame transactions with proof frames, as `PqaaClaimAccountR` uses them: the wire form
//! and the signature hash of two revisions. The reference is `frame/txid.py`; the vectors in
//! `tests/data/claim_tx_vectors.json` come from it (`frame/claim_tx_vectors.py`).
//!
//! The wire form of both revisions (RLP):
//!
//! ```text
//! 0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, [max_fee, max_priority_fee], blobs])
//! frame = [mode, flags, target, [execution_gas, state_gas], value, data]
//! ```
//!
//! A proof frame (mode 3) has `data = claim || proof`, with `claim = k || m || key (k) || msg (m)`.
//! Its signature hash elides each proof to its length:
//! - **c1f411a6** (EIP-8141 master since 2026-12-19, run by EELS and Nethermind):
//!   `shake256(0x06 || rlp(tx with each proof frame's flags | 0x40 and data = claim || u32 len), 40)`.
//!   An empty target is the sender.
//! - **1d62dd5e** (EIPs #12845, no client yet): the SSZ tree hash of the same transaction, every
//!   target explicit: `shake256(0x81 || payload_root || 06000008 || 36 zero bytes, 40)`.
//!
//! The transaction hash is the signature hash's first 32 bytes in both.

use crate::eip712::Address;
use tiny_keccak::{Hasher, Shake};

pub const TX_TYPE: u8 = 0x06;
pub const VERIFY: u8 = 1;
pub const PROOF: u8 = 3;
pub const ELIDED_FLAG: u8 = 0x40;
/// The flag bits EIP-8141 defines for a frame that is not a proof frame: the approval scope (bits
/// 0 and 1) and the atomic batch (bit 2). A proof frame has none.
pub const KNOWN_FLAGS: u8 = 0x07;
pub const MAX_FRAMES: usize = 64;

type Result<T> = std::result::Result<T, String>;

/// The revision whose signature hash is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rules {
    C1f411a6,
    D1d62dd5e,
}

impl Rules {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "c1f411a6" => Some(Self::C1f411a6),
            "1d62dd5e" => Some(Self::D1d62dd5e),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::C1f411a6 => "c1f411a6",
            Self::D1d62dd5e => "1d62dd5e",
        }
    }
}

fn shake320(b: &[u8]) -> [u8; 40] {
    let mut s = Shake::v256();
    s.update(b);
    let mut out = [0; 40];
    s.finalize(&mut out);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimFrame {
    pub mode: u8,
    pub flags: u8,
    /// Empty (the sender, c1f411a6 only) or 20 bytes.
    pub target: Vec<u8>,
    pub execution_gas: u64,
    pub state_gas: u64,
    /// Big-endian.
    pub value: [u8; 32],
    pub data: Vec<u8>,
}

/// A claim's length: `2 + k + m`, if `data` starts with a well-formed one.
pub fn claim_length(data: &[u8]) -> Result<usize> {
    let (k, m) = match data {
        [k, m, ..] => (*k as usize, *m as usize),
        _ => return Err("a proof frame's data is shorter than a claim".into()),
    };
    if !(32..=64).contains(&k) || !(32..=64).contains(&m) {
        return Err("a claim's key or msg length is out of range".into());
    }
    if data.len() < 2 + k + m {
        return Err("a claim is longer than its frame's data".into());
    }
    if data[2..2 + k].iter().all(|&b| b == 0) {
        return Err("a claim's key is zero".into());
    }
    Ok(2 + k + m)
}

impl ClaimFrame {
    /// `(claim, proof)` of a proof frame.
    pub fn claim_and_proof(&self) -> Result<(&[u8], &[u8])> {
        Ok(self.data.split_at(claim_length(&self.data)?))
    }

    /// The data the signature hash covers: a proof frame's proof is replaced by its length.
    fn elided_data(&self) -> Result<Vec<u8>> {
        if self.mode != PROOF {
            return Ok(self.data.clone());
        }
        let (claim, proof) = self.claim_and_proof()?;
        let len = u32::try_from(proof.len()).map_err(|_| "a proof is too long")?;
        Ok([claim, &len.to_be_bytes()].concat())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimTx {
    pub chain_id: u64,
    /// Each big-endian.
    pub nonce_keys: Vec<[u8; 32]>,
    pub nonce: u64,
    pub sender: Address,
    pub frames: Vec<ClaimFrame>,
    pub max_fee: [u8; 32],
    pub max_priority_fee: [u8; 32],
    pub blobs: Vec<[u8; 32]>,
}

// ------------------------------------------------------------------------------------------------
// RLP

enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

fn rlp_len(out: &mut Vec<u8>, n: usize, offset: u8) {
    if n < 56 {
        out.push(offset + n as u8);
    } else {
        let b = n.to_be_bytes();
        let b = &b[b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1)..];
        out.push(offset + 55 + b.len() as u8);
        out.extend_from_slice(b);
    }
}

fn enc(item: &Item, out: &mut Vec<u8>) {
    match item {
        Item::Bytes(b) if b.len() == 1 && b[0] < 0x80 => out.push(b[0]),
        Item::Bytes(b) => {
            rlp_len(out, b.len(), 0x80);
            out.extend_from_slice(b);
        }
        Item::List(items) => {
            let mut body = Vec::new();
            for i in items {
                enc(i, &mut body);
            }
            rlp_len(out, body.len(), 0xc0);
            out.extend_from_slice(&body);
        }
    }
}

fn uint(be: &[u8]) -> Item {
    Item::Bytes(be[be.iter().position(|&x| x != 0).unwrap_or(be.len())..].to_vec())
}

/// One item from the front of `b`, in canonical form only.
fn dec(b: &[u8]) -> Result<(Item, &[u8])> {
    let bad = || "the transaction is not canonical RLP".to_string();
    let (&p, rest) = b.split_first().ok_or_else(bad)?;
    let long = |ll: usize, rest: &[u8]| -> Result<(usize, usize)> {
        let lb = rest.get(..ll).ok_or_else(bad)?;
        if ll > 8 || lb[0] == 0 {
            return Err(bad());
        }
        let n = lb.iter().fold(0usize, |a, &x| a << 8 | x as usize);
        if n < 56 {
            return Err(bad());
        }
        Ok((n, ll))
    };
    let (n, off, list) = match p {
        0..=0x7f => return Ok((Item::Bytes(vec![p]), rest)),
        0x80..=0xb7 => (p as usize - 0x80, 0, false),
        0xb8..=0xbf => {
            let (n, ll) = long(p as usize - 0xb7, rest)?;
            (n, ll, false)
        }
        0xc0..=0xf7 => (p as usize - 0xc0, 0, true),
        _ => {
            let (n, ll) = long(p as usize - 0xf7, rest)?;
            (n, ll, true)
        }
    };
    let body = rest.get(off..off.checked_add(n).ok_or_else(bad)?).ok_or_else(bad)?;
    let rest = &rest[off + n..];
    if !list {
        if n == 1 && body[0] < 0x80 {
            return Err(bad());
        }
        return Ok((Item::Bytes(body.to_vec()), rest));
    }
    let (mut items, mut body) = (Vec::new(), body);
    while !body.is_empty() {
        let (i, r) = dec(body)?;
        items.push(i);
        body = r;
    }
    Ok((Item::List(items), rest))
}

fn bytes(i: &Item, what: &str) -> Result<Vec<u8>> {
    match i {
        Item::Bytes(b) => Ok(b.clone()),
        Item::List(_) => Err(format!("{what} is a list")),
    }
}

fn list<'a>(i: &'a Item, what: &str) -> Result<&'a [Item]> {
    match i {
        Item::List(l) => Ok(l),
        Item::Bytes(_) => Err(format!("{what} is not a list")),
    }
}

fn int<const N: usize>(i: &Item, what: &str) -> Result<[u8; N]> {
    let b = bytes(i, what)?;
    if b.len() > N || b.first() == Some(&0) {
        return Err(format!("{what} is not a canonical integer of at most {N} bytes"));
    }
    let mut out = [0; N];
    out[N - b.len()..].copy_from_slice(&b);
    Ok(out)
}

fn u64_of(i: &Item, what: &str) -> Result<u64> {
    Ok(u64::from_be_bytes(int::<8>(i, what)?))
}

fn fixed<const N: usize>(i: &Item, what: &str) -> Result<[u8; N]> {
    bytes(i, what)?.try_into().map_err(|_| format!("{what} is not {N} bytes"))
}

impl ClaimTx {
    /// From `0x06 || rlp(...)`.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let body = match raw.split_first() {
            Some((&TX_TYPE, body)) => body,
            _ => return Err("not a frame transaction (type 0x06)".into()),
        };
        let (item, rest) = dec(body)?;
        if !rest.is_empty() {
            return Err("trailing bytes after the transaction".into());
        }
        let f = list(&item, "the transaction")?;
        let [chain, keys, nonce, sender, frames, fees, blobs] = f else {
            return Err("a frame transaction has seven fields".into());
        };
        let fees = list(fees, "fees")?;
        let [max_fee, prio] = fees else { return Err("fees has two fields".into()) };
        let frames = list(frames, "frames")?
            .iter()
            .map(|fr| {
                let fr = list(fr, "a frame")?;
                let [mode, flags, target, limits, value, data] = fr else {
                    return Err("a frame has six fields".to_string());
                };
                let limits = list(limits, "a frame's gas limits")?;
                let [exe, state] = limits else {
                    return Err("a frame's gas limits have two fields".into());
                };
                let target = bytes(target, "a frame's target")?;
                if !(target.is_empty() || target.len() == 20) {
                    return Err("a frame's target is neither empty nor 20 bytes".into());
                }
                Ok(ClaimFrame {
                    mode: int::<1>(mode, "a frame's mode")?[0],
                    flags: int::<1>(flags, "a frame's flags")?[0],
                    target,
                    execution_gas: u64_of(exe, "a frame's execution gas")?,
                    state_gas: u64_of(state, "a frame's state gas")?,
                    value: int::<32>(value, "a frame's value")?,
                    data: bytes(data, "a frame's data")?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ClaimTx {
            chain_id: u64_of(chain, "the chain id")?,
            nonce_keys: list(keys, "nonce keys")?
                .iter()
                .map(|k| int::<32>(k, "a nonce key"))
                .collect::<Result<_>>()?,
            nonce: u64_of(nonce, "the nonce")?,
            sender: fixed::<20>(sender, "the sender")?,
            frames,
            max_fee: int::<32>(max_fee, "the max fee")?,
            max_priority_fee: int::<32>(prio, "the max priority fee")?,
            blobs: list(blobs, "blob hashes")?
                .iter()
                .map(|b| fixed::<32>(b, "a blob hash"))
                .collect::<Result<_>>()?,
        })
    }

    fn item(&self, elide: bool) -> Result<Item> {
        let frames = self
            .frames
            .iter()
            .map(|f| {
                let (flags, data) = if elide && f.mode == PROOF {
                    (f.flags | ELIDED_FLAG, f.elided_data()?)
                } else {
                    (f.flags, f.data.clone())
                };
                Ok(Item::List(vec![
                    uint(&[f.mode]),
                    uint(&[flags]),
                    Item::Bytes(f.target.clone()),
                    Item::List(vec![
                        uint(&f.execution_gas.to_be_bytes()),
                        uint(&f.state_gas.to_be_bytes()),
                    ]),
                    uint(&f.value),
                    Item::Bytes(data),
                ]))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Item::List(vec![
            uint(&self.chain_id.to_be_bytes()),
            Item::List(self.nonce_keys.iter().map(|k| uint(k)).collect()),
            uint(&self.nonce.to_be_bytes()),
            Item::Bytes(self.sender.to_vec()),
            Item::List(frames),
            Item::List(vec![uint(&self.max_fee), uint(&self.max_priority_fee)]),
            Item::List(self.blobs.iter().map(|b| Item::Bytes(b.to_vec())).collect()),
        ]))
    }

    /// The wire form, `0x06 || rlp(...)`, with the proofs.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![TX_TYPE];
        enc(&self.item(false).expect("no elision, no claim to parse"), &mut out);
        out
    }

    /// Checks the rules of the revision that the signature hash relies on.
    pub fn check(&self, rules: Rules) -> Result<()> {
        for (i, f) in self.frames.iter().enumerate() {
            if f.mode == PROOF {
                claim_length(&f.data).map_err(|e| format!("frame {i}: {e}"))?;
                if f.flags & ELIDED_FLAG != 0 {
                    return Err(format!(
                        "frame {i}: a proof frame on the wire has ELIDED_FLAG set"
                    ));
                }
            }
            if rules == Rules::D1d62dd5e && f.target.len() != 20 {
                return Err(format!("frame {i}: 1d62dd5e has no implicit target"));
            }
        }
        Ok(())
    }

    /// Refuses what EIP-8141 (3c628d52) does not define and a later fork may: nonce keys, modes,
    /// flag bits, and more than `MAX_FRAMES` frames ("Forward Compatibility"). Such a transaction
    /// is invalid today, and a signer that does not know its meaning must not sign it. Not part of
    /// [`Self::check`]: the signature hash is defined for it.
    pub fn check_known(&self) -> Result<()> {
        if !self.nonce_keys.is_empty() {
            return Err("the transaction has nonce keys, which this signer does not support".into());
        }
        if self.frames.len() > MAX_FRAMES {
            return Err(format!(
                "the transaction has {} frames: at most {MAX_FRAMES} are allowed",
                self.frames.len()
            ));
        }
        for (i, f) in self.frames.iter().enumerate() {
            if f.mode > PROOF {
                return Err(format!("frame {i}: unknown mode {}", f.mode));
            }
            let known = if f.mode == PROOF { 0 } else { KNOWN_FLAGS };
            if f.flags & !known != 0 {
                return Err(format!(
                    "frame {i}: flags {:#04x} are not defined for mode {}",
                    f.flags, f.mode
                ));
            }
        }
        Ok(())
    }

    /// The 40-byte signature hash. A claim's zero msg of m bytes stands for its first m bytes.
    pub fn sig_hash_40(&self, rules: Rules) -> Result<[u8; 40]> {
        self.check(rules)?;
        Ok(match rules {
            Rules::C1f411a6 => {
                let mut pre = vec![TX_TYPE];
                enc(&self.item(true)?, &mut pre);
                shake320(&pre)
            }
            Rules::D1d62dd5e => {
                let mut pre = vec![0x81];
                pre.extend_from_slice(&self.payload_root()?);
                pre.extend_from_slice(&[0x06, 0x00, 0x00, 0x08]);
                pre.extend_from_slice(&[0; 36]);
                shake320(&pre)
            }
        })
    }

    /// The transaction hash, for JSON-RPC: the signature hash's first 32 bytes.
    pub fn tx_hash(&self, rules: Rules) -> Result<[u8; 32]> {
        Ok(self.sig_hash_40(rules)?[..32].try_into().expect("32 bytes"))
    }

    fn payload_root(&self) -> Result<Chunk> {
        let frames = self
            .frames
            .iter()
            .map(|f| {
                let basic = container(&[
                    uint_root(&[f.mode]),
                    uint_root(&[f.flags]),
                    bytevector_root(&f.target),
                    container(&[
                        uint_root(&f.execution_gas.to_be_bytes()),
                        uint_root(&f.state_gas.to_be_bytes()),
                    ]),
                    uint_root(&f.value),
                    progressive_bytes_root(&f.elided_data()?),
                ]);
                Ok(h(&basic, &[0x01]))
            })
            .collect::<Result<Vec<_>>>()?;
        let keys: Vec<Chunk> = self.nonce_keys.iter().map(|k| uint_root(k)).collect();
        let blobs: Vec<Chunk> = self.blobs.iter().map(|b| bytevector_root(b)).collect();
        let basic = container(&[
            uint_root(&self.chain_id.to_be_bytes()),
            mix_in_length(&progressive(&keys, 1), keys.len()),
            uint_root(&self.nonce.to_be_bytes()),
            bytevector_root(&self.sender),
            mix_in_length(&progressive(&frames, 1), frames.len()),
            container(&[uint_root(&self.max_fee), uint_root(&self.max_priority_fee)]),
            mix_in_length(&progressive(&blobs, 1), blobs.len()),
        ]);
        Ok(h(&basic, &[0x01]))
    }
}

// ------------------------------------------------------------------------------------------------
// SSZ with SHAKE256/320: 40-byte chunks (EIP-8526 per EIPs #12937; EIP-7495, EIP-7916, EIP-8016)

type Chunk = [u8; 40];

fn h(a: &[u8], b: &[u8]) -> Chunk {
    let mut buf = [0u8; 80];
    buf[..a.len()].copy_from_slice(a);
    buf[40..40 + b.len()].copy_from_slice(b);
    shake320(&buf)
}

/// A big-endian integer as its little-endian chunk.
fn uint_root(be: &[u8]) -> Chunk {
    let mut c = [0; 40];
    for (i, &x) in be.iter().rev().enumerate() {
        c[i] = x;
    }
    c
}

fn pack(data: &[u8]) -> Vec<Chunk> {
    data.chunks(40)
        .map(|c| {
            let mut x = [0; 40];
            x[..c.len()].copy_from_slice(c);
            x
        })
        .collect()
}

fn merkleize(chunks: &[Chunk], limit: usize) -> Chunk {
    let size = limit.max(1).next_power_of_two();
    if limit == 0 {
        return [0; 40];
    }
    let mut layer = chunks.to_vec();
    layer.resize(size, [0; 40]);
    while layer.len() > 1 {
        layer = layer.chunks(2).map(|p| h(&p[0], &p[1])).collect();
    }
    layer[0]
}

fn progressive(chunks: &[Chunk], leaves: usize) -> Chunk {
    if chunks.is_empty() {
        return [0; 40];
    }
    let (now, later) = chunks.split_at(leaves.min(chunks.len()));
    h(&merkleize(now, leaves), &progressive(later, leaves * 4))
}

fn mix_in_length(root: &Chunk, n: usize) -> Chunk {
    let mut l = [0u8; 32];
    l[..8].copy_from_slice(&(n as u64).to_le_bytes());
    h(root, &l)
}

fn bytevector_root(b: &[u8]) -> Chunk {
    merkleize(&pack(b), b.len().div_ceil(40))
}

fn progressive_bytes_root(b: &[u8]) -> Chunk {
    mix_in_length(&progressive(&pack(b), 1), b.len())
}

/// A progressive container with every field active.
fn container(fields: &[Chunk]) -> Chunk {
    let n = fields.len();
    let mut bits = vec![0u8; n.div_ceil(8)];
    for i in 0..n {
        bits[i / 8] |= 1 << (i % 8);
    }
    h(&progressive(fields, 1), &bits)
}
