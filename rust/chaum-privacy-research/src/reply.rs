//! Untraceable one-use return addresses: M79/9 equations (5)–(8).
//!
//! The creator `x` builds, for mixes `0 … n−1` in processing order:
//!
//! ```text
//! addr_part_i = seal(ek_i, aad_i, R_i ‖ addr_part_{i+1}, m_i),   addr_part_n = A
//! ```
//!
//! It gives `y` the return address `(R_a, addr_part_0)`. `y` sends
//! `addr_part_0 ‖ E_{R_a}(M)`. Mix `i` opens its address layer, learns `R_i`, re-encrypts the
//! message part under `R_i` and forwards `addr_part_{i+1} ‖ E_{R_i}(…)`. The last mix outputs
//! `A ‖ E_{R_{n−1}}(…E_{R_0}(E_{R_a}(M))…)`, which only `x` can open: equation (8).
//!
//! Equation (6) is read with message part `R_a(M)`, not `K₁(R_a(M))` as printed
//! (`docs/research/chaum-1979-analysis.md` §4.5).
//!
//! Single use is enforced as in the memo's first countermeasure: each mix records the hash of
//! every address part it has passed in the current key epoch, and refuses repeats.

use crate::cascade::{Mix, MixPublic, ADDR_LEN, PAYLOAD_LEN};
use crate::layer::{self, LAYER_OVERHEAD, TAG_LEN};
use crate::{sha256, Error};
use std::collections::BTreeSet;

fn reply_aad(mix: u8, epoch: u32) -> Vec<u8> {
    [&b"chaum-research/v1/reply"[..], &[mix], &epoch.to_be_bytes()].concat()
}

fn addr_part_len(hop: usize, n: usize) -> usize {
    ADDR_LEN + (n - hop) * (LAYER_OVERHEAD + 32)
}

fn body_len(hop: usize) -> usize {
    2 + PAYLOAD_LEN + TAG_LEN * (hop + 1)
}

/// Length of every reply input to the mix at position `hop` of `n`.
pub fn reply_len(hop: usize, n: usize) -> usize {
    addr_part_len(hop, n) + body_len(hop)
}

/// What `x` hands to `y`.
#[derive(Clone)]
pub struct ReturnAddress {
    pub ra: [u8; 32],
    pub addr_part: Vec<u8>,
}

/// What `x` keeps to read the reply.
pub struct ReplyKeys {
    pub ra: [u8; 32],
    pub rs: Vec<[u8; 32]>,
}

/// `x` builds a return address to its real address `a`, with explicit randomness. `ms[i]` is
/// the encapsulation randomness of the layer for mix `i`, and `rs[i]` that mix's re-encryption
/// key.
pub fn make_with(
    route: &[MixPublic],
    a: &[u8; ADDR_LEN],
    ra: [u8; 32],
    rs: &[[u8; 32]],
    ms: &[[u8; 32]],
) -> Result<(ReturnAddress, ReplyKeys), Error> {
    let n = route.len();
    if rs.len() != n || ms.len() != n {
        return Err(Error::Length);
    }
    let mut part = a.to_vec();
    for i in (0..n).rev() {
        let pt = [&rs[i][..], &part].concat();
        part = layer::seal(&route[i].ek, &reply_aad(route[i].id, route[i].epoch), &pt, &ms[i])?;
    }
    Ok((ReturnAddress { ra, addr_part: part }, ReplyKeys { ra, rs: rs.to_vec() }))
}

/// `x` builds a return address with fresh randomness.
pub fn make(route: &[MixPublic], a: &[u8; ADDR_LEN]) -> Result<(ReturnAddress, ReplyKeys), Error> {
    let rs: Vec<_> = route.iter().map(|_| crate::random32()).collect();
    let ms: Vec<_> = route.iter().map(|_| crate::random32()).collect();
    make_with(route, a, crate::random32(), &rs, &ms)
}

fn pad(msg: &[u8]) -> Result<Vec<u8>, Error> {
    if msg.len() > PAYLOAD_LEN {
        return Err(Error::TooLong);
    }
    let mut p = (msg.len() as u16).to_be_bytes().to_vec();
    p.extend_from_slice(msg);
    p.resize(2 + PAYLOAD_LEN, 0);
    Ok(p)
}

/// `y` forms a reply to the first mix: `addr_part_0 ‖ E_{R_a}(M)`. That is the left side of
/// (5) and (6).
pub fn reply_item(ra: &ReturnAddress, msg: &[u8]) -> Result<Vec<u8>, Error> {
    let body = layer::sym_encrypt(&ra.ra, &pad(msg)?);
    Ok([ra.addr_part.clone(), body].concat())
}

/// `x` opens the final body: equation (8) undone.
pub fn open_reply(keys: &ReplyKeys, final_item: &[u8]) -> Result<([u8; ADDR_LEN], Vec<u8>), Error> {
    if final_item.len() < ADDR_LEN {
        return Err(Error::Length);
    }
    let mut a = [0u8; ADDR_LEN];
    a.copy_from_slice(&final_item[..ADDR_LEN]);
    let mut body = final_item[ADDR_LEN..].to_vec();
    for r in keys.rs.iter().rev() {
        body = layer::sym_decrypt(r, &body)?;
    }
    let p = layer::sym_decrypt(&keys.ra, &body)?;
    let len = u16::from_be_bytes([p[0], p[1]]) as usize;
    if len > PAYLOAD_LEN {
        return Err(Error::Encoding);
    }
    Ok((a, p[2..2 + len].to_vec()))
}

/// Why a mix refused a reply input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyReject {
    Size,
    /// The address part was already used in this key epoch (the single-use rule).
    Reused,
    Open,
}

/// Processes one batch of reply inputs at `mix`. Outputs are in lexicographic order.
pub fn process_replies(
    mix: &mut Mix,
    inputs: &[Vec<u8>],
) -> (Vec<Vec<u8>>, Vec<(usize, ReplyReject)>) {
    let (hop, n) = (mix.hop, mix.n);
    let want = reply_len(hop, n);
    let ap_len = addr_part_len(hop, n);
    let (dk, id, epoch, seen) = mix.reply_parts();
    let aad = reply_aad(id, epoch);
    let mut out = Vec::new();
    let mut rejected = Vec::new();
    let mut this_batch: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (i, input) in inputs.iter().enumerate() {
        if input.len() != want {
            rejected.push((i, ReplyReject::Size));
            continue;
        }
        let (part, body) = input.split_at(ap_len);
        let h = sha256(&[part]);
        if seen.contains(&h) || this_batch.contains(&h) {
            rejected.push((i, ReplyReject::Reused));
            continue;
        }
        match layer::open(dk, &aad, part) {
            Ok(pt) => {
                this_batch.insert(h);
                let mut r = [0u8; 32];
                r.copy_from_slice(&pt[..32]);
                let next = [&pt[32..], &layer::sym_encrypt(&r, body)[..]].concat();
                out.push(next);
            }
            Err(_) => rejected.push((i, ReplyReject::Open)),
        }
    }
    seen.extend(this_batch);
    out.sort();
    (out, rejected)
}
