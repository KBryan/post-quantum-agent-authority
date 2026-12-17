//! A cascade of mixes: M79/9 equations (2)–(4), with modern primitives.
//!
//! Mixes are numbered in **processing order**, `0 … n−1`. The memo's own numbering in (3)–(4)
//! runs the other way (`docs/research/chaum-1979-analysis.md` §4.3).
//!
//! The input to mix `i` is `seal(ek_i, aad_i, input_{i+1}, m_i)`, and `input_n` is the final
//! item `A ‖ u16(len) ‖ payload`, padded to [`PAYLOAD_LEN`]. Every input to mix `i` therefore
//! has the same length, [`item_len`]`(i, n)` (PA-SIZE).
//!
//! A mix:
//!
//! 1. refuses an input of the wrong length;
//! 2. refuses an input whose hash it has accepted before in this key epoch (replay cache, M79/9
//!    countermeasure 1 applied to forward items, which the memo does not do; analysis §4.6);
//! 3. opens it;
//! 4. outputs the batch in lexicographic order (M79/9 p. 3);
//! 5. signs the list of accepted input hashes and the list of output hashes (receipts; M79/9
//!    signs per item, here one signature covers a batch, which saves leaves and gives the same
//!    evidence).

use crate::layer::{self, LAYER_OVERHEAD};
use crate::sig::{self, Signer};
use crate::{sha256, Error};
use ml_kem::ml_kem_768::DecapsulationKey;
use std::collections::BTreeSet;

/// Fixed message size at the destination, before the address and length prefix.
pub const PAYLOAD_LEN: usize = 2560;
/// Address size.
pub const ADDR_LEN: usize = 32;
/// Length of a final (fully opened) item: `A ‖ u16(len) ‖ payload`.
pub const FINAL_LEN: usize = ADDR_LEN + 2 + PAYLOAD_LEN;

/// Length of every input to the mix at processing position `hop` in a cascade of `n`.
pub fn item_len(hop: usize, n: usize) -> usize {
    FINAL_LEN + (n - hop) * LAYER_OVERHEAD
}

/// Encodes a final item. Fails closed on a message longer than the fixed payload.
pub fn encode_final(addr: &[u8; ADDR_LEN], msg: &[u8]) -> Result<Vec<u8>, Error> {
    if msg.len() > PAYLOAD_LEN {
        return Err(Error::TooLong);
    }
    let mut out = Vec::with_capacity(FINAL_LEN);
    out.extend_from_slice(addr);
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    out.resize(FINAL_LEN, 0);
    Ok(out)
}

/// Decodes a final item into its address and message.
pub fn decode_final(item: &[u8]) -> Result<([u8; ADDR_LEN], Vec<u8>), Error> {
    if item.len() != FINAL_LEN {
        return Err(Error::Length);
    }
    let mut a = [0u8; ADDR_LEN];
    a.copy_from_slice(&item[..ADDR_LEN]);
    let len = u16::from_be_bytes([item[ADDR_LEN], item[ADDR_LEN + 1]]) as usize;
    if len > PAYLOAD_LEN || item[ADDR_LEN + 2 + len..].iter().any(|&b| b != 0) {
        return Err(Error::Encoding);
    }
    Ok((a, item[ADDR_LEN + 2..ADDR_LEN + 2 + len].to_vec()))
}

/// Associated data binding a forward layer to its mix and key epoch.
pub fn forward_aad(mix: u8, epoch: u32) -> Vec<u8> {
    [&b"chaum-research/v1/forward"[..], &[mix], &epoch.to_be_bytes()].concat()
}

/// What anyone needs to send through, or check evidence about, a mix.
#[derive(Clone, Debug)]
pub struct MixPublic {
    pub id: u8,
    pub epoch: u32,
    /// ML-KEM-768 encapsulation key for this epoch.
    pub ek: Vec<u8>,
    /// LMS public key the mix signs receipts and batches with.
    pub sign_pub: Vec<u8>,
}

/// Which list a [`SignedList`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    Accepted = 1,
    Output = 2,
}

/// A signed list of hashes: the accepted inputs (the receipt) or the outputs of one batch.
#[derive(Clone, Debug)]
pub struct SignedList {
    pub mix: u8,
    pub epoch: u32,
    pub batch: u32,
    pub kind: ListKind,
    pub hashes: Vec<[u8; 32]>,
    pub sig: Vec<u8>,
}

impl SignedList {
    fn digest(mix: u8, epoch: u32, batch: u32, kind: ListKind, hashes: &[[u8; 32]]) -> [u8; 32] {
        sha256(&[
            b"chaum-research/v1/list",
            &[mix, kind as u8],
            &epoch.to_be_bytes(),
            &batch.to_be_bytes(),
            &hashes.concat(),
        ])
    }

    /// Whether `m`'s signing key signed this list, for this mix and epoch.
    pub fn verify(&self, m: &MixPublic) -> bool {
        self.mix == m.id
            && self.epoch == m.epoch
            && sig::verify(
                &m.sign_pub,
                &Self::digest(self.mix, self.epoch, self.batch, self.kind, &self.hashes),
                &self.sig,
            )
            .is_ok()
    }
}

/// Why a mix refused one input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Not the fixed length for this hop.
    Size,
    /// Already accepted in this key epoch, or twice in this batch.
    Replay,
    /// Failed authenticated decryption: wrong key or epoch, or modified.
    Open,
}

/// How a mix behaves on one batch. Everything but `Honest` models a corrupted mix (PADV-MIX).
#[derive(Clone, Debug)]
pub enum Behaviour {
    Honest,
    /// Accepts the input at this index and signs its receipt, but drops its output.
    DropInput(usize),
    /// Replaces the output of the input at this index with other bytes.
    ReplaceOutput {
        index: usize,
        with: Vec<u8>,
    },
    /// Refuses the valid input at this index as if it failed to open, so it never enters the
    /// accepted list (`docs/research/withheld-lists-study.md` W2).
    RefuseInput(usize),
}

/// The result of one batch.
pub struct BatchOutput {
    pub accepted: SignedList,
    /// Lexicographically ordered.
    pub outputs: Vec<Vec<u8>>,
    pub output_list: SignedList,
    pub rejected: Vec<(usize, Reject)>,
}

/// A mix at position `hop` of a cascade of `n`.
pub struct Mix {
    pub id: u8,
    pub hop: usize,
    pub n: usize,
    epoch: u32,
    dk: DecapsulationKey,
    ek: Vec<u8>,
    signer: Signer,
    seen: BTreeSet<[u8; 32]>,
    seen_reply: BTreeSet<[u8; 32]>,
    batch: u32,
}

/// A mix's announcement of its next epoch key, signed with its signing key. This is the memo's
/// "signing a new one with the previous private key" (M79/9 p. 4–5). Here one LMS key signs
/// every epoch key, which is a simplification.
pub struct KeyAnnouncement {
    pub public: MixPublic,
    pub sig: Vec<u8>,
}

impl KeyAnnouncement {
    fn digest(p: &MixPublic) -> [u8; 32] {
        sha256(&[b"chaum-research/v1/epoch-key", &[p.id], &p.epoch.to_be_bytes(), &p.ek])
    }

    /// Whether the mix's signing key `sign_pub` announced this epoch key.
    pub fn verify(&self, sign_pub: &[u8]) -> bool {
        self.public.sign_pub == sign_pub
            && sig::verify(sign_pub, &Self::digest(&self.public), &self.sig).is_ok()
    }
}

impl Mix {
    /// A mix with deterministic key material from `label`. **Test fixtures only.**
    pub fn fixture(id: u8, hop: usize, n: usize, label: &str) -> Self {
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&crate::fixture(label, 2)[..16]);
        let signer = Signer::new(crate::fixture(label, 1), sid);
        let (dk, ek) = layer::keypair(crate::fixture64(label, 0));
        Mix {
            id,
            hop,
            n,
            epoch: 0,
            dk,
            ek,
            signer,
            seen: BTreeSet::new(),
            seen_reply: BTreeSet::new(),
            batch: 0,
        }
    }

    pub fn public(&self) -> MixPublic {
        MixPublic {
            id: self.id,
            epoch: self.epoch,
            ek: self.ek.clone(),
            sign_pub: self.signer.public_bytes(),
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Moves to a new key epoch. Items sealed for the old key no longer open, so the replay
    /// caches can be emptied (M79/9 countermeasure 2).
    pub fn rotate(&mut self, kem_seed: [u8; 64]) -> Result<KeyAnnouncement, Error> {
        let (dk, ek) = layer::keypair(kem_seed);
        self.dk = dk;
        self.ek = ek;
        self.epoch += 1;
        self.seen.clear();
        self.seen_reply.clear();
        let public = self.public();
        let (_, sig) = self.signer.sign(&KeyAnnouncement::digest(&public))?;
        Ok(KeyAnnouncement { public, sig })
    }

    /// Hands the adversary this mix's decapsulation key: the mix is corrupted (PADV-MIX).
    pub fn corrupt(&self) -> (&DecapsulationKey, Vec<u8>) {
        (&self.dk, forward_aad(self.id, self.epoch))
    }

    fn sign_list(&mut self, kind: ListKind, hashes: Vec<[u8; 32]>) -> Result<SignedList, Error> {
        let d = SignedList::digest(self.id, self.epoch, self.batch, kind, &hashes);
        let (_, sig) = self.signer.sign(&d)?;
        Ok(SignedList { mix: self.id, epoch: self.epoch, batch: self.batch, kind, hashes, sig })
    }

    /// Processes one batch of forward items.
    pub fn process(
        &mut self,
        inputs: &[Vec<u8>],
        behaviour: Behaviour,
    ) -> Result<BatchOutput, Error> {
        let want = item_len(self.hop, self.n);
        let aad = forward_aad(self.id, self.epoch);
        let mut accepted = Vec::new();
        let mut outputs: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut rejected = Vec::new();
        let mut this_batch = BTreeSet::new();
        for (i, input) in inputs.iter().enumerate() {
            if input.len() != want {
                rejected.push((i, Reject::Size));
                continue;
            }
            if matches!(behaviour, Behaviour::RefuseInput(idx) if idx == i) {
                rejected.push((i, Reject::Open));
                continue;
            }
            let h = sha256(&[input]);
            if self.seen.contains(&h) || this_batch.contains(&h) {
                rejected.push((i, Reject::Replay));
                continue;
            }
            match layer::open(&self.dk, &aad, input) {
                Ok(next) => {
                    this_batch.insert(h);
                    accepted.push(h);
                    outputs.push((i, next));
                }
                Err(_) => rejected.push((i, Reject::Open)),
            }
        }
        self.seen.extend(this_batch);
        match behaviour {
            Behaviour::Honest | Behaviour::RefuseInput(_) => {}
            Behaviour::DropInput(idx) => outputs.retain(|(i, _)| *i != idx),
            Behaviour::ReplaceOutput { index, with } => {
                for (i, o) in outputs.iter_mut() {
                    if *i == index {
                        *o = with.clone();
                    }
                }
            }
        }
        let mut outputs: Vec<Vec<u8>> = outputs.into_iter().map(|(_, o)| o).collect();
        outputs.sort();
        accepted.sort();
        let out_hashes = outputs.iter().map(|o| sha256(&[o])).collect();
        let accepted = self.sign_list(ListKind::Accepted, accepted)?;
        let output_list = self.sign_list(ListKind::Output, out_hashes)?;
        self.batch += 1;
        Ok(BatchOutput { accepted, outputs, output_list, rejected })
    }

    // Reply processing lives in `reply`, which needs these.
    pub(crate) fn reply_parts(&mut self) -> (&DecapsulationKey, u8, u32, &mut BTreeSet<[u8; 32]>) {
        (&self.dk, self.id, self.epoch, &mut self.seen_reply)
    }
}

/// An item prepared by a sender, with what the sender keeps for evidence.
pub struct Prepared {
    /// `layers[i]` is the input to the mix at position `i`; `layers[n]` is the final item.
    pub layers: Vec<Vec<u8>>,
    /// `ms[i]` is the encapsulation randomness of the layer for mix `i`.
    pub ms: Vec<[u8; 32]>,
}

impl Prepared {
    /// The item to submit to the first mix.
    pub fn item(&self) -> &[u8] {
        &self.layers[0]
    }
}

/// Builds a forward item through `route` (processing order) with the given per-layer
/// randomness. Equation (3), with the memo's indices reversed.
pub fn prepare_with(
    route: &[MixPublic],
    addr: &[u8; ADDR_LEN],
    msg: &[u8],
    ms: &[[u8; 32]],
) -> Result<Prepared, Error> {
    if ms.len() != route.len() {
        return Err(Error::Length);
    }
    let n = route.len();
    let mut layers = vec![Vec::new(); n + 1];
    layers[n] = encode_final(addr, msg)?;
    for i in (0..n).rev() {
        let aad = forward_aad(route[i].id, route[i].epoch);
        layers[i] = layer::seal(&route[i].ek, &aad, &layers[i + 1], &ms[i])?;
    }
    Ok(Prepared { layers, ms: ms.to_vec() })
}

/// Builds a forward item with fresh randomness from the OS.
pub fn prepare(route: &[MixPublic], addr: &[u8; ADDR_LEN], msg: &[u8]) -> Result<Prepared, Error> {
    let ms: Vec<[u8; 32]> = route.iter().map(|_| crate::random32()).collect();
    prepare_with(route, addr, msg, &ms)
}

/// Whether a sender's evidence proves that `mix` dropped its item (M79/9 p. 3, adapted).
///
/// The sender reveals `m` (the randomness of its layer for this mix) and `expected` (the bytes
/// the mix should have output). Anyone recomputes the sealed input and checks three things:
///
/// - it is in the mix's signed accepted list;
/// - the mix's signed output list for the same batch lacks `expected`;
/// - both lists verify under the mix's key.
///
/// As in the memo, exhibiting the evidence reveals that item's link.
pub fn proves_drop(
    mix: &MixPublic,
    accepted: &SignedList,
    outputs: &SignedList,
    m: &[u8; 32],
    expected: &[u8],
) -> bool {
    if accepted.kind != ListKind::Accepted
        || outputs.kind != ListKind::Output
        || accepted.batch != outputs.batch
        || !accepted.verify(mix)
        || !outputs.verify(mix)
    {
        return false;
    }
    let Ok(resealed) = layer::seal(&mix.ek, &forward_aad(mix.id, mix.epoch), expected, m) else {
        return false;
    };
    accepted.hashes.contains(&sha256(&[&resealed]))
        && !outputs.hashes.contains(&sha256(&[expected]))
}

/// Runs `items` through `mixes` honestly, batch by batch, and returns the final outputs.
pub fn run_honest(mixes: &mut [Mix], items: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, Error> {
    let mut cur = items;
    for m in mixes.iter_mut() {
        cur = m.process(&cur, Behaviour::Honest)?.outputs;
    }
    Ok(cur)
}

/// A cascade of `n` fixture mixes.
pub fn fixture_cascade(n: usize, label: &str) -> Vec<Mix> {
    (0..n).map(|i| Mix::fixture(i as u8, i, n, &format!("{label}/mix{i}"))).collect()
}

/// The public route of a cascade.
pub fn route(mixes: &[Mix]) -> Vec<MixPublic> {
    mixes.iter().map(Mix::public).collect()
}
