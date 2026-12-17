//! Removing a mix proven by a receipt (`docs/research/mix-removal-study.md`).
//!
//! The registry holds the cascade's active mixes by position, a queue of standby mixes, and every
//! key announcement it has verified. An accusation names an active mix and carries that mix's
//! signed lists for one batch and a sender's drop evidence. The registry checks it with
//! [`proves_drop`] under the mix's key **for the epoch the lists name**, so rotating a key does not
//! escape earlier evidence. A proven mix is removed and the next standby takes its position; with
//! no standby left, the cascade halts.
//!
//! A mix that **refuses** a valid input leaves no drop receipt. [`MixRegistry::accuse_refusal`]
//! proves it instead, against the lists recorded with [`MixRegistry::publish`]; and [`Board`]
//! blames, by deadline, a mix that publishes nothing (`docs/research/withheld-lists-study.md`).
//! Those are the only ways to remove a mix.

use crate::cascade::{
    forward_aad, item_len, proves_drop, KeyAnnouncement, ListKind, MixPublic, SignedList,
};
use crate::layer;
use crate::sha256;
use crate::window::{HopLists, Receipt};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// What a successful accusation did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// The proven mix was removed and a standby mix took its position.
    Replaced { removed: u8, by: u8 },
    /// The proven mix was removed and no standby was left: the cascade cannot run.
    Halted { removed: u8 },
}

/// Why an accusation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccuseError {
    /// The named mix is not in the active cascade (unknown, standby, or already removed).
    NotActive,
    /// The registry has no announced key for the mix in the epoch the lists name.
    UnknownKey,
    /// The evidence does not prove a drop under that key.
    InvalidProof,
    /// A refusal at hop 0 would need the issuer's mailed batch as the previous list; not modelled.
    FirstHop,
}

/// Why a list was not recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    UnknownKey,
    BadSignature,
}

/// Why a key announcement was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnounceError {
    UnknownMix,
    BadSignature,
}

pub struct MixRegistry {
    active: Vec<Option<MixPublic>>,
    standby: VecDeque<MixPublic>,
    keys: BTreeMap<(u8, u32), MixPublic>,
    removed: BTreeSet<u8>,
    /// Every accepted list published, by `(mix, key epoch)`.
    accepted: BTreeMap<(u8, u32), Vec<SignedList>>,
}

impl MixRegistry {
    /// A cascade of `active` mixes, in processing order, and a queue of `standby` mixes.
    pub fn new(active: Vec<MixPublic>, standby: Vec<MixPublic>) -> Self {
        let keys = active.iter().chain(&standby).map(|p| ((p.id, p.epoch), p.clone())).collect();
        MixRegistry {
            active: active.into_iter().map(Some).collect(),
            standby: standby.into(),
            keys,
            removed: BTreeSet::new(),
            accepted: BTreeMap::new(),
        }
    }

    /// Records a known mix's new epoch key, if its signing key announced it.
    pub fn announce(&mut self, a: &KeyAnnouncement) -> Result<(), AnnounceError> {
        let sign_pub = self
            .keys
            .values()
            .find(|p| p.id == a.public.id)
            .map(|p| p.sign_pub.clone())
            .ok_or(AnnounceError::UnknownMix)?;
        if !a.verify(&sign_pub) {
            return Err(AnnounceError::BadSignature);
        }
        self.keys.insert((a.public.id, a.public.epoch), a.public.clone());
        for slot in self.active.iter_mut().flatten().chain(self.standby.iter_mut()) {
            if slot.id == a.public.id {
                *slot = a.public.clone();
            }
        }
        Ok(())
    }

    /// The cascade to run, or `None` if a position is empty (halted).
    pub fn route(&self) -> Option<Vec<MixPublic>> {
        self.active.iter().cloned().collect()
    }

    pub fn removed(&self) -> &BTreeSet<u8> {
        &self.removed
    }

    /// Records a signed list on the board, if it verifies under the mix's key for its epoch.
    pub fn publish(&mut self, list: &SignedList) -> Result<(), PublishError> {
        let key = self.keys.get(&(list.mix, list.epoch)).ok_or(PublishError::UnknownKey)?;
        if !list.verify(key) {
            return Err(PublishError::BadSignature);
        }
        if list.kind == ListKind::Accepted {
            self.accepted.entry((list.mix, list.epoch)).or_default().push(list.clone());
        }
        Ok(())
    }

    /// Removes `mix` if the evidence proves it refused a valid input (study §1.2): the re-sealed
    /// input has hop `j`'s length, is in hop `j − 1`'s signed output list, and is in none of
    /// `mix`'s accepted lists, neither `accepted` nor any recorded for that key epoch.
    pub fn accuse_refusal(
        &mut self,
        mix: u8,
        prev_outputs: &SignedList,
        accepted: &SignedList,
        r: &Receipt,
    ) -> Result<Removal, AccuseError> {
        let pos = self.position(mix)?;
        if pos == 0 {
            return Err(AccuseError::FirstHop);
        }
        let prev_id =
            self.active[pos - 1].as_ref().map(|p| p.id).ok_or(AccuseError::InvalidProof)?;
        let key = self.keys.get(&(mix, accepted.epoch)).ok_or(AccuseError::UnknownKey)?;
        let prev_key = self
            .keys
            .get(&(prev_outputs.mix, prev_outputs.epoch))
            .ok_or(AccuseError::UnknownKey)?;
        if prev_outputs.mix != prev_id
            || prev_outputs.kind != ListKind::Output
            || !prev_outputs.verify(prev_key)
            || accepted.kind != ListKind::Accepted
            || !accepted.verify(key)
        {
            return Err(AccuseError::InvalidProof);
        }
        let Ok(input) = layer::seal(&key.ek, &forward_aad(key.id, key.epoch), &r.expected, &r.m)
        else {
            return Err(AccuseError::InvalidProof);
        };
        let h = sha256(&[&input]);
        let recorded = self.accepted.get(&(mix, key.epoch)).map(Vec::as_slice).unwrap_or(&[]);
        if input.len() != item_len(pos, self.active.len())
            || !prev_outputs.hashes.contains(&h)
            || accepted.hashes.contains(&h)
            || recorded.iter().any(|l| l.hashes.contains(&h))
        {
            return Err(AccuseError::InvalidProof);
        }
        Ok(self.remove_at(pos, mix))
    }

    fn position(&self, mix: u8) -> Result<usize, AccuseError> {
        self.active
            .iter()
            .position(|p| p.as_ref().is_some_and(|p| p.id == mix))
            .ok_or(AccuseError::NotActive)
    }

    fn remove_at(&mut self, pos: usize, mix: u8) -> Removal {
        self.removed.insert(mix);
        match self.standby.pop_front() {
            Some(next) => {
                let by = next.id;
                self.active[pos] = Some(next);
                Removal::Replaced { removed: mix, by }
            }
            None => {
                self.active[pos] = None;
                Removal::Halted { removed: mix }
            }
        }
    }

    /// Removes `mix` if `lists` and `r` prove it dropped an item it accepted.
    pub fn accuse(
        &mut self,
        mix: u8,
        lists: &HopLists,
        r: &Receipt,
    ) -> Result<Removal, AccuseError> {
        let pos = self.position(mix)?;
        let key = self.keys.get(&(mix, lists.accepted.epoch)).ok_or(AccuseError::UnknownKey)?;
        if !proves_drop(key, &lists.accepted, &lists.outputs, &r.m, &r.expected) {
            return Err(AccuseError::InvalidProof);
        }
        Ok(self.remove_at(pos, mix))
    }
}

/// Why the board refused a posting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostError {
    BadHop,
    /// The hop's input is not on the board yet.
    NoInput,
    AlreadyPosted,
    BadList,
    /// The items do not hash, as a multiset, to the signed output list.
    ItemsMismatch,
}

/// A public board for one registration run (study §1.3). Each hop posts its signed lists and its
/// output items; a hop's deadline starts when its input is on the board.
pub struct Board {
    route: Vec<MixPublic>,
    input_at: Vec<Option<u64>>,
    posted_at: Vec<Option<u64>>,
}

impl Board {
    pub fn new(route: &[MixPublic]) -> Self {
        Board {
            route: route.to_vec(),
            input_at: vec![None; route.len()],
            posted_at: vec![None; route.len()],
        }
    }

    /// The issuer posts the mailed batch: hop 0's input.
    pub fn post_mailed(&mut self, at: u64) {
        self.input_at[0].get_or_insert(at);
    }

    /// Hop `hop` posts its lists and its output items.
    pub fn post_hop(
        &mut self,
        hop: usize,
        lists: &HopLists,
        items: &[Vec<u8>],
        at: u64,
    ) -> Result<(), PostError> {
        let key = self.route.get(hop).ok_or(PostError::BadHop)?;
        if self.input_at[hop].is_none() {
            return Err(PostError::NoInput);
        }
        if self.posted_at[hop].is_some() {
            return Err(PostError::AlreadyPosted);
        }
        if lists.accepted.kind != ListKind::Accepted
            || lists.outputs.kind != ListKind::Output
            || lists.accepted.batch != lists.outputs.batch
            || !lists.accepted.verify(key)
            || !lists.outputs.verify(key)
        {
            return Err(PostError::BadList);
        }
        let mut got: Vec<[u8; 32]> = items.iter().map(|i| sha256(&[i])).collect();
        let mut want = lists.outputs.hashes.clone();
        got.sort();
        want.sort();
        if got != want {
            return Err(PostError::ItemsMismatch);
        }
        self.posted_at[hop] = Some(at);
        if hop + 1 < self.route.len() {
            self.input_at[hop + 1] = Some(at);
        }
        Ok(())
    }

    /// The first hop whose input has been on the board for at least `deadline` without a valid
    /// posting from it, if any.
    pub fn blame(&self, now: u64, deadline: u64) -> Option<usize> {
        (0..self.route.len()).find(|&h| {
            self.posted_at[h].is_none()
                && self.input_at[h].is_some_and(|t| now >= t.saturating_add(deadline))
        })
    }
}
