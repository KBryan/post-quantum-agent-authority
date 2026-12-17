//! Removing a mix proven by a receipt (`docs/research/mix-removal-study.md`).
//!
//! The registry holds the cascade's active mixes by position, a queue of standby mixes, and every
//! key announcement it has verified. An accusation names an active mix and carries that mix's
//! signed lists for one batch and a sender's drop evidence. The registry checks it with
//! [`proves_drop`] under the mix's key **for the epoch the lists name**, so rotating a key does not
//! escape earlier evidence. A proven mix is removed and the next standby takes its position; with
//! no standby left, the cascade halts. There is no other way to remove a mix.

use crate::cascade::{proves_drop, KeyAnnouncement, MixPublic};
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

    /// Removes `mix` if `lists` and `r` prove it dropped an item it accepted.
    pub fn accuse(
        &mut self,
        mix: u8,
        lists: &HopLists,
        r: &Receipt,
    ) -> Result<Removal, AccuseError> {
        let pos = self
            .active
            .iter()
            .position(|p| p.as_ref().is_some_and(|p| p.id == mix))
            .ok_or(AccuseError::NotActive)?;
        let key = self.keys.get(&(mix, lists.accepted.epoch)).ok_or(AccuseError::UnknownKey)?;
        if !proves_drop(key, &lists.accepted, &lists.outputs, &r.m, &r.expected) {
            return Err(AccuseError::InvalidProof);
        }
        self.removed.insert(mix);
        match self.standby.pop_front() {
            Some(next) => {
                let by = next.id;
                self.active[pos] = Some(next);
                Ok(Removal::Replaced { removed: mix, by })
            }
            None => {
                self.active[pos] = None;
                Ok(Removal::Halted { removed: mix })
            }
        }
    }
}
