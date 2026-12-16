//! The roster check window (`docs/research/check-window-study.md`): PA-REG-CHECK, PA-COVER-CHECK
//! and PA-WINDOW of `docs/research/privacy-threat-model.md` §9.
//!
//! A registration letter carries a pseudonym key that nobody has signed, so a corrupt mix can
//! replace one letter's key with its own and keep the issuer's count (S21, S22). The defence:
//!
//! 1. every sender, real or cover, checks with [`check_inclusion`] that its item came out of
//!    every hop, and on the first missing hop gets a [`Receipt`] that [`proves_drop`] accepts;
//! 2. the [`CheckWindow`] checks the published evidence is one consistent chain from the
//!    issuer's mailed letters to the roster, records every applicant's check, and closes only
//!    when every applicant has checked and no valid receipt was recorded;
//! 3. the verifier installs only a [`CheckedRoster`], which only [`CheckWindow::close`] builds.
//!
//! Deadline (`docs/research/window-deadline-study.md`). Without one, the window waits for every
//! applicant. With [`CheckWindow::with_deadline`], checks at or after the deadline are refused,
//! and [`DeadlinePolicy`] decides what an unchecked applicant at the deadline means: fail closed
//! (expire) or fail open within a bound (install, recording how many letters went unchecked).

use crate::cascade::{self, proves_drop, ListKind, MixPublic, Prepared, SignedList};
use crate::roster::{is_dummy, PrincipalId, SignedRoster};
use crate::sha256;
use std::collections::BTreeSet;

/// One hop's signed lists for the epoch's single registration batch.
#[derive(Clone, Debug)]
pub struct HopLists {
    pub accepted: SignedList,
    pub outputs: SignedList,
}

/// Evidence that the mix at `hop` accepted the sender's item and did not output `expected`.
#[derive(Clone, Debug)]
pub struct Receipt {
    pub hop: usize,
    pub m: [u8; 32],
    pub expected: Vec<u8>,
}

/// The result of a sender's check.
#[derive(Clone, Debug)]
pub enum Inclusion {
    /// The item came out of every hop.
    Present,
    /// The item went missing at `receipt.hop`, with the evidence to prove it.
    Missing(Receipt),
    /// Hop 0 never accepted the item. There is no receipt for this (§1.4 of the study).
    NotAccepted,
}

/// PA-REG-CHECK and PA-COVER-CHECK: walk the cascade with what the sender kept.
pub fn check_inclusion(hops: &[HopLists], p: &Prepared) -> Inclusion {
    if !hops.first().is_some_and(|h| h.accepted.hashes.contains(&sha256(&[&p.layers[0]]))) {
        return Inclusion::NotAccepted;
    }
    for (i, h) in hops.iter().enumerate() {
        if !h.outputs.hashes.contains(&sha256(&[&p.layers[i + 1]])) {
            return Inclusion::Missing(Receipt {
                hop: i,
                m: p.ms[i],
                expected: p.layers[i + 1].clone(),
            });
        }
    }
    Inclusion::Present
}

/// Why the window refused something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// A list does not verify under its mix's key, or has the wrong kind or batch.
    BadList(usize),
    /// The mailed letters, the hops' lists and the final items do not form one chain.
    BrokenChain,
    /// The final items do not decode to the roster's entries and dummy count.
    RosterMismatch,
    /// The roster's `accepted` differs from the number of applicants.
    CountMismatch,
    UnknownPrincipal,
    AlreadyChecked,
    /// The receipt does not prove a drop.
    InvalidReceipt,
    /// Applicants still to check (PA-WINDOW).
    StillOpen(usize),
    /// A valid receipt was recorded: the roster must not be installed.
    Discarded {
        hop: usize,
    },
    /// The check arrived at or after the deadline.
    TooLate,
    /// The deadline passed with applicants unchecked, and the policy does not install.
    Expired {
        unchecked: usize,
    },
}

/// What an applicant still unchecked at the deadline means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadlinePolicy {
    /// Expire the roster: soundness kept, liveness lost.
    FailClosed,
    /// Install if at most `max_unchecked` applicants are unchecked. Each unchecked letter may
    /// carry a Sybil (study §1.1).
    FailOpen { max_unchecked: usize },
}

/// A roster whose window closed with no valid receipt, and with every applicant checked, or,
/// under [`DeadlinePolicy::FailOpen`], with at most the bound unchecked.
#[derive(Clone, Debug)]
pub struct CheckedRoster {
    roster: SignedRoster,
    unchecked: usize,
}

impl CheckedRoster {
    pub fn roster(&self) -> &SignedRoster {
        &self.roster
    }

    /// How many letters went unchecked: an upper bound on the Sybils this roster can hold.
    pub fn unchecked(&self) -> usize {
        self.unchecked
    }
}

pub struct CheckWindow {
    roster: SignedRoster,
    route: Vec<MixPublic>,
    hops: Vec<HopLists>,
    applicants: BTreeSet<PrincipalId>,
    pending: BTreeSet<PrincipalId>,
    discard: Option<usize>,
    deadline: Option<(u64, DeadlinePolicy)>,
    now: u64,
}

fn sorted_hashes(items: &[Vec<u8>]) -> Vec<[u8; 32]> {
    let mut v: Vec<_> = items.iter().map(|x| sha256(&[x])).collect();
    v.sort();
    v
}

impl CheckWindow {
    /// Opens the window on a signed roster and the evidence behind it.
    pub fn open(
        roster: SignedRoster,
        route: &[MixPublic],
        hops: Vec<HopLists>,
        mailed: &[Vec<u8>],
        finals: &[Vec<u8>],
        applicants: BTreeSet<PrincipalId>,
    ) -> Result<Self, WindowError> {
        if hops.len() != route.len() || route.is_empty() {
            return Err(WindowError::BrokenChain);
        }
        for (i, (h, m)) in hops.iter().zip(route).enumerate() {
            if h.accepted.kind != ListKind::Accepted
                || h.outputs.kind != ListKind::Output
                || h.accepted.batch != h.outputs.batch
                || !h.accepted.verify(m)
                || !h.outputs.verify(m)
            {
                return Err(WindowError::BadList(i));
            }
        }
        // Compared as sets: a mix signs its accepted list in hash order and its output list in
        // output-byte order.
        let sorted = |h: &[[u8; 32]]| {
            let mut v = h.to_vec();
            v.sort();
            v
        };
        let mut chain = sorted_hashes(mailed) == sorted(&hops[0].accepted.hashes);
        for w in hops.windows(2) {
            chain &= sorted(&w[0].outputs.hashes) == sorted(&w[1].accepted.hashes);
        }
        chain &= sorted_hashes(finals) == sorted(&hops[hops.len() - 1].outputs.hashes);
        if !chain {
            return Err(WindowError::BrokenChain);
        }
        let mut entries = BTreeSet::new();
        let mut dummies = 0u32;
        for f in finals {
            let (_, msg) = cascade::decode_final(f).map_err(|_| WindowError::RosterMismatch)?;
            if is_dummy(&msg) {
                dummies += 1;
            } else {
                entries.insert(msg);
            }
        }
        let entries: Vec<Vec<u8>> = entries.into_iter().collect();
        if entries != roster.entries || dummies != roster.dummies {
            return Err(WindowError::RosterMismatch);
        }
        if roster.accepted as usize != applicants.len() {
            return Err(WindowError::CountMismatch);
        }
        Ok(CheckWindow {
            roster,
            route: route.to_vec(),
            hops,
            pending: applicants.clone(),
            applicants,
            discard: None,
            deadline: None,
            now: 0,
        })
    }

    /// Sets a deadline on the logical clock, and what to do with applicants unchecked by then.
    pub fn with_deadline(mut self, deadline: u64, policy: DeadlinePolicy) -> Self {
        self.deadline = Some((deadline, policy));
        self
    }

    /// Advances the logical clock. It never goes back.
    pub fn advance_to(&mut self, now: u64) {
        self.now = self.now.max(now);
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(|(d, _)| self.now >= d)
    }

    /// The lists a sender needs for [`check_inclusion`].
    pub fn hops(&self) -> &[HopLists] {
        &self.hops
    }

    fn may_check(&self, p: PrincipalId) -> Result<(), WindowError> {
        if self.expired() {
            Err(WindowError::TooLate)
        } else if !self.applicants.contains(&p) {
            Err(WindowError::UnknownPrincipal)
        } else if !self.pending.contains(&p) {
            Err(WindowError::AlreadyChecked)
        } else {
            Ok(())
        }
    }

    /// Applicant `p` checked and found its item.
    pub fn confirm(&mut self, p: PrincipalId) -> Result<(), WindowError> {
        self.may_check(p)?;
        self.pending.remove(&p);
        Ok(())
    }

    /// Applicant `p` found its item missing and presents the evidence. A valid receipt discards
    /// the roster. An invalid one is refused and does not count as `p`'s check.
    pub fn receipt(&mut self, p: PrincipalId, r: &Receipt) -> Result<(), WindowError> {
        self.may_check(p)?;
        let (Some(h), Some(m)) = (self.hops.get(r.hop), self.route.get(r.hop)) else {
            return Err(WindowError::InvalidReceipt);
        };
        if !proves_drop(m, &h.accepted, &h.outputs, &r.m, &r.expected) {
            return Err(WindowError::InvalidReceipt);
        }
        self.pending.remove(&p);
        self.discard.get_or_insert(r.hop);
        Ok(())
    }

    /// The applicants still unchecked, once the window has expired with no valid receipt: the
    /// principals an exclusion policy acts on (`docs/research/non-checker-exclusion-study.md`).
    /// Empty while the window is open, after a receipt, or with no deadline: a discarded window
    /// blames a mix, not an applicant.
    pub fn non_checkers(&self) -> BTreeSet<PrincipalId> {
        if self.expired() && self.discard.is_none() {
            self.pending.clone()
        } else {
            BTreeSet::new()
        }
    }

    /// Closes the window (PA-WINDOW, with the deadline policy if one is set).
    pub fn close(self) -> Result<CheckedRoster, WindowError> {
        if let Some(hop) = self.discard {
            return Err(WindowError::Discarded { hop });
        }
        let unchecked = self.pending.len();
        if unchecked == 0 {
            return Ok(CheckedRoster { roster: self.roster, unchecked });
        }
        if !self.expired() {
            return Err(WindowError::StillOpen(unchecked));
        }
        match self.deadline {
            Some((_, DeadlinePolicy::FailOpen { max_unchecked })) if unchecked <= max_unchecked => {
                Ok(CheckedRoster { roster: self.roster, unchecked })
            }
            _ => Err(WindowError::Expired { unchecked }),
        }
    }
}
