//! Rosters of digital pseudonyms (M79/9 p. 5–6) and an isolated authority-verification
//! interface.
//!
//! Registration, as in the memo:
//!
//! 1. A principal applies with an un-mailed letter: a forward item addressed to the issuer
//!    whose message is a fresh pseudonym public key.
//! 2. The issuer decides eligibility on the application and mails the accepted letters as one
//!    batch.
//! 3. The cascade's final output, addressed to the issuer, is the roster.
//!
//! The issuer sees which principal submitted which sealed letter, but not which pseudonym the
//! letter contains, if at least one mix is honest and the batch holds at least two honest
//! letters (PA-HONEST-MIX, PA-BATCH).
//!
//! Authority. A pseudonym has authority only while it is in the current, issuer-signed roster.
//! Its actions are checked by [`AuthorityVerifier`], which never consults any privacy component.
//! Revocation is by epoch: a revoked principal is refused in the next epoch, and its current
//! pseudonyms stay valid until then (`docs/research/privacy-threat-model.md` CP4).
//!
//! Cover (`docs/research/cover-cost-study.md`). A principal that will not act this epoch may
//! mail a [`dummy_letter`] instead of a pseudonym key, so that every eligible principal applies
//! every epoch. The issuer counts dummies with real letters against accepted applications and
//! leaves them out of the roster. A dummy's sender must check that its letter is in the last
//! mix's signed output list: a mix that replaces a dummy keeps the count.

use crate::cascade::{self, MixPublic, ADDR_LEN};
use crate::sig::{self, Signer};
use crate::{sha256, Error};
use std::collections::{BTreeSet, HashSet};

pub type PrincipalId = u32;

/// An agent's pseudonym: a fresh LMS tree. Its uses are linkable to each other through the
/// public key and `I`, and its leaf index counts them (`private-agent-authority.md` §3.5).
pub struct Pseudonym {
    signer: Signer,
}

impl Pseudonym {
    pub fn new(seed: [u8; 32], id: [u8; 16]) -> Self {
        Pseudonym { signer: Signer::new(seed, id) }
    }

    /// A pseudonym with deterministic key material. **Test fixtures only.**
    pub fn fixture(label: &str) -> Self {
        let mut id = [0u8; 16];
        id.copy_from_slice(&crate::fixture(label, 1)[..16]);
        Self::new(crate::fixture(label, 0), id)
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.signer.public_bytes()
    }

    /// Signs `body` for roster epoch `epoch`. The nonce is the LMS leaf index, so each leaf
    /// authorises at most one action (as `nonce = q` in `docs/protocol-spec.md` §6.1).
    pub fn sign_action(&mut self, epoch: u32, body: &[u8]) -> Result<SignedAction, Error> {
        let pseudonym = self.public_bytes();
        let nonce = self.signer.used();
        let d = action_digest(epoch, &pseudonym, nonce, body);
        let (q, sig) = self.signer.sign(&d)?;
        debug_assert_eq!(q, nonce);
        Ok(SignedAction { epoch, pseudonym, nonce, body: body.to_vec(), sig })
    }
}

/// The digest a pseudonym signs for an action.
pub fn action_digest(epoch: u32, pseudonym: &[u8], nonce: u32, body: &[u8]) -> [u8; 32] {
    sha256(&[
        b"chaum-research/v1/action",
        &epoch.to_be_bytes(),
        pseudonym,
        &nonce.to_be_bytes(),
        body,
    ])
}

/// An action signed under a pseudonym.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedAction {
    pub epoch: u32,
    pub pseudonym: Vec<u8>,
    pub nonce: u32,
    pub body: Vec<u8>,
    pub sig: Vec<u8>,
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

fn take<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    if b.len() < 2 {
        return Err(Error::Encoding);
    }
    let n = u16::from_be_bytes([b[0], b[1]]) as usize;
    if b.len() < 2 + n {
        return Err(Error::Encoding);
    }
    let v = &b[2..2 + n];
    *b = &b[2 + n..];
    Ok(v)
}

impl SignedAction {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.epoch.to_be_bytes().to_vec();
        out.extend_from_slice(&self.nonce.to_be_bytes());
        put(&mut out, &self.pseudonym);
        put(&mut out, &self.body);
        put(&mut out, &self.sig);
        out
    }

    pub fn decode(mut b: &[u8]) -> Result<Self, Error> {
        if b.len() < 8 {
            return Err(Error::Encoding);
        }
        let epoch = u32::from_be_bytes(b[..4].try_into().unwrap());
        let nonce = u32::from_be_bytes(b[4..8].try_into().unwrap());
        b = &b[8..];
        let pseudonym = take(&mut b)?.to_vec();
        let body = take(&mut b)?.to_vec();
        let sig = take(&mut b)?.to_vec();
        if !b.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(SignedAction { epoch, pseudonym, nonce, body, sig })
    }
}

/// An application: what the issuer decides on, plus the un-mailed letter.
pub struct Application {
    pub principal: PrincipalId,
    pub letter: Vec<u8>,
}

/// A principal applies with `pseudonym` through `route` to the issuer at `issuer_addr`.
pub fn apply(
    principal: PrincipalId,
    route: &[MixPublic],
    issuer_addr: &[u8; ADDR_LEN],
    pseudonym: &[u8],
) -> Result<Application, Error> {
    Ok(Application {
        principal,
        letter: cascade::prepare(route, issuer_addr, pseudonym)?.layers[0].clone(),
    })
}

/// Why the issuer refused an application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitReject {
    NotEligible,
    Revoked,
    /// One application per principal per epoch (PA-ELIG).
    AlreadyAdmitted,
    /// Left unchecked at an expired window, and excluded from the epoch's remaining runs.
    Excluded,
}

/// Prefix of a cover letter's message.
pub const DUMMY_MARKER: &[u8] = b"chaum-research/v1/dummy";

/// A cover letter's message: the marker and a random nonce. The cascade pads every message to
/// the same length, so a dummy item has the same size as a real one at every hop.
pub fn dummy_letter(nonce: &[u8; 32]) -> Vec<u8> {
    [DUMMY_MARKER, nonce.as_slice()].concat()
}

pub(crate) fn is_dummy(msg: &[u8]) -> bool {
    msg.len() == DUMMY_MARKER.len() + 32 && msg.starts_with(DUMMY_MARKER)
}

/// A roster the issuer has signed.
#[derive(Clone, Debug)]
pub struct SignedRoster {
    pub epoch: u32,
    /// Sorted pseudonym public keys.
    pub entries: Vec<Vec<u8>>,
    /// How many cover letters arrived. They are counted, never admitted.
    pub dummies: u32,
    /// How many applications the issuer accepted. Entries plus dummies must equal it: more shows
    /// added letters (PA-ISSUER).
    pub accepted: u32,
    pub sig: Vec<u8>,
}

impl SignedRoster {
    fn digest(epoch: u32, entries: &[Vec<u8>], dummies: u32, accepted: u32) -> [u8; 32] {
        sha256(&[
            b"chaum-research/v1/roster",
            &epoch.to_be_bytes(),
            &accepted.to_be_bytes(),
            &dummies.to_be_bytes(),
            &entries.concat(),
        ])
    }
}

/// Why a roster was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterError {
    BadSignature,
    /// Not later than the installed epoch.
    StaleEpoch,
    /// Entries plus dummies differ from the number of accepted applications.
    CountMismatch,
    /// A final item not addressed to the issuer, malformed, or a duplicate pseudonym or dummy.
    BadEntry,
}

/// The roster authority of M79/9 p. 5.
pub struct Issuer {
    signer: Signer,
    pub addr: [u8; ADDR_LEN],
    eligible: BTreeSet<PrincipalId>,
    revoked: BTreeSet<PrincipalId>,
    admitted: BTreeSet<PrincipalId>,
    excluded: BTreeSet<PrincipalId>,
    epoch: u32,
}

impl Issuer {
    /// An issuer with deterministic key material. **Test fixtures only.**
    pub fn fixture(label: &str, eligible: impl IntoIterator<Item = PrincipalId>) -> Self {
        let mut id = [0u8; 16];
        id.copy_from_slice(&crate::fixture(label, 1)[..16]);
        Issuer {
            signer: Signer::new(crate::fixture(label, 0), id),
            addr: crate::fixture(label, 2),
            eligible: eligible.into_iter().collect(),
            revoked: BTreeSet::new(),
            admitted: BTreeSet::new(),
            excluded: BTreeSet::new(),
            epoch: 1,
        }
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.signer.public_bytes()
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Takes effect from the next epoch's applications (CP4, one-epoch latency).
    pub fn revoke(&mut self, p: PrincipalId) {
        self.revoked.insert(p);
    }

    /// The principals admitted this epoch: the applicants a check window waits for.
    pub fn applicants(&self) -> BTreeSet<PrincipalId> {
        self.admitted.clone()
    }

    /// Starts the next epoch: new applications, nothing admitted yet, and no exclusions.
    pub fn next_epoch(&mut self) {
        self.epoch += 1;
        self.admitted.clear();
        self.excluded.clear();
    }

    /// Re-runs this epoch's registration after an expired window (policy P1 of
    /// `docs/research/non-checker-exclusion-study.md`): nothing admitted, and the `excluded`
    /// principals refused until [`Issuer::next_epoch`]. Senders must prepare fresh letters, and
    /// should use fresh keys and nonces (study E2, E3).
    pub fn rerun(&mut self, excluded: impl IntoIterator<Item = PrincipalId>) {
        self.admitted.clear();
        self.excluded.extend(excluded);
    }

    /// Decides on applications. Returns the letters to mail as one batch, and the refusals.
    pub fn admit(
        &mut self,
        apps: Vec<Application>,
    ) -> (Vec<Vec<u8>>, Vec<(PrincipalId, AdmitReject)>) {
        let mut letters = Vec::new();
        let mut refused = Vec::new();
        for a in apps {
            let r = if !self.eligible.contains(&a.principal) {
                Some(AdmitReject::NotEligible)
            } else if self.revoked.contains(&a.principal) {
                Some(AdmitReject::Revoked)
            } else if self.excluded.contains(&a.principal) {
                Some(AdmitReject::Excluded)
            } else if self.admitted.contains(&a.principal) {
                Some(AdmitReject::AlreadyAdmitted)
            } else {
                None
            };
            match r {
                Some(r) => refused.push((a.principal, r)),
                None => {
                    self.admitted.insert(a.principal);
                    letters.push(a.letter);
                }
            }
        }
        (letters, refused)
    }

    /// Builds and signs the roster from the cascade's final outputs.
    pub fn publish_roster(&mut self, finals: &[Vec<u8>]) -> Result<SignedRoster, RosterError> {
        let mut entries = BTreeSet::new();
        let mut dummies = BTreeSet::new();
        for f in finals {
            let (a, msg) = cascade::decode_final(f).map_err(|_| RosterError::BadEntry)?;
            if a != self.addr {
                return Err(RosterError::BadEntry);
            }
            let fresh = if is_dummy(&msg) {
                dummies.insert(msg)
            } else {
                sig::key_identifier(&msg).is_ok() && entries.insert(msg)
            };
            if !fresh {
                return Err(RosterError::BadEntry);
            }
        }
        let accepted = self.admitted.len() as u32;
        let dummies = dummies.len() as u32;
        if entries.len() as u32 + dummies != accepted {
            return Err(RosterError::CountMismatch);
        }
        let entries: Vec<Vec<u8>> = entries.into_iter().collect();
        let (_, s) = self
            .signer
            .sign(&SignedRoster::digest(self.epoch, &entries, dummies, accepted))
            .map_err(|_| RosterError::BadSignature)?;
        Ok(SignedRoster { epoch: self.epoch, entries, dummies, accepted, sig: s })
    }
}

/// Why an action was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoRoster,
    WrongEpoch,
    /// The pseudonym is not in the installed roster (CP3).
    NotInRoster,
    /// This `(pseudonym, nonce)` was already accepted (CP5).
    Replay,
    BadSignature,
    /// The signature's leaf is not the stated nonce.
    NonceMismatch,
}

/// The isolated authority check. It sees only the issuer-signed roster and the signed action,
/// never a mix, a relayer or a transport artefact (design rule R-SEP).
pub trait AuthorityVerifier {
    fn verify_and_consume(&mut self, a: &SignedAction) -> Result<(), Refusal>;
}

/// The roster-based verifier.
pub struct RosterVerifier {
    issuer_pub: Vec<u8>,
    epoch: Option<u32>,
    roster: BTreeSet<Vec<u8>>,
    consumed: HashSet<(Vec<u8>, u32)>,
}

impl RosterVerifier {
    pub fn new(issuer_pub: Vec<u8>) -> Self {
        RosterVerifier {
            issuer_pub,
            epoch: None,
            roster: BTreeSet::new(),
            consumed: HashSet::new(),
        }
    }

    /// Installs a roster whose check window closed clean (PA-WINDOW).
    pub fn install_checked(&mut self, r: &crate::window::CheckedRoster) -> Result<(), RosterError> {
        self.install(r.roster())
    }

    /// Installs a later roster. Every pseudonym of earlier rosters loses its authority.
    ///
    /// This is the **unchecked** path: it does not wait for a check window, so a roster with a
    /// key substituted by a corrupt mix installs (S23, TLA+ `PR_Bug_InstallEarly`). Use
    /// [`RosterVerifier::install_checked`]. Kept so that the earlier tests are unchanged.
    pub fn install(&mut self, r: &SignedRoster) -> Result<(), RosterError> {
        if self.epoch.is_some_and(|e| r.epoch <= e) {
            return Err(RosterError::StaleEpoch);
        }
        if r.entries.len() as u64 + r.dummies as u64 != r.accepted as u64 {
            return Err(RosterError::CountMismatch);
        }
        let d = SignedRoster::digest(r.epoch, &r.entries, r.dummies, r.accepted);
        if sig::verify(&self.issuer_pub, &d, &r.sig).is_err() {
            return Err(RosterError::BadSignature);
        }
        self.epoch = Some(r.epoch);
        self.roster = r.entries.iter().cloned().collect();
        Ok(())
    }
}

impl AuthorityVerifier for RosterVerifier {
    fn verify_and_consume(&mut self, a: &SignedAction) -> Result<(), Refusal> {
        let e = self.epoch.ok_or(Refusal::NoRoster)?;
        if a.epoch != e {
            return Err(Refusal::WrongEpoch);
        }
        if !self.roster.contains(&a.pseudonym) {
            return Err(Refusal::NotInRoster);
        }
        if self.consumed.contains(&(a.pseudonym.clone(), a.nonce)) {
            return Err(Refusal::Replay);
        }
        let q = sig::verify(
            &a.pseudonym,
            &action_digest(a.epoch, &a.pseudonym, a.nonce, &a.body),
            &a.sig,
        )
        .map_err(|_| Refusal::BadSignature)?;
        if q != a.nonce {
            return Err(Refusal::NonceMismatch);
        }
        self.consumed.insert((a.pseudonym.clone(), a.nonce));
        Ok(())
    }
}
