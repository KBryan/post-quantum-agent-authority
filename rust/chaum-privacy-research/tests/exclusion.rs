//! Excluding non-checkers after an expired window (`docs/research/non-checker-exclusion-study.md`
//! XH1–XH5): policy P1, a re-run of the epoch without the principals left unchecked.

use chaum_privacy_research::cascade::{
    decode_final, encode_final, fixture_cascade, prepare, route, Behaviour, Mix, MixPublic,
    Prepared, Reject,
};
use chaum_privacy_research::roster::{
    dummy_letter, AdmitReject, Application, AuthorityVerifier, Issuer, Pseudonym, RosterVerifier,
    SignedRoster, DUMMY_MARKER,
};
use chaum_privacy_research::window::{
    check_inclusion, CheckWindow, DeadlinePolicy, HopLists, Inclusion, WindowError,
};
use std::collections::BTreeSet;

const DEADLINE: u64 = 10;

/// What a principal sends in one run.
#[derive(Clone)]
enum Letter {
    /// A real registration with the pseudonym derived from this label.
    Real(String),
    /// A cover letter with this nonce.
    Cover([u8; 32]),
}

/// One epoch: the cascade and the issuer persist across its runs, as do the mixes' replay caches.
struct Epoch {
    label: String,
    mixes: Vec<Mix>,
    route: Vec<MixPublic>,
    issuer: Issuer,
    sybil: Pseudonym,
}

/// One registration run within an epoch.
struct Run {
    roster: SignedRoster,
    hops: Vec<HopLists>,
    mailed: Vec<Vec<u8>>,
    finals: Vec<Vec<u8>>,
    applicants: BTreeSet<u32>,
    senders: Vec<(u32, Prepared, Option<Pseudonym>)>,
    refused: Vec<(u32, AdmitReject)>,
}

fn epoch(label: &str, n: u32) -> Epoch {
    let mixes = fixture_cascade(3, label);
    let route = route(&mixes);
    Epoch {
        label: label.to_string(),
        mixes,
        route,
        issuer: Issuer::fixture(&format!("{label}/issuer"), 0..n),
        sybil: Pseudonym::fixture(&format!("{label}/mix-own")),
    }
}

impl Epoch {
    /// Every principal in `letters` applies. If `attack = Some(victim)`, the last mix replaces the
    /// victim's final item with its own pseudonym key.
    fn run(&mut self, letters: &[(u32, Letter)], attack: Option<u32>) -> Run {
        let mut apps = Vec::new();
        let mut prepared = Vec::new();
        for (p, l) in letters {
            let (msg, ps) = match l {
                Letter::Real(k) => {
                    let ps = Pseudonym::fixture(&format!("{}/{k}", self.label));
                    (ps.public_bytes(), Some(ps))
                }
                Letter::Cover(nonce) => (dummy_letter(nonce), None),
            };
            let prep = prepare(&self.route, &self.issuer.addr, &msg).unwrap();
            apps.push(Application { principal: *p, letter: prep.layers[0].clone() });
            prepared.push((*p, prep, ps));
        }
        let (mailed, refused) = self.issuer.admit(apps);
        let applicants = self.issuer.applicants();
        let senders: Vec<_> =
            prepared.into_iter().filter(|(p, _, _)| applicants.contains(p)).collect();
        let last = self.route.len() - 1;
        let mut cur = mailed.clone();
        let mut hops = Vec::new();
        for (h, m) in self.mixes.iter_mut().enumerate() {
            let behaviour = match attack {
                Some(victim) if h == last => {
                    let (_, prep, _) = senders.iter().find(|(p, _, _)| *p == victim).unwrap();
                    let index = cur.iter().position(|x| *x == prep.layers[h]).unwrap();
                    let with = encode_final(&self.issuer.addr, &self.sybil.public_bytes()).unwrap();
                    Behaviour::ReplaceOutput { index, with }
                }
                _ => Behaviour::Honest,
            };
            let out = m.process(&cur, behaviour).unwrap();
            assert!(out.rejected.is_empty(), "a mix refused an item");
            hops.push(HopLists { accepted: out.accepted, outputs: out.output_list });
            cur = out.outputs;
        }
        let roster = self.issuer.publish_roster(&cur).unwrap();
        Run { roster, hops, mailed, finals: cur, applicants, senders, refused }
    }

    /// A fail-closed window in which only `present` check, closed at the deadline.
    fn window(&self, r: &Run, present: &[u32]) -> CheckWindow {
        self.window_with(r, present, DeadlinePolicy::FailClosed)
    }

    /// As [`Epoch::window`], under the given deadline policy.
    fn window_with(&self, r: &Run, present: &[u32], policy: DeadlinePolicy) -> CheckWindow {
        let mut w = CheckWindow::open(
            r.roster.clone(),
            &self.route,
            r.hops.clone(),
            &r.mailed,
            &r.finals,
            r.applicants.clone(),
        )
        .unwrap()
        .with_deadline(DEADLINE, policy);
        for (p, prep, _) in &r.senders {
            if present.contains(p) {
                match check_inclusion(w.hops(), prep) {
                    Inclusion::Present => w.confirm(*p).unwrap(),
                    Inclusion::Missing(rc) => w.receipt(*p, &rc).unwrap(),
                    Inclusion::NotAccepted => panic!("not accepted"),
                }
            }
        }
        w.advance_to(DEADLINE);
        w
    }
}

/// Principals `0..n`, those in `cover` sending dummies; `tag` makes keys and nonces fresh per run.
fn letters(n: u32, cover: &[u32], tag: &str) -> Vec<(u32, Letter)> {
    (0..n)
        .map(|p| {
            let l = if cover.contains(&p) {
                let mut nonce = [p as u8; 32];
                nonce[..tag.len()].copy_from_slice(tag.as_bytes());
                Letter::Cover(nonce)
            } else {
                Letter::Real(format!("{tag}/ps{p}"))
            };
            (p, l)
        })
        .collect()
}

/// What the last mix sees: `(entries, dummies)` among the final items.
fn last_mix_counts(r: &Run) -> (usize, usize) {
    let d =
        r.finals.iter().filter(|f| decode_final(f).unwrap().1.starts_with(DUMMY_MARKER)).count();
    (r.finals.len() - d, d)
}

/// XH1: P1 liveness. Each expiry excludes its non-checkers, and runs per epoch never exceed the
/// number of distinct non-checkers plus one.
#[test]
fn excluded_non_checkers_let_the_rerun_install() {
    let mut e = epoch("ex-live", 5);
    let mut runs = 0;
    let mut non_checkers = BTreeSet::new();

    // Run 1: cover sender 3 is honestly absent; real sender 4 refuses to check.
    let r1 = e.run(&letters(5, &[1, 3], "r1"), None);
    runs += 1;
    let w = e.window(&r1, &[0, 1, 2]);
    let out = w.non_checkers();
    assert_eq!(out, BTreeSet::from([3, 4]));
    assert_eq!(w.close().err(), Some(WindowError::Expired { unchecked: 2 }));
    non_checkers.extend(out.iter().copied());
    e.issuer.rerun(out);

    // Run 2: everyone applies again; 3 and 4 are refused. Now 2 does not check.
    let r2 = e.run(&letters(5, &[1, 3], "r2"), None);
    runs += 1;
    assert_eq!(r2.refused, vec![(3, AdmitReject::Excluded), (4, AdmitReject::Excluded)]);
    assert_eq!(r2.applicants, BTreeSet::from([0, 1, 2]));
    let w = e.window(&r2, &[0, 1]);
    let out = w.non_checkers();
    assert_eq!(out, BTreeSet::from([2]));
    assert!(w.close().is_err());
    non_checkers.extend(out.iter().copied());
    e.issuer.rerun(out);

    // Run 3: the earlier exclusions still hold; everyone left checks, and the roster installs.
    let mut r3 = e.run(&letters(5, &[1, 3], "r3"), None);
    runs += 1;
    assert_eq!(r3.applicants, BTreeSet::from([0, 1]));
    let checked = e.window(&r3, &[0, 1]).close().unwrap();
    assert!(runs <= non_checkers.len() + 1);
    let mut v = RosterVerifier::new(e.issuer.public_bytes());
    v.install_checked(&checked).unwrap();
    let a = r3.senders[0].2.as_mut().unwrap().sign_action(e.issuer.epoch(), b"act").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()));

    // P1 lasts one epoch: the next epoch admits everyone.
    e.issuer.next_epoch();
    let apps: Vec<_> =
        (0..5).map(|p| Application { principal: p, letter: vec![p as u8] }).collect();
    let (_, refused) = e.issuer.admit(apps);
    assert!(refused.is_empty());
}

/// XH2: a swap in the re-run is still discarded, and a discard excludes nobody.
#[test]
fn rerun_swap_is_still_discarded() {
    let mut e = epoch("ex-swap", 4);
    let r1 = e.run(&letters(4, &[1], "r1"), None);
    let w = e.window(&r1, &[0, 1, 2]);
    let out = w.non_checkers();
    assert_eq!(out, BTreeSet::from([3]));
    e.issuer.rerun(out);

    let r2 = e.run(&letters(4, &[1], "r2"), Some(0));
    assert!(r2.roster.entries.contains(&e.sybil.public_bytes()), "the issuer signed the Sybil");
    let w = e.window(&r2, &[0, 1, 2]);
    assert!(w.non_checkers().is_empty());
    assert_eq!(w.close().err(), Some(WindowError::Discarded { hop: 2 }));
}

/// XH3: only an expired window names non-checkers.
#[test]
fn only_an_expired_window_names_non_checkers() {
    // Discarded: 0 proves the swap, 2 is absent, and the deadline has passed.
    let mut e = epoch("ex-only-d", 3);
    let r = e.run(&letters(3, &[1], "r1"), Some(0));
    let w = e.window(&r, &[0, 1]);
    assert!(w.non_checkers().is_empty());
    assert_eq!(w.close().err(), Some(WindowError::Discarded { hop: 2 }));

    // Still open: before the deadline, an absent applicant is not yet a non-checker.
    let mut e = epoch("ex-only-o", 3);
    let r = e.run(&letters(3, &[1], "r1"), None);
    let open = || {
        CheckWindow::open(
            r.roster.clone(),
            &e.route,
            r.hops.clone(),
            &r.mailed,
            &r.finals,
            r.applicants.clone(),
        )
        .unwrap()
    };
    let mut w = open().with_deadline(DEADLINE, DeadlinePolicy::FailClosed);
    w.advance_to(DEADLINE - 1);
    assert!(w.non_checkers().is_empty());
    w.advance_to(DEADLINE);
    assert_eq!(w.non_checkers(), BTreeSet::from([0, 1, 2]));

    // No deadline: the window never expires, so nobody is named.
    let mut w = open();
    w.advance_to(u64::MAX);
    assert!(w.non_checkers().is_empty());
}

/// XH4 (E2): with every other applicant keeping its choice, the count difference between the
/// expired run and the re-run reveals whether the excluded principal was real or cover.
#[test]
fn rerun_counts_reveal_the_excluded_status() {
    for (absent, want) in [(2u32, (1usize, 0usize)), (3, (0, 1))] {
        let mut e = epoch(&format!("ex-status-{absent}"), 4);
        let r1 = e.run(&letters(4, &[1, 3], "r1"), None);
        let present: Vec<u32> = (0..4).filter(|p| *p != absent).collect();
        let w = e.window(&r1, &present);
        let out = w.non_checkers();
        assert_eq!(out, BTreeSet::from([absent]));
        e.issuer.rerun(out);
        let r2 = e.run(&letters(4, &[1, 3], "r2"), None);
        let (c1, c2) = (last_mix_counts(&r1), last_mix_counts(&r2));
        assert_eq!((c1.0 - c2.0, c1.1 - c2.1), want);
        // The signed rosters publish the same counts.
        assert_eq!((r1.roster.entries.len(), r1.roster.dummies as usize), c1);
        assert_eq!((r2.roster.entries.len(), r2.roster.dummies as usize), c2);
    }
}

/// XH5 (E3): reused keys link the excluded sender to its key; fresh keys do not. Re-sending the
/// same onion is refused by the mix's replay cache, so the layers are fresh either way.
#[test]
fn reused_keys_link_the_excluded_sender() {
    let mut e = epoch("ex-keys", 4);
    let first = letters(4, &[1, 3], "r1");
    let r1 = e.run(&first, None);
    let w = e.window(&r1, &[0, 1, 3]);
    e.issuer.rerun(w.non_checkers());
    let excluded_key = r1.senders.iter().find(|(p, _, _)| *p == 2).unwrap().2.as_ref().unwrap();
    let excluded_key = excluded_key.public_bytes();

    // Reused: principal 0 wraps the same key again (fresh onion layers).
    let reused = e.run(&first, None);
    let gone: BTreeSet<_> =
        r1.roster.entries.iter().filter(|k| !reused.roster.entries.contains(k)).collect();
    assert_eq!(gone, BTreeSet::from([&excluded_key]));

    // Fresh: no entry of the expired roster appears in the re-run.
    e.issuer.rerun([]);
    let fresh = e.run(&letters(4, &[1, 3], "r3"), None);
    assert!(r1.roster.entries.iter().all(|k| !fresh.roster.entries.contains(k)));

    // The identical onion is refused at hop 0.
    let out = e.mixes[0].process(&r1.mailed[..1], Behaviour::Honest).unwrap();
    assert!(matches!(out.rejected.as_slice(), [(0, Reject::Replay)]));
}

/// Exclusion alternatives (`docs/research/exclusion-alternatives-study.md` AH1): H-b, fail open up
/// to `b` unchecked and P1 above it. Within the bound, an absent real sender keeps its pseudonym;
/// above it, the unchecked are excluded and the re-run installs.
#[test]
fn hybrid_keeps_an_absentee_within_the_bound() {
    let hybrid = DeadlinePolicy::FailOpen { max_unchecked: 1 };

    // Within the bound: real sender 2 is absent. The roster installs with one unchecked letter.
    let mut e = epoch("hy-within", 4);
    let mut r = e.run(&letters(4, &[1], "r1"), None);
    let checked = e.window_with(&r, &[0, 1, 3], hybrid).close().unwrap();
    assert_eq!(checked.unchecked(), 1);
    let mut v = RosterVerifier::new(e.issuer.public_bytes());
    v.install_checked(&checked).unwrap();
    let (p, _, ps) = &mut r.senders[2];
    assert_eq!(*p, 2);
    let a = ps.as_mut().unwrap().sign_action(e.issuer.epoch(), b"later").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()), "the absentee keeps its pseudonym");

    // Above the bound: real senders 2 and 3 are absent. The window expires and names both.
    let mut e = epoch("hy-above", 4);
    let r1 = e.run(&letters(4, &[1], "r1"), None);
    let w = e.window_with(&r1, &[0, 1], hybrid);
    let out = w.non_checkers();
    assert_eq!(out, BTreeSet::from([2, 3]));
    assert_eq!(w.close().err(), Some(WindowError::Expired { unchecked: 2 }));
    e.issuer.rerun(out);
    let r2 = e.run(&letters(4, &[1], "r2"), None);
    assert_eq!(r2.applicants, BTreeSet::from([0, 1]));
    let checked = e.window_with(&r2, &[0, 1], hybrid).close().unwrap();
    assert_eq!(checked.unchecked(), 0);
    RosterVerifier::new(e.issuer.public_bytes()).install_checked(&checked).unwrap();
}
