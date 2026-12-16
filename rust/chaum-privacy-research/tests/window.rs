//! The roster check window (`docs/research/check-window-study.md` WH1–WH7) and its deadline
//! (`docs/research/window-deadline-study.md` DH1–DH4).

use chaum_privacy_research::cascade::{
    decode_final, encode_final, fixture_cascade, prepare, route, Behaviour, Mix, MixPublic,
    Prepared,
};
use chaum_privacy_research::roster::{
    dummy_letter, Application, AuthorityVerifier, Issuer, Pseudonym, Refusal, RosterVerifier,
    SignedRoster, DUMMY_MARKER,
};
use chaum_privacy_research::window::{
    check_inclusion, CheckWindow, DeadlinePolicy, HopLists, Inclusion, Receipt, WindowError,
};

/// One registration round, with everything a window and a sender need.
struct Round {
    route: Vec<MixPublic>,
    issuer: Issuer,
    mixes: Vec<Mix>,
    roster: SignedRoster,
    hops: Vec<HopLists>,
    mailed: Vec<Vec<u8>>,
    finals: Vec<Vec<u8>>,
    /// (principal, what it prepared, its pseudonym if real)
    senders: Vec<(u32, Prepared, Option<Pseudonym>)>,
    sybil: Pseudonym,
}

/// Principals `0..n` apply; those in `cover` send dummies. If `attack = Some((hop, victim))`, the
/// mix at `hop` replaces the victim's item with one carrying the mix's own pseudonym key.
fn round(label: &str, n: u32, cover: &[u32], attack: Option<(usize, u32)>) -> Round {
    let mut mixes = fixture_cascade(3, label);
    let r = route(&mixes);
    let mut issuer = Issuer::fixture(&format!("{label}/issuer"), 0..n);
    let mut senders = Vec::new();
    let mut apps = Vec::new();
    for p in 0..n {
        let (msg, ps) = if cover.contains(&p) {
            (dummy_letter(&[p as u8; 32]), None)
        } else {
            let ps = Pseudonym::fixture(&format!("{label}/ps{p}"));
            (ps.public_bytes(), Some(ps))
        };
        let prep = prepare(&r, &issuer.addr, &msg).unwrap();
        apps.push(Application { principal: p, letter: prep.layers[0].clone() });
        senders.push((p, prep, ps));
    }
    let (mailed, refused) = issuer.admit(apps);
    assert!(refused.is_empty());
    let sybil = Pseudonym::fixture(&format!("{label}/mix-own"));
    let mut cur = mailed.clone();
    let mut hops = Vec::new();
    for (h, m) in mixes.iter_mut().enumerate() {
        let behaviour = match attack {
            Some((ah, victim)) if ah == h => {
                let target = &senders[victim as usize].1.layers[h];
                let index = cur.iter().position(|x| x == target).expect("victim at hop");
                let with = if h + 1 == r.len() {
                    encode_final(&issuer.addr, &sybil.public_bytes()).unwrap()
                } else {
                    prepare(&r[h + 1..], &issuer.addr, &sybil.public_bytes()).unwrap().layers[0]
                        .clone()
                };
                Behaviour::ReplaceOutput { index, with }
            }
            _ => Behaviour::Honest,
        };
        let out = m.process(&cur, behaviour).unwrap();
        hops.push(HopLists { accepted: out.accepted, outputs: out.output_list });
        cur = out.outputs;
    }
    let roster = issuer.publish_roster(&cur).unwrap();
    Round { route: r, issuer, mixes, roster, hops, mailed, finals: cur, senders, sybil }
}

fn open(r: &Round) -> CheckWindow {
    CheckWindow::open(
        r.roster.clone(),
        &r.route,
        r.hops.clone(),
        &r.mailed,
        &r.finals,
        r.issuer.applicants(),
    )
    .unwrap()
}

/// Every sender checks and reports. Returns the receipts' hops.
fn everyone_checks(r: &Round, w: &mut CheckWindow) -> Vec<usize> {
    let mut hops = Vec::new();
    for (p, prep, _) in &r.senders {
        match check_inclusion(w.hops(), prep) {
            Inclusion::Present => w.confirm(*p).unwrap(),
            Inclusion::Missing(rc) => {
                hops.push(rc.hop);
                w.receipt(*p, &rc).unwrap();
            }
            Inclusion::NotAccepted => panic!("letter not accepted at hop 0"),
        }
    }
    hops
}

/// WH1.
#[test]
fn honest_round_installs_after_every_check() {
    let mut r = round("win-ok", 4, &[1, 3], None);
    assert_eq!((r.roster.entries.len(), r.roster.dummies), (2, 2));
    let mut w = open(&r);
    assert!(everyone_checks(&r, &mut w).is_empty());
    let checked = w.close().unwrap();
    let mut v = RosterVerifier::new(r.issuer.public_bytes());
    assert_eq!(v.install_checked(&checked), Ok(()));
    let a = r.senders[0].2.as_mut().unwrap().sign_action(r.issuer.epoch(), b"act").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()));
}

fn assert_discarded_and_sybil_refused(mut r: Round, want_hop: usize) {
    assert!(r.roster.entries.contains(&r.sybil.public_bytes()), "the issuer signed the Sybil");
    let mut w = open(&r);
    assert_eq!(everyone_checks(&r, &mut w), vec![want_hop]);
    assert_eq!(w.close().err(), Some(WindowError::Discarded { hop: want_hop }));
    // Nothing was installed, so the Sybil has no authority.
    let mut v = RosterVerifier::new(r.issuer.public_bytes());
    let a = r.sybil.sign_action(r.issuer.epoch(), b"sybil").unwrap();
    assert_eq!(v.verify_and_consume(&a), Err(Refusal::NoRoster));
    // Contrast: the unchecked install path would have let it act (S23).
    v.install(&r.roster).unwrap();
    let a = r.sybil.sign_action(r.issuer.epoch(), b"sybil 2").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()));
}

/// WH2 (S21).
#[test]
fn last_mix_swaps_dummy_and_window_discards() {
    assert_discarded_and_sybil_refused(round("win-dummy", 3, &[1, 2], Some((2, 1))), 2);
}

/// WH3 (S22).
#[test]
fn last_mix_swaps_real_letter_and_window_discards() {
    assert_discarded_and_sybil_refused(round("win-real", 3, &[2], Some((2, 0))), 2);
}

/// WH4.
#[test]
fn middle_mix_swap_is_located_and_proven() {
    assert_discarded_and_sybil_refused(round("win-mid", 3, &[1, 2], Some((1, 2))), 1);
}

/// WH5 (PA-WINDOW).
#[test]
fn window_waits_for_every_sender() {
    let r = round("win-wait", 3, &[1], None);
    let mut w = open(&r);
    w.confirm(0).unwrap();
    w.confirm(2).unwrap();
    let w2 = open(&r);
    assert_eq!(w2.close().err(), Some(WindowError::StillOpen(3)));
    assert_eq!(w.close().err(), Some(WindowError::StillOpen(1)));
}

/// WH6.
#[test]
fn false_receipt_and_bad_checks_are_refused() {
    let r = round("win-false", 3, &[1], None);
    let mut w = open(&r);
    // A receipt for an item that was output proves nothing.
    let (p, prep, _) = &r.senders[1];
    let fake = Receipt { hop: 2, m: prep.ms[2], expected: prep.layers[3].clone() };
    assert_eq!(w.receipt(*p, &fake), Err(WindowError::InvalidReceipt));
    let bad_hop = Receipt { hop: 9, m: prep.ms[2], expected: prep.layers[3].clone() };
    assert_eq!(w.receipt(*p, &bad_hop), Err(WindowError::InvalidReceipt));
    assert_eq!(w.confirm(7), Err(WindowError::UnknownPrincipal));
    w.confirm(0).unwrap();
    assert_eq!(w.confirm(0), Err(WindowError::AlreadyChecked));
    w.confirm(1).unwrap();
    w.confirm(2).unwrap();
    assert!(w.close().is_ok(), "no discard after refused receipts");
}

/// WH7.
#[test]
fn inconsistent_evidence_is_refused() {
    let r = round("win-bad", 3, &[1], None);
    let apps = r.issuer.applicants();
    let try_open =
        |roster: SignedRoster, hops: Vec<HopLists>, mailed: &[Vec<u8>], finals: &[Vec<u8>]| {
            CheckWindow::open(roster, &r.route, hops, mailed, finals, apps.clone()).err()
        };
    // A hop's output list swapped for the next hop's: wrong signer.
    let mut hops = r.hops.clone();
    hops[1].outputs = r.hops[2].outputs.clone();
    assert_eq!(
        try_open(r.roster.clone(), hops, &r.mailed, &r.finals),
        Some(WindowError::BadList(1))
    );
    // A mailed letter left out: the chain breaks at hop 0.
    assert_eq!(
        try_open(r.roster.clone(), r.hops.clone(), &r.mailed[1..], &r.finals),
        Some(WindowError::BrokenChain)
    );
    // A final item left out: the chain breaks at the end.
    assert_eq!(
        try_open(r.roster.clone(), r.hops.clone(), &r.mailed, &r.finals[1..]),
        Some(WindowError::BrokenChain)
    );
    // A roster that does not match the finals.
    let mut wrong = r.roster.clone();
    wrong.entries[0] = r.sybil.public_bytes();
    assert_eq!(
        try_open(wrong, r.hops.clone(), &r.mailed, &r.finals),
        Some(WindowError::RosterMismatch)
    );
    let mut wrong = r.roster.clone();
    wrong.dummies += 1;
    assert_eq!(
        try_open(wrong, r.hops.clone(), &r.mailed, &r.finals),
        Some(WindowError::RosterMismatch)
    );
    // Applicants that do not match the roster's count.
    let mut fewer = apps.clone();
    fewer.pop_last();
    assert_eq!(
        CheckWindow::open(r.roster.clone(), &r.route, r.hops.clone(), &r.mailed, &r.finals, fewer)
            .err(),
        Some(WindowError::CountMismatch)
    );
    // Too few hops.
    assert_eq!(
        try_open(r.roster.clone(), r.hops[..2].to_vec(), &r.mailed, &r.finals),
        Some(WindowError::BrokenChain)
    );
}

/// WH7, middle link (added after mutant W1 survived at `e702724`). Mix 1's lists from another
/// batch verify under its key, but they are not the lists of this registration: the window
/// must refuse them rather than check senders against them.
#[test]
fn lists_from_another_batch_break_the_chain() {
    let mut r = round("win-splice", 3, &[1], None);
    let other = prepare(&r.route, &r.issuer.addr, b"another batch").unwrap();
    let out = r.mixes[1].process(&[other.layers[1].clone()], Behaviour::Honest).unwrap();
    let mut hops = r.hops.clone();
    hops[1] = HopLists { accepted: out.accepted, outputs: out.output_list };
    assert_eq!(
        CheckWindow::open(
            r.roster.clone(),
            &r.route,
            hops,
            &r.mailed,
            &r.finals,
            r.issuer.applicants()
        )
        .err(),
        Some(WindowError::BrokenChain)
    );
}

// ───────────────────── deadline (window-deadline-study.md DH1–DH4) ─────────────────────

/// A window with a deadline at 10, where `present` confirm at time 0.
fn with_deadline(r: &Round, policy: DeadlinePolicy, present: &[u32]) -> CheckWindow {
    let mut w = open(r).with_deadline(10, policy);
    for (p, prep, _) in &r.senders {
        if present.contains(p) {
            match check_inclusion(w.hops(), prep) {
                Inclusion::Present => w.confirm(*p).unwrap(),
                Inclusion::Missing(rc) => w.receipt(*p, &rc).unwrap(),
                Inclusion::NotAccepted => panic!("not accepted"),
            }
        }
    }
    w
}

/// DH1.
#[test]
fn fail_closed_expires_with_an_absent_applicant() {
    let r = round("dl-closed", 3, &[1], None);
    let mut before = with_deadline(&r, DeadlinePolicy::FailClosed, &[0, 2]);
    before.advance_to(9);
    assert_eq!(before.close().err(), Some(WindowError::StillOpen(1)));
    let mut after = with_deadline(&r, DeadlinePolicy::FailClosed, &[0, 2]);
    after.advance_to(10);
    assert_eq!(after.close().err(), Some(WindowError::Expired { unchecked: 1 }));
    // Everyone present: the deadline changes nothing.
    let mut all = with_deadline(&r, DeadlinePolicy::FailClosed, &[0, 1, 2]);
    all.advance_to(10);
    assert_eq!(all.close().unwrap().unchecked(), 0);
}

/// DH2.
#[test]
fn fail_open_installs_within_the_bound_only() {
    let r = round("dl-open", 3, &[1], None);
    let policy = DeadlinePolicy::FailOpen { max_unchecked: 1 };
    let mut one = with_deadline(&r, policy, &[0, 2]);
    one.advance_to(10);
    let checked = one.close().unwrap();
    assert_eq!(checked.unchecked(), 1);
    let mut v = RosterVerifier::new(r.issuer.public_bytes());
    assert_eq!(v.install_checked(&checked), Ok(()));
    let mut two = with_deadline(&r, policy, &[0]);
    two.advance_to(10);
    assert_eq!(two.close().err(), Some(WindowError::Expired { unchecked: 2 }));
    // Before the deadline, fail open still waits.
    let mut early = with_deadline(&r, policy, &[0, 2]);
    early.advance_to(9);
    assert_eq!(early.close().err(), Some(WindowError::StillOpen(1)));
}

/// DH3.
#[test]
fn late_checks_refused_and_early_receipt_still_discards() {
    let r = round("dl-late", 3, &[1], None);
    let mut w = with_deadline(&r, DeadlinePolicy::FailOpen { max_unchecked: 3 }, &[0]);
    w.advance_to(10);
    assert_eq!(w.confirm(2), Err(WindowError::TooLate));
    // The clock never goes back, so a stale time cannot reopen the window (mutant D7).
    w.advance_to(5);
    assert_eq!(w.confirm(2), Err(WindowError::TooLate));
    let (_, prep, _) = &r.senders[1];
    let rc = Receipt { hop: 2, m: prep.ms[2], expected: prep.layers[3].clone() };
    assert_eq!(w.receipt(1, &rc), Err(WindowError::TooLate));

    // The last mix swaps principal 0's letter; 0 is present and proves it before the deadline.
    let r = round("dl-early", 3, &[1], Some((2, 0)));
    let mut w = with_deadline(&r, DeadlinePolicy::FailOpen { max_unchecked: 2 }, &[0]);
    w.advance_to(10);
    assert_eq!(w.close().err(), Some(WindowError::Discarded { hop: 2 }));
}

/// DH4: the residual risk of fail open. The last mix sees final items in plaintext, so it can
/// tell dummies from keys, and it swaps the dummy of a cover sender who is absent.
#[test]
fn fail_open_admits_a_sybil_through_an_absent_dummy() {
    let honest = round("dl-see", 3, &[1], None);
    let visible = honest
        .finals
        .iter()
        .filter(|f| decode_final(f).unwrap().1.starts_with(DUMMY_MARKER))
        .count();
    assert_eq!(visible as u32, honest.roster.dummies, "the last mix can see which are dummies");

    let mut r = round("dl-sybil", 3, &[1], Some((2, 1)));
    let mut w = with_deadline(&r, DeadlinePolicy::FailOpen { max_unchecked: 1 }, &[0, 2]);
    w.advance_to(10);
    let checked = w.close().expect("fail open installs");
    assert_eq!(checked.unchecked(), 1);
    let mut v = RosterVerifier::new(r.issuer.public_bytes());
    v.install_checked(&checked).unwrap();
    let a = r.sybil.sign_action(r.issuer.epoch(), b"sybil").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()), "the Sybil acts: the residual risk");

    // Fail closed refuses the same roster.
    let mut w = with_deadline(&r, DeadlinePolicy::FailClosed, &[0, 2]);
    w.advance_to(10);
    assert_eq!(w.close().err(), Some(WindowError::Expired { unchecked: 1 }));
}
