//! Dummy-letter cover registration (`docs/research/cover-cost-study.md` CH2, CH5, CH6).

use chaum_privacy_research::cascade::{
    self, encode_final, fixture_cascade, prepare, proves_drop, route, Behaviour, Prepared,
};
use chaum_privacy_research::roster::{
    apply, dummy_letter, Application, Issuer, Pseudonym, RosterError, RosterVerifier,
};
use chaum_privacy_research::sha256;

/// A cover application: the principal keeps its layer randomness so it can prove a drop later.
fn cover(
    principal: u32,
    r: &[cascade::MixPublic],
    issuer: &Issuer,
    nonce: u8,
) -> (Application, Prepared) {
    let p = prepare(r, &issuer.addr, &dummy_letter(&[nonce; 32])).unwrap();
    (Application { principal, letter: p.layers[0].clone() }, p)
}

/// CH2: two real principals and three cover principals. Only the real pseudonyms reach the
/// roster, the count check holds, and every letter has the same size at every hop.
#[test]
fn dummies_are_counted_and_never_admitted() {
    let mut mixes = fixture_cascade(3, "cover");
    let r = route(&mixes);
    let mut issuer = Issuer::fixture("cover/issuer", 0..5);
    let real: Vec<_> =
        (0..2).map(|i| Pseudonym::fixture(&format!("cover/ps{i}")).public_bytes()).collect();
    let mut apps: Vec<_> = real
        .iter()
        .enumerate()
        .map(|(i, p)| apply(i as u32, &r, &issuer.addr, p).unwrap())
        .collect();
    for c in 2..5 {
        apps.push(cover(c, &r, &issuer, c as u8).0);
    }
    let len0 = apps[0].letter.len();
    assert!(apps.iter().all(|a| a.letter.len() == len0), "a dummy letter differs in size");
    let (letters, refused) = issuer.admit(apps);
    assert!(refused.is_empty());
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    let roster = issuer.publish_roster(&finals).unwrap();
    assert_eq!((roster.entries.len(), roster.dummies, roster.accepted), (2, 3, 5));
    let mut want = real.clone();
    want.sort();
    assert_eq!(roster.entries, want);
    let mut v = RosterVerifier::new(issuer.public_bytes());
    assert_eq!(v.install(&roster), Ok(()));

    // A roster whose dummy count was altered no longer verifies.
    let mut forged = roster.clone();
    forged.dummies = 2;
    forged.accepted = 4;
    let mut v2 = RosterVerifier::new(issuer.public_bytes());
    assert_eq!(v2.install(&forged), Err(RosterError::BadSignature));
}

/// A duplicated dummy (a replay of one cover letter) is refused, as a duplicated pseudonym is.
#[test]
fn duplicate_dummy_is_refused() {
    let mut mixes = fixture_cascade(3, "cover-dup");
    let r = route(&mixes);
    let mut issuer = Issuer::fixture("cover-dup/issuer", 0..3);
    let msg = dummy_letter(&[7; 32]);
    let a = prepare(&r, &issuer.addr, &msg).unwrap();
    let b = prepare(&r, &issuer.addr, &msg).unwrap();
    let (letters, _) = issuer.admit(vec![
        Application { principal: 0, letter: a.layers[0].clone() },
        Application { principal: 1, letter: b.layers[0].clone() },
    ]);
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    assert_eq!(issuer.publish_roster(&finals).err(), Some(RosterError::BadEntry));
}

/// CH5 and CH6: a corrupt last mix replaces a dummy's output with its own pseudonym letter.
/// The count still matches, so the issuer signs a roster containing the Sybil (CH5, the attack
/// succeeds). The dummy's sender sees its letter missing from the last mix's signed output list
/// and proves the replacement with its layer randomness (CH6).
#[test]
fn replaced_dummy_passes_the_count_but_its_sender_proves_it() {
    let mut mixes = fixture_cascade(3, "cover-sybil");
    let r = route(&mixes);
    let mut issuer = Issuer::fixture("cover-sybil/issuer", 0..3);
    let real = Pseudonym::fixture("cover-sybil/ps0").public_bytes();
    let (dapp, dummy) = cover(1, &r, &issuer, 1);
    let (letters, _) = issuer.admit(vec![apply(0, &r, &issuer.addr, &real).unwrap(), dapp]);

    let mut cur = letters;
    for m in mixes.iter_mut().take(2) {
        cur = m.process(&cur, Behaviour::Honest).unwrap().outputs;
    }
    let idx = cur.iter().position(|x| *x == dummy.layers[2]).expect("dummy reached the last mix");
    let sybil = Pseudonym::fixture("cover-sybil/mix-own").public_bytes();
    let with = encode_final(&issuer.addr, &sybil).unwrap();
    let last_pub = mixes[2].public();
    let out = mixes[2].process(&cur, Behaviour::ReplaceOutput { index: idx, with }).unwrap();

    // CH5: the issuer cannot tell.
    let roster = issuer.publish_roster(&out.outputs).expect("count preserved, issuer signs");
    assert_eq!((roster.entries.len(), roster.dummies, roster.accepted), (2, 0, 2));
    assert!(roster.entries.contains(&sybil), "the Sybil is on the roster");

    // CH6: the sender's inclusion check fails, and its evidence proves the replacement.
    assert!(!out.output_list.hashes.contains(&sha256(&[&dummy.layers[3]])));
    assert!(proves_drop(
        &last_pub,
        &out.accepted,
        &out.output_list,
        &dummy.ms[2],
        &dummy.layers[3]
    ));
    // The real sender's evidence proves nothing: its letter was output.
    let honest = out.outputs.iter().find(|o| cascade::decode_final(o).unwrap().1 == real);
    assert!(honest.is_some());
}

/// Control for CH6: with an honest last mix, the dummy's inclusion check passes and its evidence
/// proves nothing.
#[test]
fn honest_last_mix_gives_no_drop_proof() {
    let mut mixes = fixture_cascade(3, "cover-ok");
    let r = route(&mixes);
    let mut issuer = Issuer::fixture("cover-ok/issuer", 0..3);
    let real = Pseudonym::fixture("cover-ok/ps0").public_bytes();
    let (dapp, dummy) = cover(1, &r, &issuer, 2);
    let (mut cur, _) = issuer.admit(vec![apply(0, &r, &issuer.addr, &real).unwrap(), dapp]);
    for m in mixes.iter_mut().take(2) {
        cur = m.process(&cur, Behaviour::Honest).unwrap().outputs;
    }
    let last_pub = mixes[2].public();
    let out = mixes[2].process(&cur, Behaviour::Honest).unwrap();
    assert!(out.output_list.hashes.contains(&sha256(&[&dummy.layers[3]])));
    assert!(!proves_drop(
        &last_pub,
        &out.accepted,
        &out.output_list,
        &dummy.ms[2],
        &dummy.layers[3]
    ));
    assert!(issuer.publish_roster(&out.outputs).is_ok());
}
