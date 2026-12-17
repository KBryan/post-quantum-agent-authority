//! Removing a mix proven by a receipt (`docs/research/mix-removal-study.md` MH1–MH5).

use chaum_privacy_research::cascade::{
    encode_final, fixture_cascade, item_len, prepare, prepare_with, route, Behaviour, Mix,
    MixPublic, Prepared,
};
use chaum_privacy_research::registry::{AccuseError, AnnounceError, MixRegistry, Removal};
use chaum_privacy_research::roster::{
    dummy_letter, Application, Issuer, Pseudonym, RosterVerifier, SignedRoster,
};
use chaum_privacy_research::window::{check_inclusion, CheckWindow, HopLists, Inclusion, Receipt};
use chaum_privacy_research::{fixture, fixture64};

/// The senders of a round: each principal and what it prepared.
type Senders = [(u32, Prepared)];

/// One registration round through `mixes`.
struct Round {
    route: Vec<MixPublic>,
    /// `None` when the issuer refuses the outputs (an item went missing).
    roster: Option<SignedRoster>,
    hops: Vec<HopLists>,
    mailed: Vec<Vec<u8>>,
    finals: Vec<Vec<u8>>,
    senders: Vec<(u32, Prepared)>,
}

/// Principals `0..n` apply (odd ones as cover). `tamper(hop, inputs, senders)` decides each
/// mix's behaviour.
fn round(
    mixes: &mut [Mix],
    issuer: &mut Issuer,
    label: &str,
    n: u32,
    tamper: impl Fn(usize, &[Vec<u8>], &Senders) -> Behaviour,
) -> Round {
    let r = route(mixes);
    let mut senders = Vec::new();
    let mut apps = Vec::new();
    for p in 0..n {
        let msg = if p % 2 == 1 {
            dummy_letter(&fixture(&format!("{label}/nonce{p}"), 0))
        } else {
            Pseudonym::fixture(&format!("{label}/ps{p}")).public_bytes()
        };
        let prep = prepare(&r, &issuer.addr, &msg).unwrap();
        apps.push(Application { principal: p, letter: prep.layers[0].clone() });
        senders.push((p, prep));
    }
    let (mailed, refused) = issuer.admit(apps);
    assert!(refused.is_empty());
    let mut cur = mailed.clone();
    let mut hops = Vec::new();
    for (h, m) in mixes.iter_mut().enumerate() {
        let out = m.process(&cur, tamper(h, &cur, &senders)).unwrap();
        hops.push(HopLists { accepted: out.accepted, outputs: out.output_list });
        cur = out.outputs;
    }
    let roster = issuer.publish_roster(&cur).ok();
    Round { route: r, roster, hops, mailed, finals: cur, senders }
}

fn honest(_: usize, _: &[Vec<u8>], _: &Senders) -> Behaviour {
    Behaviour::Honest
}

/// The last mix replaces sender `victim`'s final item with a key of its own.
fn last_swaps(
    victim: usize,
    addr: [u8; 32],
    sybil: Vec<u8>,
) -> impl Fn(usize, &[Vec<u8>], &Senders) -> Behaviour {
    move |h, cur, senders| {
        if h == 2 {
            let index = cur.iter().position(|x| *x == senders[victim].1.layers[2]).unwrap();
            Behaviour::ReplaceOutput { index, with: encode_final(&addr, &sybil).unwrap() }
        } else {
            Behaviour::Honest
        }
    }
}

fn window(r: &Round, issuer: &Issuer) -> CheckWindow {
    CheckWindow::open(
        r.roster.clone().unwrap(),
        &r.route,
        r.hops.clone(),
        &r.mailed,
        &r.finals,
        issuer.applicants(),
    )
    .unwrap()
}

/// Every sender checks. Returns the receipts.
fn everyone_checks(r: &Round, w: &mut CheckWindow) -> Vec<Receipt> {
    let mut out = Vec::new();
    for (p, prep) in &r.senders {
        match check_inclusion(w.hops(), prep) {
            Inclusion::Present => w.confirm(*p).unwrap(),
            Inclusion::Missing(rc) => {
                w.receipt(*p, &rc).unwrap();
                out.push(rc);
            }
            Inclusion::NotAccepted => panic!("not accepted at hop 0"),
        }
    }
    out
}

/// A swapped round: its receipt against the last mix.
fn swapped(label: &str, mixes: &mut [Mix], issuer: &mut Issuer) -> (Round, Receipt) {
    let sybil = Pseudonym::fixture(&format!("{label}/sybil")).public_bytes();
    let r = round(mixes, issuer, label, 4, last_swaps(1, issuer.addr, sybil));
    let mut w = window(&r, issuer);
    let receipts = everyone_checks(&r, &mut w);
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].hop, 2);
    assert!(w.close().is_err(), "the window discards");
    (r, receipts[0].clone())
}

/// MH1: the receipt removes the swapping mix; the standby takes its place; the re-run installs.
#[test]
fn proven_mix_is_replaced_and_the_rerun_installs() {
    let mut mixes = fixture_cascade(3, "rm-ok");
    let standby = Mix::fixture(9, 2, 3, "rm-ok/standby");
    let mut reg = MixRegistry::new(route(&mixes), vec![standby.public()]);
    let mut issuer = Issuer::fixture("rm-ok/issuer", 0..4);

    let (r, rc) = swapped("rm-ok/r1", &mut mixes, &mut issuer);
    assert_eq!(reg.accuse(2, &r.hops[2], &rc), Ok(Removal::Replaced { removed: 2, by: 9 }));
    let new_route = reg.route().unwrap();
    assert_eq!(new_route.iter().map(|p| p.id).collect::<Vec<_>>(), vec![0, 1, 9]);

    // Re-run through the new cascade.
    mixes[2] = standby;
    issuer.rerun(Vec::new());
    let r2 = round(&mut mixes, &mut issuer, "rm-ok/r2", 4, honest);
    assert_eq!(r2.route.iter().map(|p| p.id).collect::<Vec<_>>(), vec![0, 1, 9]);
    let mut w = window(&r2, &issuer);
    assert!(everyone_checks(&r2, &mut w).is_empty());
    let checked = w.close().unwrap();
    RosterVerifier::new(issuer.public_bytes()).install_checked(&checked).unwrap();
}

/// MH2: a corrupt sender cannot remove an honest mix.
#[test]
fn sender_cannot_frame_an_honest_mix() {
    let mut mixes = fixture_cascade(3, "rm-frame");
    let other = fixture_cascade(3, "rm-frame/other");
    let mut reg =
        MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 1, 3, "rm-frame/sb").public()]);
    let mut issuer = Issuer::fixture("rm-frame/issuer", 0..4);
    let r1 = round(&mut mixes, &mut issuer, "rm-frame/r1", 4, honest);
    issuer.rerun(Vec::new());
    let r2 = round(&mut mixes, &mut issuer, "rm-frame/r2", 4, honest);
    let me = &r1.senders[0].1;
    let them = &r1.senders[2].1;
    let rc = |m: [u8; 32], expected: &[u8]| Receipt { hop: 1, m, expected: expected.to_vec() };

    // The sender's true evidence: its item came out, so nothing is proven.
    assert_eq!(
        reg.accuse(1, &r1.hops[1], &rc(me.ms[1], &me.layers[2])),
        Err(AccuseError::InvalidProof)
    );
    // The wrong m.
    assert_eq!(
        reg.accuse(1, &r1.hops[1], &rc(me.ms[0], &me.layers[2])),
        Err(AccuseError::InvalidProof)
    );
    // Another sender's expected output, with its own m.
    assert_eq!(
        reg.accuse(1, &r1.hops[1], &rc(me.ms[1], &them.layers[2])),
        Err(AccuseError::InvalidProof)
    );
    // Lists from two batches: accepted from run 1, outputs from run 2.
    let mixed =
        HopLists { accepted: r1.hops[1].accepted.clone(), outputs: r2.hops[1].outputs.clone() };
    assert_eq!(reg.accuse(1, &mixed, &rc(me.ms[1], &me.layers[2])), Err(AccuseError::InvalidProof));
    // Run 2's lists against run 1's item: never accepted in that batch.
    assert_eq!(
        reg.accuse(1, &r2.hops[1], &rc(me.ms[1], &me.layers[2])),
        Err(AccuseError::InvalidProof)
    );
    // Hop 0's lists presented against mix 1.
    assert_eq!(
        reg.accuse(1, &r1.hops[0], &rc(me.ms[0], &me.layers[1])),
        Err(AccuseError::InvalidProof)
    );
    // Another mix's signed lists relabelled with mix 1's id.
    let mut other_mixes = other;
    let o = other_mixes[1].process(&[], Behaviour::Honest).unwrap();
    let mut forged = HopLists { accepted: o.accepted, outputs: o.output_list };
    forged.accepted.mix = 1;
    forged.outputs.mix = 1;
    assert_eq!(
        reg.accuse(1, &forged, &rc(me.ms[1], &me.layers[2])),
        Err(AccuseError::InvalidProof)
    );

    assert!(reg.removed().is_empty());
    assert_eq!(reg.route().unwrap().iter().map(|p| p.id).collect::<Vec<_>>(), vec![0, 1, 2]);
}

/// MH3: a corrupt hop 0 and a corrupt sender cannot frame honest hop 1, and forwarding garbage
/// proves hop 0's own drop.
#[test]
fn upstream_collusion_cannot_frame_and_blames_itself() {
    // Case A: hop 0 forwards an item sealed to a different plaintext, with randomness it chose.
    let mut mixes = fixture_cascade(3, "rm-up");
    let mut reg = MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 0, 3, "rm-up/sb").public()]);
    let mut issuer = Issuer::fixture("rm-up/issuer", 0..4);
    let rt = route(&mixes);
    let ms_x: Vec<[u8; 32]> = (0..2).map(|i| fixture("rm-up/x", i)).collect();
    let crafted = prepare_with(
        &rt[1..],
        &issuer.addr,
        &Pseudonym::fixture("rm-up/x-ps").public_bytes(),
        &ms_x,
    )
    .unwrap();
    let swap_in = crafted.layers[0].clone();
    let r = round(&mut mixes, &mut issuer, "rm-up/a", 4, move |h, cur, senders| {
        if h == 0 {
            let index = cur.iter().position(|x| *x == senders[0].1.layers[0]).unwrap();
            Behaviour::ReplaceOutput { index, with: swap_in.clone() }
        } else {
            Behaviour::Honest
        }
    });
    let me = &r.senders[0].1;
    // Claim hop 1 dropped the sender's original next layer, under the colluders' randomness.
    let claim = Receipt { hop: 1, m: ms_x[0], expected: me.layers[2].clone() };
    assert_eq!(reg.accuse(1, &r.hops[1], &claim), Err(AccuseError::InvalidProof));
    // Or the crafted item's true next layer, which hop 1 did output.
    let claim = Receipt { hop: 1, m: ms_x[0], expected: crafted.layers[1].clone() };
    assert_eq!(reg.accuse(1, &r.hops[1], &claim), Err(AccuseError::InvalidProof));
    assert!(reg.removed().is_empty());

    // Case B: hop 0 forwards garbage of the right length. Hop 1 refuses it, so it never
    // appears in hop 1's accepted list.
    let mut mixes = fixture_cascade(3, "rm-up-b");
    let mut reg =
        MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 0, 3, "rm-up-b/sb").public()]);
    let mut issuer = Issuer::fixture("rm-up-b/issuer", 0..4);
    let garbage = vec![0x5a; item_len(1, 3)];
    let g = garbage.clone();
    let r = round(&mut mixes, &mut issuer, "rm-up-b/b", 4, move |h, cur, senders| {
        if h == 0 {
            let index = cur.iter().position(|x| *x == senders[0].1.layers[0]).unwrap();
            Behaviour::ReplaceOutput { index, with: g.clone() }
        } else {
            Behaviour::Honest
        }
    });
    let me = &r.senders[0].1;
    for (m, expected) in [(me.ms[1], me.layers[2].clone()), (me.ms[1], garbage.clone())] {
        let claim = Receipt { hop: 1, m, expected };
        assert_eq!(reg.accuse(1, &r.hops[1], &claim), Err(AccuseError::InvalidProof));
    }
    // The sender's true evidence names hop 0: the colluder, not the honest mix.
    let Inclusion::Missing(rc) = check_inclusion(&r.hops, me) else { panic!("hop 0 dropped it") };
    assert_eq!(rc.hop, 0);
    assert_eq!(reg.accuse(0, &r.hops[0], &rc), Ok(Removal::Replaced { removed: 0, by: 9 }));
    assert_eq!(reg.removed().iter().copied().collect::<Vec<_>>(), vec![0]);
}

/// MH4: a mix that swaps and then rotates its key is still removed on the old evidence.
#[test]
fn rotation_does_not_escape_removal() {
    let mut mixes = fixture_cascade(3, "rm-rot");
    let mut reg =
        MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 2, 3, "rm-rot/sb").public()]);
    let mut issuer = Issuer::fixture("rm-rot/issuer", 0..4);
    let (r, rc) = swapped("rm-rot/r1", &mut mixes, &mut issuer);

    let ann = mixes[2].rotate(fixture64("rm-rot/new-key", 0)).unwrap();
    reg.announce(&ann).unwrap();
    // Checked against the current key only, the old evidence proves nothing.
    assert!(!chaum_privacy_research::cascade::proves_drop(
        &mixes[2].public(),
        &r.hops[2].accepted,
        &r.hops[2].outputs,
        &rc.m,
        &rc.expected
    ));
    assert_eq!(reg.accuse(2, &r.hops[2], &rc), Ok(Removal::Replaced { removed: 2, by: 9 }));

    // Announcements must come from the mix's own signing key.
    let mut stranger = Mix::fixture(42, 0, 3, "rm-rot/stranger");
    assert_eq!(
        reg.announce(&stranger.rotate(fixture64("x", 0)).unwrap()),
        Err(AnnounceError::UnknownMix)
    );
    let mut ann2 = mixes[1].rotate(fixture64("rm-rot/k1", 0)).unwrap();
    ann2.public.ek[0] ^= 1;
    assert_eq!(reg.announce(&ann2), Err(AnnounceError::BadSignature));
}

/// MH5: only an active mix can be removed, and an empty standby queue halts the cascade.
#[test]
fn removed_mix_cannot_be_removed_again_and_empty_standby_halts() {
    let mut mixes = fixture_cascade(3, "rm-halt");
    let mut reg = MixRegistry::new(route(&mixes), Vec::new());
    let mut issuer = Issuer::fixture("rm-halt/issuer", 0..4);
    let (r, rc) = swapped("rm-halt/r1", &mut mixes, &mut issuer);
    assert_eq!(reg.accuse(2, &r.hops[2], &rc), Ok(Removal::Halted { removed: 2 }));
    assert!(reg.route().is_none(), "the cascade cannot run with an empty position");
    assert_eq!(reg.accuse(2, &r.hops[2], &rc), Err(AccuseError::NotActive));
    // A standby mix that never ran is not active either.
    let mut reg =
        MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 2, 3, "rm-halt/sb").public()]);
    assert_eq!(reg.accuse(9, &r.hops[2], &rc), Err(AccuseError::NotActive));
}
