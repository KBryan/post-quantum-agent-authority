//! A mix that refuses valid inputs or withholds its lists (`docs/research/withheld-lists-study.md`
//! WH1–WH4).

use chaum_privacy_research::cascade::{
    fixture_cascade, item_len, prepare, prepare_with, proves_drop, route, Behaviour, Mix,
    MixPublic, Prepared,
};
use chaum_privacy_research::fixture;
use chaum_privacy_research::registry::{AccuseError, Board, MixRegistry, PostError, Removal};
use chaum_privacy_research::roster::{dummy_letter, Application, Issuer, Pseudonym};
use chaum_privacy_research::window::{check_inclusion, HopLists, Inclusion, Receipt};

type Senders = [(u32, Prepared)];

/// One registration run, with each hop's lists and output items.
struct Run {
    route: Vec<MixPublic>,
    hops: Vec<HopLists>,
    items: Vec<Vec<Vec<u8>>>,
    senders: Vec<(u32, Prepared)>,
    published: bool,
}

/// Principals `0..n` apply (odd ones as cover); `tamper` decides each mix's behaviour.
fn run(
    mixes: &mut [Mix],
    issuer: &mut Issuer,
    label: &str,
    n: u32,
    tamper: impl Fn(usize, &[Vec<u8>], &Senders) -> Behaviour,
) -> Run {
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
    let mut cur = mailed;
    let mut hops = Vec::new();
    let mut items = Vec::new();
    for (h, m) in mixes.iter_mut().enumerate() {
        let out = m.process(&cur, tamper(h, &cur, &senders)).unwrap();
        hops.push(HopLists { accepted: out.accepted, outputs: out.output_list });
        items.push(out.outputs.clone());
        cur = out.outputs;
    }
    let published = issuer.publish_roster(&cur).is_ok();
    Run { route: r, hops, items, senders, published }
}

fn honest(_: usize, _: &[Vec<u8>], _: &Senders) -> Behaviour {
    Behaviour::Honest
}

/// Hop 1 refuses sender 0's valid input.
fn hop1_refuses(h: usize, cur: &[Vec<u8>], senders: &Senders) -> Behaviour {
    if h == 1 {
        Behaviour::RefuseInput(cur.iter().position(|x| *x == senders[0].1.layers[1]).unwrap())
    } else {
        Behaviour::Honest
    }
}

/// Hop 0 replaces sender 2's output with `with`.
fn hop0_injects(with: Vec<u8>) -> impl Fn(usize, &[Vec<u8>], &Senders) -> Behaviour {
    move |h, cur, senders| {
        if h == 0 {
            let index = cur.iter().position(|x| *x == senders[2].1.layers[0]).unwrap();
            Behaviour::ReplaceOutput { index, with: with.clone() }
        } else {
            Behaviour::Honest
        }
    }
}

fn publish_all(reg: &mut MixRegistry, r: &Run) {
    for h in &r.hops {
        reg.publish(&h.accepted).unwrap();
        reg.publish(&h.outputs).unwrap();
    }
}

fn refusal(p: &Prepared, hop: usize) -> Receipt {
    Receipt { hop, m: p.ms[hop], expected: p.layers[hop + 1].clone() }
}

/// WH1: a false refusal stalls registration and leaves no drop receipt against anyone.
#[test]
fn false_refusal_stalls_without_a_receipt() {
    let mut mixes = fixture_cascade(3, "wh-stall");
    let mut issuer = Issuer::fixture("wh-stall/issuer", 0..4);
    let r = run(&mut mixes, &mut issuer, "wh-stall/r", 4, hop1_refuses);
    assert!(!r.published, "the issuer refuses a roster one item short, so no window can open");
    let me = &r.senders[0].1;
    // Hop 0 did output the item, so no drop is proven against it.
    assert!(!proves_drop(
        &r.route[0],
        &r.hops[0].accepted,
        &r.hops[0].outputs,
        &me.ms[0],
        &me.layers[1]
    ));
    // The sender's check finds the item missing at hop 1, but hop 1 never accepted it.
    let Inclusion::Missing(rc) = check_inclusion(&r.hops, me) else { panic!("missing") };
    assert_eq!(rc.hop, 1);
    assert!(!proves_drop(
        &r.route[1],
        &r.hops[1].accepted,
        &r.hops[1].outputs,
        &rc.m,
        &rc.expected
    ));
}

/// WH2: the refusal proof removes the refusing mix.
#[test]
fn false_refusal_is_proven_and_removed() {
    let mut mixes = fixture_cascade(3, "wh-prove");
    let mut reg =
        MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 1, 3, "wh-prove/sb").public()]);
    let mut issuer = Issuer::fixture("wh-prove/issuer", 0..4);
    let r = run(&mut mixes, &mut issuer, "wh-prove/r", 4, hop1_refuses);
    publish_all(&mut reg, &r);
    let ev = refusal(&r.senders[0].1, 1);
    assert_eq!(
        reg.accuse_refusal(1, &r.hops[0].outputs, &r.hops[1].accepted, &ev),
        Ok(Removal::Replaced { removed: 1, by: 9 })
    );
    assert_eq!(reg.route().unwrap().iter().map(|p| p.id).collect::<Vec<_>>(), vec![0, 9, 2]);
}

/// WH3: an honest mix's legitimate refusals cannot be turned into accusations.
#[test]
fn honest_refusals_cannot_be_turned_into_accusations() {
    let refused = |reg: &mut MixRegistry, r: &Run, ev: &Receipt| {
        assert_eq!(
            reg.accuse_refusal(1, &r.hops[0].outputs, &r.hops[1].accepted, ev),
            Err(AccuseError::InvalidProof)
        );
    };

    // Replay: hop 0 (corrupt) re-sends, in run 2, an item honest hop 1 accepted in run 1.
    let mut mixes = fixture_cascade(3, "wh-replay");
    let mut reg = MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 1, 3, "wh-sb").public()]);
    let mut issuer = Issuer::fixture("wh-replay/issuer", 0..4);
    let r1 = run(&mut mixes, &mut issuer, "wh-replay/r1", 4, honest);
    publish_all(&mut reg, &r1);
    let old = &r1.senders[0].1;
    issuer.rerun(Vec::new());
    let r2 = run(&mut mixes, &mut issuer, "wh-replay/r2", 4, hop0_injects(old.layers[1].clone()));
    publish_all(&mut reg, &r2);
    assert!(r2.hops[0].outputs.hashes.contains(&chaum_privacy_research::sha256(&[&old.layers[1]])));
    refused(&mut reg, &r2, &refusal(old, 1));

    // Wrong length: a valid encryption for hop 1 of a too-short plaintext. Hop 1 refuses its size.
    let mut mixes = fixture_cascade(3, "wh-size");
    let mut reg = MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 1, 3, "wh-sb").public()]);
    let mut issuer = Issuer::fixture("wh-size/issuer", 0..4);
    let rt = route(&mixes);
    let short = vec![7u8; 40];
    let m = fixture("wh-size/m", 0);
    let bad = chaum_privacy_research::layer::seal(
        &rt[1].ek,
        &chaum_privacy_research::cascade::forward_aad(rt[1].id, rt[1].epoch),
        &short,
        &m,
    )
    .unwrap();
    assert_ne!(bad.len(), item_len(1, 3));
    let r = run(&mut mixes, &mut issuer, "wh-size/r", 4, hop0_injects(bad));
    publish_all(&mut reg, &r);
    refused(&mut reg, &r, &Receipt { hop: 1, m, expected: short });

    // Duplicate in one batch: hop 0 outputs sender 0's item twice; hop 1 accepts the first copy.
    let mut mixes = fixture_cascade(3, "wh-dup");
    let mut reg = MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 1, 3, "wh-sb").public()]);
    let mut issuer = Issuer::fixture("wh-dup/issuer", 0..4);
    let r = run(&mut mixes, &mut issuer, "wh-dup/r", 4, |h, cur, senders| {
        if h == 0 {
            let index = cur.iter().position(|x| *x == senders[2].1.layers[0]).unwrap();
            Behaviour::ReplaceOutput { index, with: senders[0].1.layers[1].clone() }
        } else {
            Behaviour::Honest
        }
    });
    // Refused even before this batch's lists are on the board (check 3 alone).
    refused(&mut reg, &r, &refusal(&r.senders[0].1, 1));
    publish_all(&mut reg, &r);
    assert_eq!(r.items[0].iter().filter(|x| **x == r.senders[0].1.layers[1]).count(), 2);
    refused(&mut reg, &r, &refusal(&r.senders[0].1, 1));

    // Not in the previous hop's output list: an item that never reached hop 1, and a sender's own
    // item that hop 1 did accept.
    let mut mixes = fixture_cascade(3, "wh-none");
    let mut reg = MixRegistry::new(route(&mixes), vec![Mix::fixture(9, 1, 3, "wh-sb").public()]);
    let mut issuer = Issuer::fixture("wh-none/issuer", 0..4);
    let r = run(&mut mixes, &mut issuer, "wh-none/r", 4, honest);
    publish_all(&mut reg, &r);
    let ms: Vec<[u8; 32]> = (0..3).map(|i| fixture("wh-none/fake", i)).collect();
    let fake = prepare_with(&r.route, &issuer.addr, b"never sent", &ms).unwrap();
    refused(&mut reg, &r, &refusal(&fake, 1));
    refused(&mut reg, &r, &refusal(&r.senders[0].1, 1));

    // The first hop is not covered.
    assert_eq!(
        reg.accuse_refusal(
            0,
            &r.hops[0].outputs,
            &r.hops[0].accepted,
            &refusal(&r.senders[0].1, 0)
        ),
        Err(AccuseError::FirstHop)
    );
}

/// WH4: the board's deadline blames the first silent hop, and only it.
#[test]
fn deadline_blames_the_first_silent_hop() {
    const D: u64 = 10;
    let mut mixes = fixture_cascade(3, "wh-board");
    let mut issuer = Issuer::fixture("wh-board/issuer", 0..4);
    let r = run(&mut mixes, &mut issuer, "wh-board/r", 4, honest);

    // Honest: every hop posts in time; no one is ever blamed.
    let mut b = Board::new(&r.route);
    b.post_mailed(0);
    for h in 0..3 {
        b.post_hop(h, &r.hops[h], &r.items[h], h as u64 + 1).unwrap();
    }
    assert_eq!(b.blame(1_000, D), None);

    // Hop 1 is silent: blamed from its deadline on; hop 2, whose input never came, never is.
    let mut b = Board::new(&r.route);
    b.post_mailed(0);
    assert_eq!(b.blame(D, D), Some(0), "before hop 0 posts, hop 0 is the first silent hop");
    let mut b = Board::new(&r.route);
    b.post_mailed(0);
    b.post_hop(0, &r.hops[0], &r.items[0], 1).unwrap();
    assert_eq!(b.post_hop(2, &r.hops[2], &r.items[2], 2), Err(PostError::NoInput));
    assert_eq!(b.blame(D, D), None, "hop 1's deadline is 1 + D");
    assert_eq!(b.blame(1 + D, D), Some(1));
    assert_eq!(b.blame(1_000_000, D), Some(1));

    // Hop 1 posts items that do not match its signed list: refused, and so blamed.
    let mut b = Board::new(&r.route);
    b.post_mailed(0);
    b.post_hop(0, &r.hops[0], &r.items[0], 1).unwrap();
    assert_eq!(b.post_hop(1, &r.hops[1], &r.items[0], 2), Err(PostError::ItemsMismatch));
    let mut short = r.items[1].clone();
    short.pop();
    assert_eq!(b.post_hop(1, &r.hops[1], &short, 2), Err(PostError::ItemsMismatch));
    assert_eq!(b.post_hop(1, &r.hops[0], &r.items[0], 2), Err(PostError::BadList));
    assert_eq!(b.blame(1 + D, D), Some(1));
}
