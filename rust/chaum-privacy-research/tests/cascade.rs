//! Mix cascade: transformation, fixed size, ordering, replay, tagging, corruption and receipts.
//!
//! These tests demonstrate message transformations and specific attacks. Passing them is not
//! evidence of anonymity (`docs/research/privacy-threat-model.md` §3).

use chaum_privacy_research::cascade::{
    self, decode_final, fixture_cascade, item_len, prepare_with, proves_drop, route, Behaviour,
    Mix, Reject, FINAL_LEN, PAYLOAD_LEN,
};
use chaum_privacy_research::layer::{self, LAYER_OVERHEAD};
use chaum_privacy_research::{fixture, Error};
use std::collections::BTreeSet;

fn ms(label: &str, n: usize) -> Vec<[u8; 32]> {
    (0..n as u64).map(|i| fixture(label, i)).collect()
}

fn addr(i: u64) -> [u8; 32] {
    fixture("addr", i)
}

/// `k` senders' items through a 3-mix cascade, with deterministic randomness.
fn items(mixes: &[Mix], k: u64, tag: &str) -> Vec<cascade::Prepared> {
    let r = route(mixes);
    (0..k)
        .map(|i| {
            prepare_with(
                &r,
                &addr(i),
                format!("{tag} message {i}").as_bytes(),
                &ms(&format!("{tag}/{i}"), r.len()),
            )
            .unwrap()
        })
        .collect()
}

#[test]
fn cascade_delivers_end_to_end() {
    let mut mixes = fixture_cascade(3, "e2e");
    let p = items(&mixes, 5, "e2e");
    let finals =
        cascade::run_honest(&mut mixes, p.iter().map(|x| x.item().to_vec()).collect()).unwrap();
    let got: BTreeSet<_> = finals.iter().map(|f| decode_final(f).unwrap()).collect();
    let want: BTreeSet<_> =
        (0..5).map(|i| (addr(i), format!("e2e message {i}").into_bytes())).collect();
    assert_eq!(got, want);
}

#[test]
fn items_have_fixed_size() {
    let mixes = fixture_cascade(3, "size");
    let r = route(&mixes);
    let short = prepare_with(&r, &addr(0), b"", &ms("s", 3)).unwrap();
    let long = prepare_with(&r, &addr(1), &vec![7u8; PAYLOAD_LEN], &ms("l", 3)).unwrap();
    for hop in 0..=3 {
        assert_eq!(short.layers[hop].len(), long.layers[hop].len(), "hop {hop}");
        let expect = if hop == 3 { FINAL_LEN } else { item_len(hop, 3) };
        assert_eq!(short.layers[hop].len(), expect);
    }
    assert_eq!(item_len(0, 3) - item_len(1, 3), LAYER_OVERHEAD);
}

#[test]
fn oversize_message_is_refused() {
    let mixes = fixture_cascade(2, "over");
    let r = route(&mixes);
    assert_eq!(
        prepare_with(&r, &addr(0), &vec![0u8; PAYLOAD_LEN + 1], &ms("o", 2)).err(),
        Some(Error::TooLong)
    );
}

#[test]
fn wrong_length_input_is_refused() {
    let mut mixes = fixture_cascade(2, "len");
    let out = mixes[0].process(&[vec![0u8; 100]], Behaviour::Honest).unwrap();
    assert_eq!(out.rejected, vec![(0, Reject::Size)]);
    assert!(out.outputs.is_empty());
}

#[test]
fn output_order_is_independent_of_arrival() {
    let mixes_a = fixture_cascade(3, "order");
    let p = items(&mixes_a, 6, "order");
    let fwd: Vec<_> = p.iter().map(|x| x.item().to_vec()).collect();
    let mut rev = fwd.clone();
    rev.reverse();
    let mut a = fixture_cascade(3, "order");
    let mut b = fixture_cascade(3, "order");
    let oa = a[0].process(&fwd, Behaviour::Honest).unwrap().outputs;
    let ob = b[0].process(&rev, Behaviour::Honest).unwrap().outputs;
    assert_eq!(oa, ob, "lexicographic output is a function of the input multiset only");
    let mut sorted = oa.clone();
    sorted.sort();
    assert_eq!(oa, sorted);
}

#[test]
fn replayed_item_is_refused() {
    let mut mixes = fixture_cascade(3, "replay");
    let p = items(&mixes, 2, "replay");
    let x = p[0].item().to_vec();
    // Twice in one batch: the second copy is refused.
    let out =
        mixes[0].process(&[x.clone(), x.clone(), p[1].item().to_vec()], Behaviour::Honest).unwrap();
    assert_eq!(out.rejected, vec![(1, Reject::Replay)]);
    assert_eq!(out.outputs.len(), 2);
    // Again in a later batch of the same key epoch: refused.
    let out2 = mixes[0].process(std::slice::from_ref(&x), Behaviour::Honest).unwrap();
    assert_eq!(out2.rejected, vec![(0, Reject::Replay)]);
    assert!(out2.outputs.is_empty());
}

#[test]
fn old_epoch_item_does_not_open_after_rotation() {
    let mut mixes = fixture_cascade(2, "rot");
    let p = items(&mixes, 1, "rot");
    let sign_pub = mixes[0].public().sign_pub;
    let ann = mixes[0].rotate(fixture_cascade_seed()).unwrap();
    assert!(ann.verify(&sign_pub), "the new epoch key is announced under the mix's signing key");
    let out = mixes[0].process(&[p[0].item().to_vec()], Behaviour::Honest).unwrap();
    assert_eq!(
        out.rejected,
        vec![(0, Reject::Open)],
        "M79/9 countermeasure 2: an old item dies with its key"
    );
}

fn fixture_cascade_seed() -> [u8; 64] {
    chaum_privacy_research::fixture64("rot/new-epoch", 0)
}

#[test]
fn tampered_layer_is_rejected() {
    let mut mixes = fixture_cascade(3, "tag");
    let p = items(&mixes, 2, "tag");
    // An outsider flips a bit of an item in flight: the first mix refuses it.
    let mut t = p[0].item().to_vec();
    t[2000] ^= 1;
    let out = mixes[0].process(&[t, p[1].item().to_vec()], Behaviour::Honest).unwrap();
    assert_eq!(out.rejected, vec![(0, Reject::Open)]);
    // A corrupt first mix tags the next layer of one item: the next (honest) mix refuses it,
    // so the tag never reaches the output. This tests one tagging pattern, not all.
    let mut first = fixture_cascade(3, "tag");
    let mut tagged = p[0].layers[1].clone();
    tagged[1500] ^= 0x80;
    let out1 = first[0]
        .process(
            &[p[0].item().to_vec(), p[1].item().to_vec()],
            Behaviour::ReplaceOutput { index: 0, with: tagged },
        )
        .unwrap();
    let out2 = first[1].process(&out1.outputs, Behaviour::Honest).unwrap();
    assert_eq!(out2.rejected.len(), 1);
    assert_eq!(out2.rejected[0].1, Reject::Open);
    assert_eq!(out2.outputs.len(), 1);
}

#[test]
fn wrong_key_ciphertext_is_rejected() {
    let mixes = fixture_cascade(2, "wk");
    let other = Mix::fixture(9, 0, 2, "someone-else");
    let r = route(&mixes);
    let p = prepare_with(&r, &addr(0), b"x", &ms("wk", 2)).unwrap();
    let (dk, aad) = other.corrupt();
    assert_eq!(layer::open(dk, &aad, p.item()).err(), Some(Error::Open));
}

/// The adversary holds every mix's key: it peels each input to its final output, so every
/// sender is linked to its message (scenario S1). This is the boundary of the honest-mix claim.
#[test]
fn all_mixes_corrupt_link_everything() {
    let mut mixes = fixture_cascade(3, "allbad");
    let p = items(&mixes, 4, "allbad");
    let inputs: Vec<_> = p.iter().map(|x| x.item().to_vec()).collect();
    let mut linked = Vec::new();
    for x in &inputs {
        let mut cur = x.clone();
        for m in &mixes {
            let (dk, aad) = m.corrupt();
            cur = layer::open(dk, &aad, &cur).unwrap();
        }
        linked.push(cur);
    }
    let finals = cascade::run_honest(&mut mixes, inputs).unwrap();
    for (i, f) in linked.iter().enumerate() {
        assert!(finals.contains(f));
        assert_eq!(
            decode_final(f).unwrap().0,
            addr(i as u64),
            "input {i} linked to its own output"
        );
    }
}

/// n − 1 flooding (scenario S2). Every mix is honest, but the adversary supplies every other
/// item in the batch. It knows each of its own items' layer at every hop, so the one output it
/// did not make is the target's, at every hop and at the end.
#[test]
fn n_minus_one_flooding_isolates_target() {
    let mut mixes = fixture_cascade(3, "flood");
    let r = route(&mixes);
    let target = prepare_with(&r, &addr(100), b"target", &ms("flood/target", 3)).unwrap();
    let adv: Vec<_> = (0..7)
        .map(|i| prepare_with(&r, &addr(i), b"chaff", &ms(&format!("flood/adv{i}"), 3)).unwrap())
        .collect();
    let mut batch: Vec<Vec<u8>> = adv.iter().map(|a| a.item().to_vec()).collect();
    batch.push(target.item().to_vec());
    for (hop, m) in mixes.iter_mut().enumerate() {
        batch = m.process(&batch, Behaviour::Honest).unwrap().outputs;
        let own: BTreeSet<_> = adv.iter().map(|a| a.layers[hop + 1].clone()).collect();
        let unknown: Vec<_> = batch.iter().filter(|o| !own.contains(*o)).collect();
        assert_eq!(unknown, vec![&target.layers[hop + 1]], "hop {hop}: target isolated");
    }
}

/// Control for S2, and a demonstration only: with two honest items in the batch, the same
/// adversary is left with two candidates. A symbolic adversary cannot tell them apart; nothing
/// here measures a computational or statistical advantage.
#[test]
fn two_honest_items_leave_two_candidates() {
    let mut mixes = fixture_cascade(3, "flood2");
    let r = route(&mixes);
    let t0 = prepare_with(&r, &addr(100), b"t0", &ms("flood2/t0", 3)).unwrap();
    let t1 = prepare_with(&r, &addr(101), b"t1", &ms("flood2/t1", 3)).unwrap();
    let adv: Vec<_> = (0..6)
        .map(|i| prepare_with(&r, &addr(i), b"chaff", &ms(&format!("flood2/adv{i}"), 3)).unwrap())
        .collect();
    let mut batch: Vec<Vec<u8>> = adv.iter().map(|a| a.item().to_vec()).collect();
    batch.push(t0.item().to_vec());
    batch.push(t1.item().to_vec());
    let finals = cascade::run_honest(&mut mixes, batch).unwrap();
    let own: BTreeSet<_> = adv.iter().map(|a| a.layers[3].clone()).collect();
    let unknown: BTreeSet<_> = finals.into_iter().filter(|o| !own.contains(o)).collect();
    assert_eq!(unknown, [t0.layers[3].clone(), t1.layers[3].clone()].into_iter().collect());
}

/// A mix accepts an item (signed receipt) and drops its output: the sender proves it (S8).
#[test]
fn dropped_item_is_provable_with_receipt() {
    let mut mixes = fixture_cascade(3, "drop");
    let p = items(&mixes, 3, "drop");
    let pub0 = mixes[0].public();
    let inputs: Vec<_> = p.iter().map(|x| x.item().to_vec()).collect();
    let out = mixes[0].process(&inputs, Behaviour::DropInput(1)).unwrap();
    assert_eq!(out.outputs.len(), 2);
    assert!(proves_drop(&pub0, &out.accepted, &out.output_list, &p[1].ms[0], &p[1].layers[1]));
    // The same evidence for an item that was output proves nothing.
    assert!(!proves_drop(&pub0, &out.accepted, &out.output_list, &p[0].ms[0], &p[0].layers[1]));
}

#[test]
fn forged_drop_evidence_is_refused() {
    let mut mixes = fixture_cascade(3, "forge");
    let p = items(&mixes, 2, "forge");
    let pub0 = mixes[0].public();
    let inputs: Vec<_> = p.iter().map(|x| x.item().to_vec()).collect();
    let out = mixes[0].process(&inputs, Behaviour::Honest).unwrap();
    // A claimed output that was never submitted is not in the accepted list.
    let fake = prepare_with(&route(&mixes), &addr(9), b"never sent", &ms("forge/fake", 3)).unwrap();
    assert!(!proves_drop(&pub0, &out.accepted, &out.output_list, &fake.ms[0], &fake.layers[1]));
    // An output list with a hash removed no longer verifies under the mix's key.
    let mut tampered = out.output_list.clone();
    tampered.hashes.pop();
    assert!(!tampered.verify(&pub0));
    assert!(!proves_drop(&pub0, &out.accepted, &tampered, &p[0].ms[0], &p[0].layers[1]));
}
