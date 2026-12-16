//! Untraceable return addresses: M79/9 equations (5)–(8).

use chaum_privacy_research::cascade::{fixture_cascade, route};
use chaum_privacy_research::fixture;
use chaum_privacy_research::reply::{self, process_replies, reply_len, ReplyReject};

fn keys(label: &str, n: usize) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    (
        (0..n as u64).map(|i| fixture(&format!("{label}/r"), i)).collect(),
        (0..n as u64).map(|i| fixture(&format!("{label}/m"), i)).collect(),
    )
}

#[test]
fn reply_round_trip_through_three_mixes() {
    let mut mixes = fixture_cascade(3, "reply");
    let r = route(&mixes);
    let a = fixture("x-real-address", 0);
    let (rs, ms) = keys("rt", 3);
    let (ra, k) = reply::make_with(&r, &a, fixture("ra", 0), &rs, &ms).unwrap();
    let mut batch = vec![reply::reply_item(&ra, b"hello x").unwrap()];
    for (hop, m) in mixes.iter_mut().enumerate() {
        assert_eq!(batch[0].len(), reply_len(hop, 3));
        let (out, rej) = process_replies(m, &batch);
        assert!(rej.is_empty());
        batch = out;
    }
    let (got_a, msg) = reply::open_reply(&k, &batch[0]).unwrap();
    assert_eq!(got_a, a, "equation (8): the final output carries x's real address");
    assert_eq!(msg, b"hello x");
}

#[test]
fn reply_body_changes_at_every_mix() {
    let mut mixes = fixture_cascade(2, "body");
    let r = route(&mixes);
    let (rs, ms) = keys("body", 2);
    let (ra, _) = reply::make_with(&r, &fixture("a", 0), fixture("ra", 1), &rs, &ms).unwrap();
    let input = reply::reply_item(&ra, b"m").unwrap();
    let (out, _) = process_replies(&mut mixes[0], std::slice::from_ref(&input));
    // The message part under R_a is not a substring of the output: the mix re-encrypted it.
    let body_in = &input[input.len() - (2 + chaum_privacy_research::cascade::PAYLOAD_LEN + 16)..];
    assert!(!out[0].windows(body_in.len()).any(|w| w == body_in));
}

/// Scenario S6. A second use of a return address in the same key epoch is refused, so the
/// two uses cannot be linked by the mixes, and the single-use key `R_i` never encrypts twice.
#[test]
fn return_address_is_single_use() {
    let mut mixes = fixture_cascade(3, "once");
    let r = route(&mixes);
    let (rs, ms) = keys("once", 3);
    let (ra, _) = reply::make_with(&r, &fixture("a", 2), fixture("ra", 2), &rs, &ms).unwrap();
    let first = reply::reply_item(&ra, b"first").unwrap();
    let second = reply::reply_item(&ra, b"second").unwrap();
    let (_, rej) = process_replies(&mut mixes[0], &[first, second]);
    assert_eq!(rej, vec![(1, ReplyReject::Reused)]);
    let third = reply::reply_item(&ra, b"later").unwrap();
    let (out, rej) = process_replies(&mut mixes[0], &[third]);
    assert!(out.is_empty());
    assert_eq!(rej, vec![(0, ReplyReject::Reused)]);
}

#[test]
fn reply_for_another_cascade_is_refused() {
    let mut mixes = fixture_cascade(2, "cas-a");
    let other = fixture_cascade(2, "cas-b");
    let (rs, ms) = keys("other", 2);
    let (ra, _) =
        reply::make_with(&route(&other), &fixture("a", 3), fixture("ra", 3), &rs, &ms).unwrap();
    let (out, rej) = process_replies(&mut mixes[0], &[reply::reply_item(&ra, b"m").unwrap()]);
    assert!(out.is_empty());
    assert_eq!(rej, vec![(0, ReplyReject::Open)]);
}
