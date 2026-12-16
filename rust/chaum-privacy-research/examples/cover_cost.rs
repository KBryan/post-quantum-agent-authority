//! CH4: off-chain cost of one cover round (`docs/research/cover-cost-study.md`).
//! Run: cargo run --release --example cover_cost [N]

use chaum_privacy_research::cascade::{self, fixture_cascade, prepare, route, Behaviour};
use chaum_privacy_research::roster::{dummy_letter, Issuer};
use std::time::Instant;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let mut mixes = fixture_cascade(3, "cover-cost");
    let r = route(&mixes);
    let issuer = Issuer::fixture("cover-cost/issuer", 0..n as u32);

    let t = Instant::now();
    let mut cur: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            prepare(&r, &issuer.addr, &dummy_letter(&nonce)).unwrap().layers[0].clone()
        })
        .collect();
    let prep = t.elapsed();
    println!(
        "COVER,prepare,n={n},total_ms={:.1},per_item_us={:.1},item_bytes={}",
        prep.as_secs_f64() * 1e3,
        prep.as_secs_f64() * 1e6 / n as f64,
        cur[0].len()
    );

    for (i, m) in mixes.iter_mut().enumerate() {
        let t = Instant::now();
        cur = m.process(&cur, Behaviour::Honest).unwrap().outputs;
        let d = t.elapsed();
        println!(
            "COVER,mix{i},n={n},total_ms={:.1},per_item_us={:.1},out_bytes={}",
            d.as_secs_f64() * 1e3,
            d.as_secs_f64() * 1e6 / n as f64,
            cur[0].len()
        );
    }
    assert_eq!(cur.len(), n);
    assert!(cur
        .iter()
        .all(|f| cascade::decode_final(f).unwrap().1.starts_with(b"chaum-research/v1/dummy")));
}
