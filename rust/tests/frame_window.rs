//! AP3 (docs/authority-properties.md §4): `FrameParams::window` against the window `W` of
//! the property, over the boundary set the Phase 2 acceptance names and random inputs.
//!
//! `W(n0, K, h, n) = {q ∈ [0, 2^h) : K(n − n0) ≤ q < K(n − n0 + 1)}` if `n ≥ n0`, else `{}`.
//!
//! The signer's window is `W` when the whole window fits in the tree, and nothing otherwise:
//! it refuses the last, partial window that `W` admits when `K` does not divide `2^h`. That
//! is fail closed (at most `K − 1` leaves are never used), and it is the relation checked
//! here, not equality.

use pqaa_signer::frame::{FrameParams, WindowBy};
use proptest::prelude::*;

const HEIGHTS: [u32; 5] = [5, 10, 15, 20, 25];
/// Largest nonce the protocol admits plus one: `n ∈ [0, 2^64 − 1)`.
const N_END: u64 = u64::MAX;

/// `W` as a half-open interval of leaves, `None` if empty. Exact arithmetic in u128.
fn w(n0: u64, k: u32, h: u32, n: u64) -> Option<(u128, u128)> {
    if n < n0 {
        return None;
    }
    let cap = 1u128 << h;
    let lo = k as u128 * (n - n0) as u128;
    let hi = (lo + k as u128).min(cap);
    (lo < hi).then_some((lo, hi))
}

fn params(k: u32, n0: u64) -> FrameParams {
    FrameParams {
        keys_per_nonce: k,
        start_nonce: n0,
        window_by: WindowBy::Nonce,
        n0_at_first_signature: false,
    }
}

/// The relation between the implementation and `W` for one input.
fn check(n0: u64, k: u32, h: u32, n: u64) {
    let cap = 1u32 << h;
    let p = params(k, n0);
    let got = p.window(n, cap);
    match (got, w(n0, k, h, n)) {
        (Some((lo, hi)), Some((wlo, whi))) => {
            assert_eq!((lo as u128, hi as u128), (wlo, whi), "n0={n0} K={k} h={h} n={n}");
            assert_eq!(hi - lo, k, "a window the signer uses is whole");
            for q in [lo, hi - 1] {
                assert_eq!(p.nonce_of(q), n, "nonce_of inverts the window");
            }
        }
        (Some(win), None) => panic!("n0={n0} K={k} h={h} n={n}: {win:?} outside W"),
        (None, Some((wlo, whi))) => assert!(
            whi - wlo < k as u128,
            "n0={n0} K={k} h={h} n={n}: whole window {wlo}..{whi} of W refused"
        ),
        (None, None) => {}
    }
    // Disjoint and adjacent: the next nonce's window starts where this one ends.
    if let (Some((_, hi)), Some(n1)) = (got, n.checked_add(1).filter(|&m| m < N_END)) {
        if let Some((lo1, _)) = p.window(n1, cap) {
            assert_eq!(lo1, hi, "windows of n and n + 1 are adjacent and disjoint");
        }
    }
}

/// The boundary set of the Phase 2 acceptance: `n = n0`, `n0 + ⌊2^h/K⌋ − 1` (last whole
/// window), `n0 + ⌊2^h/K⌋` (first past it), `2^64 − 2`, `n < n0`, `K = 1`, and the largest
/// `K` keygen allows (`2^h`: one window).
#[test]
fn window_matches_w_on_the_boundary_set() {
    let mut cases = 0;
    for h in HEIGHTS {
        let cap = 1u64 << h;
        for k in [1, 2, 3, 7, (cap / 2) as u32, (cap - 1) as u32, cap as u32] {
            for n0 in [0, 1, 1_000, N_END - 3, N_END - 2, N_END - 1] {
                let last = n0.checked_add(cap / k as u64 - 1);
                let mut ns = vec![n0, N_END - 1, 0]; // N_END - 1 = 2^64 - 2
                ns.extend(last);
                ns.extend(last.and_then(|l| l.checked_add(1)));
                ns.extend(n0.checked_sub(1));
                for n in ns.into_iter().filter(|&n| n < N_END) {
                    check(n0, k, h, n);
                    cases += 1;
                }
            }
        }
    }
    assert!(cases > 900, "{cases} cases");
}

/// The signer refuses `K = 0` and keygen's largest `K` gives exactly one window.
#[test]
fn degenerate_k() {
    for h in HEIGHTS {
        let cap = 1u32 << h;
        assert_eq!(params(0, 0).window(0, cap), None);
        assert_eq!(params(cap, 5).window(5, cap), Some((0, cap)));
        assert_eq!(params(cap, 5).window(6, cap), None);
        assert_eq!(params(cap + 1, 0).window(0, cap), None);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]
    #[test]
    fn window_matches_w(hi in 0usize..5, k_raw: u32, n0: u64, n in 0..N_END) {
        let h = HEIGHTS[hi];
        let k = k_raw % (1u32 << h) + 1; // K in [1, 2^h]
        check(n0, k, h, n);
        // Near the start of the tree, where windows actually exist.
        check(n0, k, h, n0.saturating_add(n % ((1u64 << h) / k as u64 + 2)));
    }
}
