# Cover registration cost study

This follows from `intersection-study.md` §5–6: full participation every epoch is the only
complete defence against intersection across epochs. **What does it cost, and can it be made
cheap without weakening authority?**

| Item | Value |
|---|---|
| Base | `main` at `4e3c40a` |
| Branch | `research/cover-cost` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/`, `scripts/research/` and `docs/research/` |

## 1. Two ways to give full participation

| Option | What every eligible principal does each epoch | On-chain cost per epoch |
|---|---|---|
| **Naive cover** | Registers a real pseudonym, whether or not it will act | `N × 4.40` Mgas (`arch-b-gas-study.md` §4.2) |
| **Dummy-letter cover** | Applies (identified, billed uniformly as in fee rule R1) and mails one letter through the cascade. A principal that will act mails its pseudonym key. One that will not mails a **dummy**: a marker and a random nonce, padded to the same size. The issuer counts dummies and drops them after the last mix | Only the real registrations: `n_real × 4.40` Mgas, as with no cover |

**Why dummies should suffice.** The intersection adversary learns participation from two places
(`intersection-study.md` §1):

- the issuer's identified applications;
- the network's view of submissions to the first mix.

Under dummy-letter cover, both are constant: everyone, every epoch. What reaches the chain is the
roster of real pseudonyms, which names nobody.

**The integrity question this raises.** The issuer's count check becomes "letters, real plus dummy,
equal accepted applications". A corrupt mix that **replaces** a dummy with its own pseudonym keeps
the count, so the substitute enters the roster as a Sybil.

The same count-preserving replacement is possible against a real letter today. There, the real
sender notices that its pseudonym is missing. A dummy's sender has nothing on the roster to notice.
It must check the last mix's signed output list for its letter, and prove a replacement with
Chaum's receipt (`proves_drop`, which already covers "the mix's output lacks my item").

## 2. Hypotheses, recorded before any experiment

| ID | Hypothesis | Experiment | Falsified if |
|---|---|---|---|
| CH1 | Under dummy-letter cover with **equal** participation rates, the intersection posterior stays exactly uniform. With **unequal, known** rates it does not: cover hides presence, not a known propensity | Exact likelihood `P(n_e, m_e \| c)` in `scripts/research/intersection.py`, plus unit tests | Equal rates give a non-uniform posterior, or unequal rates give a uniform one |
| CH2 | Dummies never reach the roster. The roster holds only real pseudonyms, and the count check covers real plus dummy letters | Rust tests in `tests/cover.rs` | A dummy is admitted, or the count check fails on an honest cover round |
| CH3 | **On-chain cost is unchanged by dummy-letter cover**: `n_real × 4.40` Mgas per epoch, against `N × 4.40` for naive cover, which is `1/p` times more | Derived from CH2 and `arch-b-gas-study.md` | (Arithmetic) |
| CH4 | **Off-chain cost is small.** One mix processing one 3-mix item (ML-KEM-768 decapsulation, HKDF and ChaCha20-Poly1305 over about 6 KB, plus sorting and signing lists) costs under 1 ms in a release build here, so `N = 1,000` through 3 mixes takes under 3 s of CPU per epoch | Timing example, `cargo run --release --example cover_cost` | Over 5 ms per item per mix |
| CH5 | **The Sybil substitution works against the issuer.** A corrupt last mix that replaces a dummy's output with its own pseudonym letter passes the count check, and the Sybil enters the roster | Rust test (the attack succeeding is the expected result) | The issuer refuses the roster |
| CH6 | **The dummy's sender can prove the replacement** from the last mix's signed accepted and output lists and its own layer randomness, with the existing `proves_drop`. Integrity therefore requires every cover client to check inclusion, as real senders implicitly do | Rust test | `proves_drop` fails on the replacement, or accepts a false claim |
| CH7 | Publishing the dummy count leaks nothing new: the real count is the roster size, which is public anyway | [PAPER] | — |

## 3. Results

Filled in after the experiments.
