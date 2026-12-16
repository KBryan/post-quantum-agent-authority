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

Run at `bdb2140`. Raw output is in `results/2026-12-15-bdb2140/cover-cost/`:

| File | Content |
|---|---|
| `rust-test.txt` | fmt, clippy (`-D warnings`) and 37 tests, all passing: the earlier 33 plus 4 in `tests/cover.rs` |
| `rust-mutants.txt` | Mutants of the new roster code |
| `cover-cost-timing.txt` | Release timing, 3 repetitions at each size |
| `ch1.json`, `ch1.txt` | CH1 |

The change is confined to the research crate. `SignedRoster` gains a signed `dummies` count, and the
issuer and verifier check `entries + dummies = accepted`.

### 3.1 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| CH1 | Equal rates (`N = 40`, `p = 0.5`, perfect signal, 200 epochs, 50 runs): largest deviation from uniform **0.0**. Two known rate groups (20 at 0.9 including `T`, 20 at 0.1): the adversary puts all mass on `T`'s group (median 1.0), but `T`'s share within it is exactly **1/20** in every run | **Holds.** Cover hides presence completely. What remains is the known-propensity group, and within it nothing is learnt. Compare 8 epochs to identification without cover (`intersection-study.md` IH2) |
| CH2 | Only real pseudonyms reach the roster (2 real, 3 dummies, `accepted = 5`). Every letter is 5,906 bytes at entry. Altering the signed dummy count breaks the signature. A duplicated dummy is refused | **Holds** |
| CH3 | On-chain cost under dummy cover is `n_real × 4.40` Mgas per epoch, the same as with no cover. Naive cover costs `N × 4.40`. For `N = 100`, `p = 0.5`: 220 Mgas against 440 per epoch, a saving of `1 − p` | **Holds** (arithmetic from CH2 and `arch-b-gas-study.md`) |
| CH4 | Per item per mix, in a release build: 10.1–14.8 µs at `N = 1,000` (20.7 µs worst at `N = 100`). One full round of `N = 1,000` through 3 mixes takes about 36 ms of mix CPU. Client preparation takes about 39 µs per letter. Each principal sends 5,906 bytes per epoch | **Holds, by a wide margin** (predicted under 1 ms per item and 3 s per round) |
| CH5 | A corrupt last mix replaced a dummy's final item with its own pseudonym letter. The issuer signed a roster with 2 entries, 0 dummies and `accepted = 2`, and the Sybil was on it | **Holds: the attack succeeds against the issuer**, as predicted |
| CH6 | The dummy's hash is missing from the last mix's signed output list. `proves_drop` accepts the sender's evidence for the replacement, and rejects the same kind of evidence when the last mix is honest | **Holds** |
| CH7 | The dummy count is `accepted − entries`, and both are already public | **Holds** [PAPER] |

### 3.2 Mutants

Each mutant is one `perl` substitution in `src/roster.rs`, followed by the named test.

| Mutant | Change | Verdict |
|---|---|---|
| C1 | Issuer admits dummies to the roster | Killed (`cover::dummies_are_counted_and_never_admitted`) |
| C2 | Count check ignores dummies | Killed (same test) |
| C3 | Dummy count left out of the signed digest | **Survives, and is equivalent.** The count check forces `dummies = accepted − entries`, and both of those are signed |
| C4 | Duplicated dummies accepted | Killed (`cover::duplicate_dummy_is_refused`) |
| C5 | Verifier's count check weakened to `entries > accepted` | **Survives.** No test can reach it: only the issuer's key can sign an inconsistent roster, and the issuer API never builds one. This predates the study, since the earlier check had no mutant either. The check is a consistency check, not a defence against the issuer, which can sign anything (PA-ISSUER) |

## 4. What this means

1. **Full participation does not need naive cover.** Dummy letters give the intersection defence at
   **no extra on-chain cost**. They cost about 36 ms of mix CPU and about 6 MB of entry traffic per
   epoch for 1,000 principals. Even architecture A, with no mixes on-chain, gains nothing from
   naive cover.
2. **Dummies create a new duty: every cover sender must check inclusion.** A real sender who finds
   its pseudonym missing notices it from the roster. A dummy sender has nothing on the roster to
   look for. It must fetch the last mix's signed output list and check its own final item.
   - Without that check, a corrupt last mix can turn every unchecked dummy into a Sybil pseudonym
     that the issuer will sign (CH5).
   - With it, the substitution is provable with Chaum's existing receipt (CH6).
   - Detection is after the fact. The roster is already signed, so recovery means revoking that
     epoch's roster, which follows the existing drop-evidence path (PA-HONEST-MIX, R-SEP: soundness
     never rested on the mixes).
   - This is a new requirement to add to the threat model: **PA-COVER-CHECK**.
3. **Cover hides presence, not propensity (CH1).** An adversary that knows each principal's real
   activity rate can still narrow the target to the set with its rate. Cover removes intersection,
   not prior knowledge.
4. **Uniform fees still apply.** Each cover application must be billed exactly like a real one,
   under fee rule R1 (`fee-path-study.md`). Otherwise billing reveals who is real.

### Limits

- **Timing:** one machine, a release build, and in-process mixes with no network. These are
  CPU-cost estimates only.
- **CH1:** exact posteriors with known rates, but Monte Carlo over histories. It is a model, not a
  proof.
- **CH5–CH6:** shown for the last mix only. An earlier mix that replaces a dummy's item with one of
  its own preparation is caught by the same receipt at that hop.
- **PA-COVER-CHECK** is not yet modelled in TLA+.
