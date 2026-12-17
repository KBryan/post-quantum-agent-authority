# Removing a mix proven by a receipt

This follows from `sybil-swap-denial-study.md` §4 and S29. Under H-b (fail open up to `b`
unchecked, exclude above it), a corrupt mix's blind swap is caught far more often than it
succeeds. That is a deterrent only if being caught costs the mix something. CP6 makes a receipt a
transferable proof of a drop, but no policy acts on it. This study defines one rule that does, and
tests what it gives and what it needs.

| Item | Value |
|---|---|
| Base | `main` at `ae09c86` |
| Branch | `research/mix-removal` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/` (a new module `registry` and its tests), `scripts/research/` and `docs/research/`. No TLA+ change is planned (§1.4) |

## 1. The rule and the questions it raises

### 1.1 The rule

A **mix registry** holds the cascade's active mixes, a queue of standby mixes, and every key
announcement of each mix. Anyone may present an accusation: a mix id, that mix's signed accepted
and output lists for one batch, and the sender's evidence `(m, expected)`. The registry:

1. refuses the accusation unless the mix is active;
2. looks up the mix's public key **for the key epoch named in the lists**, among its recorded
   announcements;
3. refuses it unless `proves_drop` accepts the evidence under that key;
4. removes the mix and puts the next standby mix in its position. If no standby is left, the
   cascade **halts**: it refuses to run until one is added.

There is no other way to remove a mix.

### 1.2 Questions

| Question | Why it matters |
|---|---|
| **Can an honest mix be framed?** | If a corrupt sender, alone or with a corrupt mix, can produce an accusation that removes an honest mix, the rule is a weapon. Any sender can trigger it, because every sender checks |
| **Can a corrupt mix escape by rotating its key?** | Signed lists verify only against the key for their own epoch (`SignedList::verify` checks `epoch`). A registry that checks against the mix's current key alone would refuse evidence from before a rotation |
| **Does removal restore liveness?** | Without removal, one corrupt mix can discard every run of every epoch, forever (K2) |
| **What does it need from outside?** | Removal deters only if a removed mix cannot come back under a new identity. Admission of mixes is out of scope here, so the study measures how the result scales with the number of corrupt identities |

### 1.3 Why framing should fail

`proves_drop` recomputes the sealed input from `(m, expected)`. Sealing is deterministic given the
mix's encapsulation key, the associated data, the plaintext and `m`. So the recomputed input
matches an accepted entry only if that input really was `seal(expected, m)`. An honest mix that
accepted such an input decrypts it to `expected` (ML-KEM correctness) and outputs it. An input that
does not decrypt is rejected, so it never appears in the accepted list. Framing an honest mix
therefore needs one of these:

- a forged LMS signature on a list;
- a SHA-256 collision between list entries;
- an ML-KEM decryption failure that still lets the AEAD open.

The first two rest on the existing assumptions (A-HASH, LMS). For the third, an ML-KEM
decryption failure under implicit rejection yields an unrelated key, so the AEAD open fails and
the input is rejected. These are arguments, not proofs. The tests exercise concrete framing
strategies against them.

### 1.4 Design

| Component | Design |
|---|---|
| Rust: `src/registry.rs` | `MixRegistry::new(active, standby)`, `announce(KeyAnnouncement)` (verified under the mix's signing key and recorded), `route()` (`None` when halted), `accuse(mix, &HopLists, &Receipt) -> Result<Removal, AccuseError>`. `Removal` is `Replaced { removed, by }` or `Halted { removed }` |
| Rust: `tests/removal.rs` | The tests in §2. The existing tests stay unchanged |
| Python: `scripts/research/removal.py` | Over `T` epochs, a pool of mixes with `c` corrupt ones, a cascade of 3 and up to 50 runs per epoch. In each run with a corrupt mix in the cascade, one of them, chosen uniformly, makes one attempt, with the per-attempt success and detection probabilities measured by `sybil-swap-denial-study.md`. A success installs the roster and ends the epoch; a detection or an expiry re-runs it. Worst case for the defence: the corrupt mixes are first in line, filling the initial cascade and the front of the standby queue. Compares no removal (R0) with removal and replacement (R1) |
| TLA+ | Not changed. The rule's safety is the soundness of `proves_drop`, which the Rust tests exercise. Its liveness effect is counted in Python |

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| MH1 | **Removal works.** The last mix swaps a present sender's letter, and the window discards. The sender's receipt, as an accusation, removes that mix and puts the standby in its place. A re-run through the new cascade installs | Rust `proven_mix_is_replaced_and_the_rerun_installs` | Any step differs |
| MH2 | **No framing by a sender.** Against an honest mix, a corrupt sender's accusations are refused when it: uses the wrong `m`; names another sender's `expected`; pairs lists from different batches; presents one hop's lists against the next hop's mix; or presents lists signed by a different mix under the honest mix's id | Rust `sender_cannot_frame_an_honest_mix` | Any accusation removes the mix |
| MH3 | **No framing with an upstream mix.** A corrupt hop 0 colludes with a corrupt sender and forwards crafted items to honest hop 1: one sealed to a different plaintext, and one of garbage bytes. No accusation removes hop 1. The garbage case yields a valid accusation against **hop 0**, the colluder | Rust `upstream_collusion_cannot_frame_and_blames_itself` | Hop 1 is removed, or hop 0's accusation is refused |
| MH4 | **Rotation does not escape.** The mix swaps, then rotates its key. The registry, holding the announcement, still removes it on the old evidence. A mutant that verifies against the current key alone refuses it | Rust `rotation_does_not_escape_removal`; mutant | The accusation is refused, or the mutant still removes |
| MH5 | **Only active mixes, and halting.** A second accusation against an already removed mix is refused. With no standby left, removal halts the cascade and `route()` returns `None` | Rust `removed_mix_cannot_be_removed_again_and_empty_standby_halts` | Either differs |
| MH6 | **Liveness without removal (R0).** With one corrupt mix always in the cascade, H-20 Lomax probabilities, and attempts in every run, a share `1 − (1 − p_s)^50` of epochs installs a Sybil, and nearly all the rest reach the 50-run cap with no roster. Predicted at `p_s = 0.01443`: about 52% Sybil epochs, about 48% capped | `removal.py` | Either share is off by more than 3 percentage points |
| MH7 | **Removal bounds the damage.** Under R1 with `c` corrupt mixes in a pool of 30, first in line, every discard removes a corrupt mix, so discards are at most `c`. Expected Sybils over the whole run are within 30% of `c·p_s/p_d` (0.0147 per corrupt mix at H-20 Lomax), for `c` of 1, 3 and 10 | `removal.py` | Discards exceed `c`, or Sybils are outside 30% |

## 3. Results

To be filled after the runs.

## 4. What this means

To be filled after the runs.
