# The target's episode rate and its rivals'

This follows from `fresh-exclusions-study.md` §4. That study found, after its run, that
identification came after the target's own first exclusion in every trial, and suggested that, under
persistence, the wait for that first exclusion is the bottleneck. It noted that "a test designed
for it would vary the target's own episode rate separately from the rivals'". This is that test.

| Item | Value |
|---|---|
| Base | `main` at `45bdca8` |
| Branch | `research/target-episode-rate` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

### 1.1 Two channels, each with its own clock

Following `fresh-exclusions-study.md` §1.1, the adversary has two ways to single out the target `T`:

| Channel | How it works | Driven by | Time on its own at `N = 1,000`, `s = 0.02` |
|---|---|---|---|
| **Rival elimination** | A rival excluded in an epoch where `T` is present and real is ruled out | The **rivals'** episode starts: rate `λ(p_r) = 0.5 s (1 − p_r)/(1 − 0.5 p_r)` per rival | About `ln(20N)/λ`: **990** epochs at `p_r = 0`, about 50,000 at `p_r = 0.99` |
| **Target absence** | Each epoch `T` is excluded counts against every present rival | **`T`'s** exclusions, which first need `T`'s first episode | About `k/s` = **711** epochs once `T`'s exclusions arrive freely (`p_t = 0`), plus the wait for the first one, a median of about `ln 2/(s(1 − p_t))`: 3,466 at `p_t = 0.99` |

`fresh-exclusions-study.md` varied a single `p` for everyone, so both channels slowed together. If
the account is right, identification takes about as long as the **faster** channel, with some
speed-up when both are active. The wait for `T`'s first exclusion is then the bottleneck only when
rival elimination is also slow. That would correct the earlier reading that identification
"needs" `T`'s exclusion.

### 1.2 Configurations

All runs use `N = 1,000` and `s = 0.02` for every principal, with dummy cover at rate 0.5, a
perfect behaviour signal, the `n1000.py` scorer, 100 trials, a cap of 20,000 epochs, and checks
every 10 epochs.

| | Rivals `p_r` | Target `p_t` | Target exclusion | Faster channel predicted |
|---|---|---|---|---|
| A | 0 | 0.99 | Normal | Elimination: about 990 |
| B | 0.99 | 0 | Normal | Target absence: about 711 |
| C | 0.99 | 0.99 | Normal | Neither fast: about 3,466 + a few hundred (replicates `fresh-exclusions-study.md`, 4,405) |
| D | 0 | — | **Never** excluded | Elimination only: about 990 |
| E | 0.99 | 0 | Suppressed until epoch `W = 2,000` | Target absence after `W`: about 2,000 + 711 |

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| EH1 | **A:** median within a factor of 1.5 of 990, and under half of C's median | `targeted.py` | Either fails |
| EH2 | **B:** median within a factor of 1.5 of 711 | `targeted.py` | Outside |
| EH3 | **C:** median within 20% of `fresh-exclusions-study.md`'s 4,405 (same model, different seeds) | `targeted.py` | Outside |
| EH4 | **D:** identification **without** the target ever being excluded, in all 100 trials, with median within a factor of 1.5 of 990 | `targeted.py` | Any trial reaches the cap, or the median is outside |
| EH5 | **E:** no trial identifies before `W = 2,000`, and the median lies between 2,000 and 2,000 + 1.5 × 711 = 3,067 | `targeted.py` | Either fails |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `a2102ff` | `scripts/research/targeted.py` and `test_targeted.py` (3 tests; 67 in the directory, all passing) | `results/2026-12-16-a2102ff/target-episode-rate/` (`eh.json`, `eh.txt`, `COMMANDS.md`; about 1.8 minutes) |

100 trials per configuration, cap 20,000 epochs, checked every 10.

| | `p_r` | `p_t` | Target exclusion | Predicted | Median epochs | Range | Identified | Identified with `T` never excluded |
|---|---|---|---|---|---|---|---|---|
| A | 0 | 0.99 | Normal | about 990 | **710** | 20–1,120 | 100 | 90 |
| B | 0.99 | 0 | Normal | about 711 | **730** | 410–1,160 | 100 | 0 |
| C | 0.99 | 0.99 | Normal | about 3,466 + (4,405 before) | **3,735** | 70–19,950 | 95 | 0 |
| D | 0 | — | Never | about 990 | **725** | 510–1,220 | 100 | **100** |
| E | 0.99 | 0 | Suppressed to 2,000 | 2,000–3,067 | **2,690** | 2,360–3,140 | 100 | 0 |

### 3.1 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| EH1 | A: 710, a factor of 1.39 below 990, and under half of C's 3,735 | **Holds** |
| EH2 | B: 730 against 711 | **Holds** |
| EH3 | C: 3,735 against 4,405, 15% lower | **Holds** |
| EH4 | D: all 100 identified with `T` never excluded; 725 against 990, a factor of 1.37 | **Holds** |
| EH5 | E: earliest identification at 2,360, after `W`; median 2,690, inside 2,000–3,067 | **Holds** |

The elimination channel is faster than its estimate (710 and 725 against 990), by about the same
factor of 1.4 that `non-checker-exclusion-study.md` XH7 found for its first estimate. The estimate
counts only clean eliminations, and partial evidence from other epochs also helps.

## 4. What this means

1. **Identification takes about as long as the faster of two channels.** Rivals' fresh episodes rule
   them out one by one. The target's own exclusions count against everyone present. When either
   is fast, identification is fast (A, B, D: 710–730 epochs). Only when both are slow is it slow
   (C: 3,735).
2. **The earlier reading needs correcting.** `fresh-exclusions-study.md` found that identification
   always came after the target's first exclusion, and suggested that this wait is the bottleneck.
   That is true only when the rivals persist too, as in its experiment, where everyone shared one
   `p`. In D the target is **never** excluded and is still identified in every trial. The earlier
   observation was incidental: with fresh exclusions, the target is excluded early anyway.
3. **A principal's own reliability does not protect it.** A principal that is never offline is
   identified as fast as any other (D), through its rivals' exclusions: each time a rival is absent
   while the behaviour appears, that rival is cleared. What protects a target is that **the whole
   population's** exclusion episodes are rare, in particular those of the principals it hides
   among.
4. **For a deployment:** the leak from exclusion is set by the faster of two rates at which
   exclusion episodes begin, `s(1 − p)`: the target's own, and its rivals'. A target is protected
   only while both are slow; a frequent, short absence of its own (B) exposes it as surely as its
   rivals' (A, D).
   `heavy-correlated-outages-study.md` found that shared, heavy-tailed outages with light-tailed
   individual ones never let the target be identified. That fits: there, individuals were never
   excluded alone, so neither channel could single out a member of a group.

### Limits

- **A Markov exclusion model**, independent across principals, one `s` and `N`, a perfect behaviour
  signal.
- **The two-channel estimates** are approximate: the elimination estimate is about 1.4 times
  pessimistic here.
- **This study tests the account at its extremes** (`p` of 0 and 0.99); intermediate mixtures of
  target and rival persistence were not run.
