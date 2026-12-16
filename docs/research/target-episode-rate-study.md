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

To be filled after the runs.

## 4. What this means

To be filled after the runs.
