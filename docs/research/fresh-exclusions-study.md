# Fresh and repeated exclusions

This follows from `n1000-identification-study.md` NH3. With heavy-tailed outages at `N = 1,000`,
identification took 2.47 times as long as `ln(20N)/s` predicts, where `s` is the per-epoch
excluded share. A diagnostic found that 91% of those exclusions repeated the previous epoch's. The
study concluded that "what sets identification speed is the rate of *fresh* exclusions, not the
excluded share", and noted that this was "supported by the diagnostic but not separately tested".

This study tests it with an experiment designed for the purpose.

| Item | Value |
|---|---|
| Base | `main` at `4e99e41` |
| Branch | `research/fresh-exclusions` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

### 1.1 The strong claim cannot be right as stated

If only fresh exclusions carried information, a 91% repeat rate would slow identification about
11 times, not 2.47. So repeated exclusions must carry some information. A two-channel account,
based on `non-checker-exclusion-study.md` XH7, suggests which.

- **Rival elimination.** A rival is ruled out when it is excluded in an epoch where the target is
  present and real (the behaviour is seen, so the excluded rival cannot be its source). Once ruled
  out, it stays out, so a repeat of its exclusion adds nothing. Let an exclusion episode last a
  geometric number of epochs `L`, with persistence `p`. Then:
  - an episode eliminates a rival with probability `1 − E[0.5^L] = 0.5 / (1 − 0.5p)`;
  - episodes begin at rate `s(1 − p)` per epoch;
  - so a rival is eliminated at rate `λ(p) = 0.5 · s · (1 − p) / (1 − 0.5p)`.

  This falls to zero as `p → 1`. At `p = 0` it is `s/2`, as in XH7.
- **The target's own absences.** In every epoch where the target is excluded, the behaviour is
  missing. That counts against every present rival by about a factor of 2, whether or not the
  exclusion is a repeat, because the cover draws are new each epoch. This channel runs at rate `s`
  whatever `p` is. On its own, it needs about `k = log₂(19 (N − 1))` such epochs to bring the
  rivals' total weight below 0.05/0.95. At `N = 1,000`, `k = 14.2`.

So the account predicts that persistence slows identification, but only until the second channel
dominates: the time should **level off** near `k / s`, rather than grow as `1/(1 − p)`.

### 1.2 Experiment

Exclusion is modelled directly, with no outages, so that the excluded share is held fixed while
persistence varies:

- each principal's exclusion follows its own two-state Markov chain, with stationary probability
  `s = 0.02` and persistence `p = P(excluded next epoch | excluded now)`;
- it enters exclusion with probability `s (1 − p) / (1 − s)`;
- `N = 1,000`; dummy cover at rate 0.5, with a perfect behaviour signal; principal 0 is the target;
- `p` takes 0, 0.5, 0.9, 0.97 and 0.99;
- 100 trials per value, a cap of 20,000 epochs, and the posterior checked every 10 epochs.

The scorer is `n1000.py`'s, which `test_n1000.py` checks against the direct posterior.

Predictions at `s = 0.02`, `N = 1,000`:

- `ln(20N)/s` = 495 epochs;
- `k/s` = 711 epochs;
- the strong claim would predict `495/(1 − p)`: 4,950 at `p = 0.9` and 49,500 at `p = 0.99`.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| FH1 | **Calibration.** At `p = 0`, the median is within a factor of 1.5 of `ln(20N)/s` = 495 | `fresh.py` | Outside |
| FH2 | **Persistence slows identification.** The median rises with `p` at every step | `fresh.py` | Any step does not rise |
| FH3 | **The strong claim is false: the slowdown levels off.** At `p = 0.99`, where 99% of exclusions are repeats, the median is at most 3 times the `p = 0` median, and all 100 trials identify within the cap. The strong claim predicts about 100 times | `fresh.py` | Above 3 times, or any trial reaches the cap |
| FH4 | **The target's own channel sets the limit.** At `p = 0.99`, the median is within a factor of 1.5 of `k/s` = 711 | `fresh.py` | Outside |
| FH5 | **Rival elimination stops.** At `p = 0.99`, the mean number of rivals ruled out (posterior exactly zero) when `T` is identified is under half of that at `p = 0` | `fresh.py` | Not under half |

## 3. Results

To be filled after the runs.

## 4. What this means

To be filled after the runs.
