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

| Commit | Holds | Raw output |
|---|---|---|
| `4a8996d` | `scripts/research/fresh.py` and `test_fresh.py` (3 tests; 64 in the directory, all passing) | `results/2026-12-16-4a8996d/fresh-exclusions/` (`fh.json`, `fh.txt`, `diagnostic-first-episode.*`, `COMMANDS.md`; about 1.6 minutes) |

`N = 1,000`, `s = 0.02` (measured 0.0200 at every `p`), 100 trials per `p`, cap 20,000 epochs.

| `p` | Fresh share of exclusions | Median epochs | Ratio to `p = 0` | Strong claim, `1/(1 − p)` | Identified | Rivals ruled out at identification |
|---|---|---|---|---|---|---|
| 0 | 1.00 | 580 | 1.00 | 1 | 100 | 995.7 |
| 0.5 | 0.50 | 660 | 1.14 | 2 | 100 | 968.6 |
| 0.9 | 0.10 | 1,000 | 1.72 | 10 | 100 | 758.0 |
| 0.97 | 0.030 | 1,375 | 2.37 | 33 | 100 | 556.0 |
| 0.99 | 0.010 | 4,405 | **7.59** | 100 | **98** | 558.9 |

### 3.1 Diagnostic, run afterwards with the same seeds (`diagnostic-first-episode.txt`)

| `p` | Median epoch of `T`'s first exclusion | `ln 2 / (s (1 − p))` | Median identification (identified trials only) | Identified after `T`'s first exclusion |
|---|---|---|---|---|
| 0 | 28.5 | 34.7 | 580 | 100 of 100 |
| 0.5 | 77.5 | 69.3 | 660 | 100 of 100 |
| 0.9 | 308.5 | 346.6 | 1,000 | 100 of 100 |
| 0.97 | 991.5 | 1,155.2 | 1,375 | 100 of 100 |
| 0.99 | 4,037 | 3,465.7 | 4,280 | 98 of 98 |

### 3.2 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| FH1 | 580 against 495: a factor of 1.17 | **Holds** |
| FH2 | 580, 660, 1,000, 1,375, 4,405: rising at every step | **Holds** |
| FH3 | 7.59 times at `p = 0.99`, and 2 trials reached the cap | **Falsified.** The slowdown does not level off by `p = 0.99`. It is, however, far below the strong claim's 100 times: the strong claim is false too |
| FH4 | 4,405 against `k/s` = 711: a factor of 6.2 | **Falsified.** The two-channel account (§1.1) was wrong about the target's own channel. It assumed that channel runs at rate `s` whatever `p` is. It does run at `s` on average, but at high `p` the target's absences come in rare long episodes, starting at rate `s(1 − p)` |
| FH5 | 558.9 at `p = 0.99` against 995.7 at `p = 0`: 0.56 | **Falsified**, narrowly: rival elimination is cut by 44%, not by more than half |

**What the diagnostic suggests:** in every identified trial, at every `p`, identification came
after the target's first exclusion. At high persistence, identification follows soon after it: at
`p = 0.99`, a median first exclusion at epoch 4,037 and identification at 4,280; at `p = 0.97`,
992 and 1,375. The median wait for the first exclusion is close to `ln 2 / (s(1 − p))`, as for a
process that starts episodes at rate `s(1 − p)`. So the time is roughly the longer of two waits:
the share-driven time, about `ln(20N)/s`, and the wait for the target's own first exclusion
episode. This explanation was found after the run; it is not a tested hypothesis.

## 4. What this means

1. **Neither form of the claim survives.** "Only fresh exclusions count" predicts a 100-times
   slowdown at 99% repeats; the measured figure is 7.6. "Repeats count as much as fresh ones once
   the target's own channel takes over" predicts a levelling-off near 711 epochs; the measured
   figure is 4,405.
2. **What the data support instead (post hoc):** identification needs the target itself to be
   excluded at least once. Under persistence, the target's exclusions come in rare long episodes,
   so the wait for the first one, about `ln 2 / (s(1 − p))` epochs at the median, becomes the
   bottleneck. Once the target is in an episode, identification follows within a few hundred
   epochs here. Persistence therefore delays the leak, but does not prevent it.
3. **For `n1000-identification-study.md`:** its heavy-tailed case had 91% repeats. The
   Markov model at `p = 0.9` slows identification by 1.72 times, against about 1.9 there (2.47
   against the exponential case's 1.27 times the rule). The two are consistent, and §2 of this
   study replaces its conclusion about fresh exclusions.
4. **For a deployment:** a principal that is rarely excluded, but then for long, is safe until its
   first long exclusion and exposed soon after. The protective quantity is how rarely the target's
   own exclusion episodes begin, `s(1 − p)`, more than the overall excluded share.

### Limits

- **The two-wait explanation is post hoc**, supported by one diagnostic; a test designed for it
  would vary the target's own episode rate separately from the rivals'.
- **A Markov exclusion model**, independent across principals, with one value of `s` and `N`.
- **A perfect behaviour signal**, as throughout this line.
