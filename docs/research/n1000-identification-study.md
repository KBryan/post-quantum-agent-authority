# Identification at N = 1,000

This follows from `rerun-identification-study.md` §4, Limits: at `N = 40`, identification speed
followed the per-epoch exclusion share counted over all runs, and "the proportionality found here
is expected to carry over, but that is not tested: identification at `N = 1,000` is not
simulated."

| Item | Value |
|---|---|
| Base | `main` at `0898383` |
| Branch | `research/n1000-identification` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

At `N = 1,000`, re-runs are more frequent than at `N = 40`. `deadline-length-study.md` measured the
per-epoch excluded share there as up to 5.7 times the single-run miss rate `a(D)`. If
identification speed follows that share, counting re-runs should speed identification by about
that factor. This study tests that.

### 1.1 A faster model, and why it is valid

The full model of `rerun.py` simulates every online and offline period of every principal. At
`N = 1,000` over the thousands of epochs that identification needs, that is too slow in pure
Python: about a minute per trial.

A principal misses a run starting at `t` only if it is offline at `t` and stays offline until
`t + D`, which needs an offline period of length at least `D`. Short offline periods never cause a
miss. So only the **long** offline periods matter. In a renewal process, the long ones arrive after
a geometric number of cycles, and a geometric sum of many cycles is close to exponential (Rényi's
theorem). This study therefore models each principal's long outages as:

- a Poisson process with rate `S(D) / c`, where `S(D)` is the chance an offline period lasts at
  least `D`, and `c = μ_on + μ_off` is the mean cycle;
- lengths drawn from the offline distribution conditioned on being at least `D`.

This reproduces `a(D)` exactly:

```
a(D) = (S(D) / c) · E[L − D | L ≥ D]
```

For both distributions this gives the formulas of `deadline-length-study.md` §1.1:

- **exponential:** `S(D) = e^−D` and `E[L − D | L ≥ D] = 1`, so `a(D) = 0.1 e^−D`;
- **Lomax:** `S(D) = (1 + 2D)^−1.5` and `E[L − D | L ≥ D] = 1 + 2D`, so
  `a(D) = 0.1 (1 + 2D)^−0.5`.

The approximation is in the gaps between long outages, which is why NH1 tests it against the full
model before any result rests on it.

The model is otherwise that of `rerun-identification-study.md`:

- principals are **independent** (`ρ = 0`; no provider groups);
- epochs every `T = 100`, with P1 re-runs up to 50 runs;
- dummy cover at rate 0.5, with a perfect behaviour signal;
- the **first** and **all** variants are paired as before.

The posterior is checked every 10 epochs, so identification times are rounded up to a multiple
of 10.

### 1.2 Cases at `N = 1,000`

| Case | `D` | `a(D)` | From `deadline-length-study.md` §3.2 |
|---|---|---|---|
| Lomax | 100 | 0.0071 | 7.5 runs, excluded share 0.0206 (2.9 `a`) |
| Exponential | 4 | 0.0018 | 6.1 runs, excluded share 0.0105 (5.7 `a`) |

`non-checker-exclusion-study.md` XH7 observed identification in about `ln(20N) / s` epochs, half
its first estimate, where `s` is the excluded share. At `N = 1,000` that predicts:

- Lomax: about 1,400 epochs for **first** and 480 for **all**;
- exponential: about 5,500 for **first** and 940 for **all**.

The cap is therefore 20,000 epochs.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| NH1 | **The fast model matches the full one.** (a) At `N = 40`, Lomax `D = 10`, its **first** and **all** medians are within 20% of `rerun-identification-study.md` (386.5 and 308.5). (b) At `N = 1,000`, its mean runs and excluded share are within 20% of `deadline-length-study.md` for both cases above | `n1000.py nh1` (200 trials for (a), 100 epochs for (b)) | Any figure is off by more than 20% |
| NH2 | **Re-runs speed identification in proportion to the extra exclusions at `N = 1,000` too.** For both cases, the ratio of medians (first/all) is within a factor of 1.5 of the ratio of mean excluded shares (all/first). Expected: about 2.9 and 5.7 | `n1000.py nh2` (100 paired trials each, cap 20,000) | Either is outside that factor |
| NH3 | **The `ln(20N)/s` rule predicts the time.** Every median in NH2 is within a factor of 2 of `ln(20 000) / s`, with `s` the variant's measured excluded share | `n1000.py nh2` (same runs) | Any median is outside that factor |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `df52022` | `scripts/research/n1000.py` and `test_n1000.py` (7 tests; 61 in the directory, all passing) | `results/2026-12-16-df52022/n1000-identification/` (`nh.json`, `nh.txt`, `diagnostic-repeats.*`, `COMMANDS.md`; about 3.5 minutes) |

### 3.1 The fast model against the full one (NH1)

| Check | Full model | Fast model | Difference |
|---|---|---|---|
| `N = 40`, Lomax `D = 10`, median epochs, **first** | 386.5 | 399.5 | +3.4% |
| `N = 40`, Lomax `D = 10`, median epochs, **all** | 308.5 | 315 | +2.1% |
| `N = 1,000`, Lomax `D = 100`, mean runs / excluded share | 7.51 / 0.0206 | 7.93 / 0.0200 | +5.6% / −3.0% |
| `N = 1,000`, exponential `D = 4`, mean runs / excluded share | 6.07 / 0.0105 | 5.73 / 0.0101 | −5.6% / −4.1% |

### 3.2 Identification at `N = 1,000` (100 paired trials, cap 20,000 epochs, checked every 10)

| Case | Mean runs | Excluded share, first / all | Ratio | Median epochs, first / all | Ratio | **all** no later | `ln(20N)/s`, first / all | Median ÷ prediction, first / all |
|---|---|---|---|---|---|---|---|---|
| Lomax, `D = 100` | 8.55 | 0.0070 / 0.0221 | 3.16 | 2,700 / 1,110 | 2.43 | 99% | 1,417 / 449 | 1.91 / **2.47** |
| Exponential, `D = 4` | 5.96 | 0.0018 / 0.0106 | 5.78 | 6,530 / 1,190 | 5.49 | 100% | 5,408 / 935 | 1.21 / 1.27 |

All 100 trials identified the target in both variants of both cases. In the **all** variant, 90
epochs (Lomax) and 6 (exponential) across all trials reached the 50-run cap and installed nothing.

**Diagnostic, run afterwards** (`diagnostic-repeats.txt`): of the principal-epochs excluded over all
runs, the share whose principal was also excluded in the previous epoch is **0.910** for Lomax
`D = 100` and **0.022** for exponential `D = 4` (2,000 epochs, one seed each).

### 3.3 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| NH1 | Every figure within 6% (§3.1) | **Holds**: the fast model can stand in for the full one at these settings |
| NH2 | Lomax: median ratio 2.43 against share ratio 3.16 (a factor of 1.30). Exponential: 5.49 against 5.78 (1.05) | **Holds**. The expected 2.9 and 5.7 were close to the measured share ratios, 3.16 and 5.78 |
| NH3 | Exponential: 1.21 and 1.27 times the prediction. Lomax **first**: 1.91. Lomax **all**: **2.47** | **Falsified** for Lomax **all**, and Lomax **first** is near the limit. The diagnostic gives the likely reason: with heavy-tailed outages longer than the epoch spacing, 91% of exclusions repeat the previous epoch's, against 2% for exponential outages. The rule `ln(20N)/s` treats every exclusion as fresh. A repeated exclusion still carries information, since the behaviour draws are new each epoch, but it cannot rule out a rival that is already ruled out. That explanation fits the diagnostic but is not separately tested |

## 4. What this means

1. **The proportionality holds at `N = 1,000`.** Counting re-run exclusions speeds identification
   about in proportion to the extra exclusions: 5.5 times with exponential outages at `D = 4`, and
   2.4 times with heavy-tailed ones at `D = 100`. The first-run model understates the leak by
   these factors at this scale, against 1.0 to 1.25 at `N = 40`.
2. **What sets identification speed is the rate of *fresh* exclusions, not the excluded share.**
   With exponential outages the two are almost the same, and `ln(20N)/s` predicts the time within
   about 1.3 times. With heavy-tailed outages that last longer than the epoch spacing, most
   exclusions repeat, and identification is up to 2.5 times slower than the share alone suggests.
3. **For a deployment:** the leak from exclusion is about one identification per `ln(20N)/s`
   epochs, where `s` is the per-epoch exclusion share over all runs. At `N = 1,000` and shares of
   1–2%, that is roughly 500 to 1,000 epochs for a principal whose pseudonyms show a recurring
   behaviour perfectly. It is somewhat longer when outages persist across epochs. Whether that is
   acceptable depends on the epoch length and on how distinctive behaviour is, which a deployment
   would have to judge.

### Limits

- **The fast model** approximates the gaps between long outages as exponential. It matched the full
  model within 6% where they could be compared (§3.1), but was not compared at every setting.
- **Independent principals only** (`ρ = 0`); provider groups are not in the fast model.
- **The NH3 explanation** rests on one diagnostic run, not on a test designed in advance.
- **A perfect behaviour signal** throughout; with a noisy one, identification is much slower
  (`non-checker-exclusion-study.md` XH7: about 26 times at `N = 40`).
