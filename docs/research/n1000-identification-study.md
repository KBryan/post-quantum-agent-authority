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

To be filled after the runs.

## 4. What this means

To be filled after the runs.
