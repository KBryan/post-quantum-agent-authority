# How long should the check window be?

This follows from `unequal-cover-rates-study.md` §4, item 4: the only lever found against the
exclusion leaks (S25, S26) is to keep exclusions rare, and "a generous deadline lowers `a`". This
study asks how much a longer deadline lowers `a`, and what it costs.

| Item | Value |
|---|---|
| Base | `main` at `ed62a44` |
| Branch | `research/deadline-length` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned: the deadline mechanism exists (`window-deadline-study.md`), and this is a question about its parameter |

## 1. The question

A deadline `D` has three effects under fail closed with exclusion (PA-DEADLINE, PA-EXCLUDE):

| Effect | Direction as `D` grows |
|---|---|
| Honest miss rate `a(D)`: the chance that an honest applicant fails to check within `D` | Falls |
| Privacy: identification time scales with `1/a` (`non-checker-exclusion-study.md` XH7), and the E2 samples per principal grow as `a · t` (`unequal-cover-rates-study.md` UH4) | Improves |
| Latency: an expired run costs `D`, and each corrupt applicant can expire one run (`window-deadline-study.md` §4) | Worsens |

How fast `a(D)` falls depends on how long honest principals stay offline. This repository has no
data on that. The study therefore **assumes** availability models and sweeps their parameters; it
measures nothing about real agents.

### 1.1 Availability model

Each principal alternates between online and offline periods, independently of the others. Online
periods are exponential with mean `μ_on`. Offline periods are either:

- **exponential** with mean `μ_off`, or
- **Lomax** (a shifted Pareto, heavy-tailed) with shape `α = 1.5` and the same mean `μ_off`, so
  scale `λ = μ_off (α − 1)`.

Time is measured in units of `μ_off`. The share of time offline is
`π_off = μ_off / (μ_on + μ_off)`; the baseline is `π_off = 0.1`.

A principal checks at the first moment it is online after the window opens; the check itself is
taken to be instantaneous. It misses the deadline exactly when it is offline at the opening and
stays offline for longer than `D`. In a stationary alternating renewal process, the remaining
offline time at a random moment follows the equilibrium distribution of the offline period. So:

| Offline periods | `a(D)` |
|---|---|
| Exponential | `π_off · exp(−D / μ_off)` |
| Lomax, shape `α`, scale `λ` | `π_off · (1 + D/λ)^−(α−1)` |

Under the heavy tail `a(D)` falls polynomially, not exponentially. At `π_off = 0.1` and
`α = 1.5`:

| Target `a` | `D`, exponential | `D`, Lomax |
|---|---|---|
| 0.01 | 2.3 `μ_off` | 49.5 `μ_off` |
| 0.001 | 4.6 `μ_off` | 4,999.5 `μ_off` |

### 1.2 Epoch model under P1

The epoch model has these parts:

- `N` applicants; run 1's window opens at time 0, with every principal in the stationary state.
- A run with non-checkers expires at its deadline. Its non-checkers are excluded, and the next
  run's window opens at once. Apply and mix time is ignored.
- Each principal's on/off process continues across runs.
- The epoch ends when a run has every remaining applicant checked, or at a cap of 50 runs.
- Corrupt applicants never check in their chosen run; with staggering, each withholds in a
  different run.

The figures measured are:

- runs per epoch;
- epoch latency: the expired runs' deadlines, plus the time the last run takes for everyone to
  check;
- the share of honest principals excluded per epoch, which is what the earlier privacy studies
  call `a`.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| LH1 | With exponential offline periods, a Monte Carlo of the on/off process started long before the window (a burn-in, not the formula) gives `a(D)` matching `π_off · exp(−D/μ_off)` at `D` = 0, 1, 2 and 4 | `deadline.py lh1` | Any point outside its 99% binomial interval |
| LH2 | The same for Lomax offline periods (`α = 1.5`) against `π_off (1 + D/λ)^−0.5`, at `D` = 0, 1, 10 and 100 | `deadline.py lh2` | Any point outside its 99% interval. A failure here could also come from slow convergence of the burn-in, since the Lomax variance is infinite; that is to be told apart before any verdict |
| LH3 | Liveness under P1 needs `N · a(D)` small, not just `a(D)`: each run excludes about `N · a` principals and expires unless all the rest check. With `N` = 100 and 1,000: when `N · a(D) ≤ 0.1`, mean runs per epoch is at most 1.2; when `N · a(D) ≥ 5`, at least half of epochs hit the 50-run cap | `deadline.py lh3` | Either bound is missed |
| LH4 | Consequence of LH3 under the heavy tail: at `N = 1,000`, `π_off = 0.1`, no `D` up to 1,000 `μ_off` gives a mean below 1.2 runs, while the exponential model does so by `D = 8 μ_off` | `deadline.py lh3` (same runs) | Either part fails |
| LH5 | `c` corrupt applicants that stagger their withholding add exactly `c` runs, and about `c · D` latency, when honest misses are negligible | `deadline.py lh5` | Runs differ from `c + 1` in any epoch with no honest miss |
| LH6 | Across runs, an honest principal's chance of being excluded in an epoch is about `R · a(D)`, where `R` is the mean number of runs, not `a(D)`. Prediction: within a factor of 1.5 of `R · a(D)` at every LH3 point where `R ≥ 2` and no epoch hits the cap (with the cap, `R · a` can exceed 1 and is no longer a probability) | `deadline.py lh3` (same runs) | Outside that factor at any such point |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `458ef0a` | `scripts/research/deadline.py` and `test_deadline.py` (10 tests; 35 in the directory, all passing) | `results/2026-12-16-458ef0a/deadline-length/` (`lh.json`, `lh.txt`, `COMMANDS.md`; about 27 s) |

Every figure assumes `π_off = 0.1`, with time in units of the mean offline period `μ_off`. The
epoch figures are over 100 epochs per point.

### 3.1 Miss rate `a(D)`: formula against a burn-in Monte Carlo (20,000 samples)

| Model | `D` | Formula | Observed | 99% interval |
|---|---|---|---|---|
| Exponential | 0 | 0.1000 | 0.0998 | 0.0945–0.1055 |
| | 1 | 0.0368 | 0.0375 | 0.0334–0.0402 |
| | 2 | 0.0135 | 0.0133 | 0.0114–0.0156 |
| | 4 | 0.0018 | 0.0019 | 0.0011–0.0026 |
| Lomax `α = 1.5` | 0 | 0.1000 | 0.0978 | 0.0945–0.1055 |
| | 1 | 0.0577 | 0.0549 | 0.0535–0.0620 |
| | 10 | 0.0218 | 0.0200 | 0.0192–0.0245 |
| | 100 | 0.0071 | 0.0058 | 0.0055–0.0086 |

### 3.2 Epochs under P1

| Model | `N` | `D` | `a(D)` | `N · a` | Mean runs | Capped | Honest share excluded | Ratio to `a` | Mean latency (uncapped) |
|---|---|---|---|---|---|---|---|---|---|
| Exponential | 100 | 0.5 | 0.061 | 6.1 | 8.9 | 0 | 0.226 | 3.7 | 4.2 |
| | 100 | 1 | 0.037 | 3.7 | 8.5 | 0 | 0.193 | 5.2 | 8.2 |
| | 100 | 2 | 0.014 | 1.4 | 3.1 | 0 | 0.036 | 2.6 | 5.7 |
| | 100 | 4 | 0.0018 | 0.18 | 1.16 | 0 | 0.0017 | 0.93 | 3.0 |
| | 100 | 8 | 0.00003 | 0.003 | 1.01 | 0 | 0.0001 | — | 3.1 |
| | 1,000 | 0.5 | 0.061 | 61 | 50 | 100 | 0.739 | 12 | — |
| | 1,000 | 1 | 0.037 | 37 | 49.9 | 98 | 0.711 | 19 | 43.6 |
| | 1,000 | 2 | 0.014 | 14 | 50.0 | 99 | 0.451 | 33 | 97.9 |
| | 1,000 | 4 | 0.0018 | 1.8 | 6.1 | 0 | 0.0105 | 5.7 | 23.9 |
| | 1,000 | 8 | 0.00003 | 0.034 | 1.00 | 0 | 0.0000 | — | 5.0 |
| Lomax | 100 | 1 | 0.058 | 5.8 | 4.6 | 0 | 0.106 | 1.8 | 4.1 |
| | 100 | 10 | 0.022 | 2.2 | 2.8 | 0 | 0.032 | 1.5 | 22.8 |
| | 100 | 100 | 0.0071 | 0.71 | 1.65 | 0 | 0.0084 | 1.2 | 100.4 |
| | 100 | 1,000 | 0.0022 | 0.22 | 1.20 | 0 | 0.0024 | 1.1 | 341.5 |
| | 1,000 | 1 | 0.058 | 58 | 50.0 | 99 | 0.523 | 9.1 | 44.8 |
| | 1,000 | 10 | 0.022 | 22 | 46.1 | 78 | 0.264 | 12 | 322.9 |
| | 1,000 | 100 | 0.0071 | 7.1 | 7.5 | 0 | 0.021 | 2.9 | 722.9 |
| | 1,000 | 1,000 | 0.0022 | 2.2 | 2.5 | 0 | 0.0032 | 1.4 | 2,080.6 |

### 3.3 Staggered corrupt holdouts (exponential, `N = 100`, `D = 8`)

| `c` | Epochs with no honest miss | Of those, runs = `c + 1` | Mean latency | `c · D` |
|---|---|---|---|---|
| 1 | 99 | 99 | 10.9 | 8 |
| 2 | 100 | 100 | 18.8 | 16 |
| 3 | 100 | 100 | 26.5 | 24 |

The latency beyond `c · D` is the last run's time for everyone to come online, about 3 at
`N = 100` (§3.2).

### 3.4 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| LH1 | All four points inside their 99% intervals (§3.1) | **Holds** |
| LH2 | All four inside. At `D = 100` the observed 0.0058 sits near the bottom of its interval, which may be the burn-in under-sampling the longest offline periods (infinite variance) | **Holds** |
| LH3 | Where `N · a ≤ 0.1`, mean runs 1.01 and 1.00. Where `N · a ≥ 5`, the cap was hit in most epochs at `N = 1,000` (100, 98, 99, 99 and 78 of 100), but **in none** at `N = 100` (exponential, `N · a` = 6.1; Lomax, 5.8) or at `N = 1,000` for Lomax at `D = 100` (`N · a` = 7.1). Those epochs finished in 4.6 to 8.9 runs on average | **Falsified** in its second part. The reasoning treated every run's miss rate as `a(D)`. It is not: a principal that checked in one run was online recently, so it rarely misses the next. Exclusion removes the principals in long offline periods first, and the misses dry up. Only when `N · a` is far larger (14 or more here) does the cascade run to the cap |
| LH4 | Lomax at `N = 1,000`: mean runs 50.0, 46.1, 7.5 and 2.5 for `D` up to 1,000. Exponential reaches 1.00 at `D = 8` | **Holds** |
| LH5 | In every epoch with no honest miss (99, 100 and 100), runs = `c + 1`. Latency `c · D` plus the last run, about 3 | **Holds** |
| LH6 | Points with `R ≥ 2` and no cap: the honest share excluded is 0.39 to 0.84 of `R · a`, and inside the factor of 1.5 at only two of the eight points | **Falsified**, for the same reason as LH3. Later runs miss far less than `a(D)`. The share excluded is better read as a multiple of `a(D)` alone: 1.1 to 5.7 times where no epoch was capped (§3.2) |

## 4. What this means

1. **The tail of offline periods decides everything.** With exponential offline periods, `a(D)`
   falls by a factor of `e` for each `μ_off` added: 8 `μ_off` gives `a = 3 × 10⁻⁵`. With a heavy
   tail (`α = 1.5`), 50 `μ_off` gives 1% and 5,000 `μ_off` gives 0.1%. Whoever deploys a deadline
   needs data on how long their principals' offline periods last, in particular on its tail; the
   mean alone is not enough.
2. **Liveness at scale needs `N · a(D)` of order 1 or less.** At `N = 1,000` and a short
   deadline, P1 cascades: 45–74% of honest principals are excluded and the epoch is still running
   at 50 runs. Near `N · a ≈ 2`, P1 converges in a few runs (6.1 and 2.5 at `N = 1,000`).
3. **The exclusion rate is a few times `a(D)`, not `a(D)`.** Re-runs add exclusions, but fewer
   than the number of runs suggests (LH3 and LH6 falsified). For the privacy studies, the `a` that
   matters (`non-checker-exclusion-study.md` XH7, `unequal-cover-rates-study.md` UH4) is this
   per-epoch exclusion share: 1.1 to 5.7 times `a(D)` in the uncapped cases here.
4. **A long deadline is cheap against honest absence, but not against corrupt holdouts.** When
   nobody misses, the epoch ends as soon as everyone has checked, whatever `D` is. Each corrupt
   holdout adds `D` (LH5). Under the heavy tail, the `D` that makes exclusions rare (thousands of
   `μ_off`) makes each holdout cost the same. **No deadline under the heavy tail is good on both
   counts:** a short one leaks privacy and risks the cascade, a long one hands every corrupt
   applicant a long delay.
5. **The recommendation, as a research finding and not a design decision:** measure the offline
   distribution first. If it is light-tailed, a deadline of about `ln(N · π_off) + 2` mean offline
   periods keeps `N · a` near 0.1; here that is 6.6 `μ_off` at `N = 1,000`. If it is heavy-tailed,
   the deadline alone cannot make exclusions rare, and the exclusion leaks (S25, S26) and the
   holdout delay have to be accepted or handled by another design.

### Limits

- **Assumed availability:** independent principals with exponential online periods, and
  exponential or Lomax offline periods. Real outages are correlated (a network or provider failure
  takes many principals offline at once), which would make the cascade worse. There is no data
  here on real agents.
- **Instantaneous checks and re-runs:** checking, applying and mixing take no time.
- **Corrupt behaviour:** only staggered holdouts; corrupt principals do not adapt to the honest
  misses.
- **The burn-in for the Lomax case** may under-sample the longest offline periods (LH2).
- **No change to the threat model:** the holdout delay is already recorded in
  `window-deadline-study.md` §4, and liveness is not one of CP1–CP7.
