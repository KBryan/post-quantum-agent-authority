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

To be filled after the runs.

## 4. What this means

To be filled after the runs.
