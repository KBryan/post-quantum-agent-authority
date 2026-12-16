# Correlated outages and the check window

This follows from `deadline-length-study.md` §4, Limits: "Real outages are correlated (a network
or provider failure takes many principals offline at once), which would make the cascade worse."
That sentence was a guess. This study tests it, and asks what correlated outages do to the
exclusion leaks (S25, S26).

| Item | Value |
|---|---|
| Base | `main` at `c77c6ea` |
| Branch | `research/correlated-outages` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

In `deadline-length-study.md` every principal goes offline independently. Real principals share
providers, networks and regions, and an outage of one takes all its principals offline together.
This changes the **pattern** of misses even when each principal's own miss rate stays the same.
Misses come in blocks, so they come in fewer events, each larger.

### 1.1 Model

Each of `N` principals belongs to one of `G` equal provider groups. A principal is online exactly
when both its own on/off process and its provider's are online. Both processes have exponential
online and offline periods, with mean offline period 1, the time unit. The total offline share is
held at `π_off = 0.1`, and `ρ` sets how much of it comes from the provider:

- provider offline share `π_s = 0.1 ρ`;
- individual offline share `π_i = 1 − 0.9 / (1 − π_s)`, so that `(1 − π_i)(1 − π_s) = 0.9`.

`ρ = 0` is the independent model of `deadline-length-study.md`. Here `ρ` takes 0, 0.5 and 0.9,
with `N = 1,000` and `G = 10` (100 principals per provider). The epoch rules are those of
`deadline-length-study.md` §1.2: P1, a 50-run cap, and instantaneous checks and re-runs.

For the intersection question (Q3 below), exclusion is modelled directly, as in
`non-checker-exclusion-study.md`:

- `N = 40` in 4 groups of 10, under dummy cover at rate 0.5, with a perfect behaviour signal;
- each epoch, each group is excluded with probability `a_g = 0.1 ρ`;
- each principal is also excluded alone with probability `a_i`;
- `a_g` and `a_i` are set so that a principal's total exclusion rate is 0.1.

Exclusion is independent of which principal is the B-principal, so the existing likelihood
`exclusion_likelihoods` applies unchanged.

### 1.2 Questions

| | Question |
|---|---|
| Q1 | Does correlation change a principal's own miss rate `a(D)`? |
| Q2 | Does it make the P1 cascade worse, as the earlier study guessed, or better? And what does it do to the spread of exclusions between epochs? |
| Q3 | Does it make identification by exclusion faster or slower, and what does it reveal instead? |

### 1.3 Expectations, before the runs

- **Q2:** the cascade is driven by the number of miss **events** per run. Under correlation that
  is about `N · a_i + G · a_s`, which is smaller than `N · a`, so the cascade should be **less**
  likely. But one provider event excludes 100 principals at once, so the share excluded in an
  epoch should have a much heavier upper tail.
- **Q3:** a group exclusion tells the adversary only which group the B-principal is in. Within the
  group, only individual exclusions help, and they are rarer. Identification of the individual
  should be slower, and identification of its group faster.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| OH1 | With `ρ = 0`, the model reproduces the independent one: `a(D)` from the simulation matches `π_off · e^−D` at `D` = 0, 1, 2 and 4 (99% interval) | `outages.py oh1` | Any point outside |
| OH2 | With `ρ` = 0.5 and 0.9, the marginal `a(D)` stays within 25% of `0.1 · e^−D` at `D` = 1, 2 and 4: correlation changes who misses together, not how often each misses | `outages.py oh2` | Any point off by more than 25%, beyond its 99% interval |
| OH3 | **The cascade is less likely under correlation.** At `N = 1,000`, `D = 2`, where the independent model hit the cap in 99 of 100 epochs: at `ρ = 0.9`, fewer than half the epochs hit the cap, and the mean runs per epoch is at most 5. At `D` = 2, 4 and 8, mean runs at `ρ = 0.9` is at most that at `ρ = 0` | `outages.py oh3` (200 epochs per point) | Either part fails. This would confirm the earlier guess |
| OH4 | **Exclusions are lumpier.** At `D = 4`, 1,000 epochs: at `ρ = 0.9`, at least 0.5% of epochs exclude 10% or more of honest principals; at `ρ = 0`, none do | `outages.py oh4` | Either bound is missed |
| OH5 | **Identification by exclusion is slower, and the target's group is found first.** `N = 40`, total exclusion rate 0.1: the median epochs to identify the target at `ρ = 0.9` is at least twice that at `ρ = 0` (`non-checker-exclusion-study.md` XH7: 69.5). At `ρ = 0.9`, the target's group reaches posterior mass 0.95 in at most half the epochs needed for the target itself | `outages.py oh5` (200 runs per point) | Either part fails |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `d57c840` | `scripts/research/outages.py` and `test_outages.py` (7 tests; 42 in the directory, all passing) | `results/2026-12-16-d57c840/correlated-outages/` (`oh.json`, `oh.txt`, `diagnostics.txt`, `COMMANDS.md`; about 24 s) |

### 3.1 Marginal miss rate `a(D)` (40,000 principals in groups of 10)

| `ρ` | `D` | `0.1 · e^−D` | Observed | Relative error | Inside the binomial 99% interval |
|---|---|---|---|---|---|
| 0 | 0 | 0.1000 | 0.0992 | −0.8% | Yes |
| 0 | 1 | 0.0368 | 0.0359 | −2.5% | Yes |
| 0 | 2 | 0.0135 | 0.0120 | −11% | **No** (0.01202 against a lower bound of 0.01205) |
| 0 | 4 | 0.0018 | 0.0013 | −29% | Yes |
| 0.5 | 1, 2, 4 | | 0.0372, 0.0130, 0.0033 | +1%, −4%, **+77%** | Yes, yes, **no** |
| 0.9 | 1, 2, 4 | | 0.0370, 0.0127, 0.0019 | 0%, −6%, +1% | Yes |

### 3.2 Epochs under P1 (`N = 1,000`, 10 providers, 200 epochs per point)

| `D` | `ρ` | Mean runs | Capped | Mean latency (uncapped) | Mean share excluded | 99th percentile | Largest | Epochs excluding ≥ 10% |
|---|---|---|---|---|---|---|---|---|
| 2 | 0 | 50.0 | 198 | 92.0 | 0.450 | 0.482 | 0.487 | 200 |
| 2 | 0.5 | 43.3 | 109 | 70.1 | 0.429 | 0.676 | 0.740 | 198 |
| 2 | 0.9 | 4.9 | 0 | 9.3 | 0.068 | 0.324 | 0.410 | 85 |
| 4 | 0 | 5.8 | 0 | 22.6 | 0.010 | 0.051 | 0.060 | 0 |
| 4 | 0.5 | 3.4 | 0 | 12.8 | 0.010 | 0.116 | 0.202 | 10 |
| 4 | 0.9 | 1.4 | 0 | 4.1 | 0.004 | 0.102 | 0.200 | 6 |
| 8 | 0 | 1.03 | 0 | 5.3 | 0.0000 | 0.001 | 0.002 | 0 |
| 8 | 0.5 | 1.04 | 0 | 5.2 | 0.0001 | 0.003 | 0.007 | 0 |
| 8 | 0.9 | 1.01 | 0 | 3.5 | 0.0000 | 0.001 | 0.002 | 0 |

OH4, at `D = 4` over 1,000 epochs: at `ρ = 0`, mean runs 6.1, share excluded 0.011 on average,
99th percentile 0.054, largest 0.093, and no epoch at 10% or more. At `ρ = 0.9`: mean runs 1.4,
share 0.003 on average, 99th percentile 0.101, largest 0.107, and **27** epochs at 10% or more.

### 3.3 Identification by grouped exclusion (`N = 40`, 4 groups of 10, 200 runs)

| `ρ` | Group rate `a_g` | Individual rate `a_i` | Median epochs to identify `T` | Median epochs to find `T`'s group |
|---|---|---|---|---|
| 0 | 0 | 0.100 | 71 | 67 |
| 0.5 | 0.050 | 0.053 | 101 | 52 |
| 0.9 | 0.090 | 0.011 | 474 | 32.5 |

All 200 runs identified both at every `ρ`. At `ρ = 0` the 71 epochs match
`non-checker-exclusion-study.md` XH7 (69.5).

### 3.4 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| OH1 | One of the four points, `D = 2`, falls just below its 99% interval | **Falsified as run.** The diagnostic (`diagnostics.txt`) repeats the test with 5 other seeds at 5 times the samples: all 20 points are inside, with errors centred on zero. The four points of one run share their samples, so one unlucky run moves them together. The evidence points to chance, not a fault in the model, but the recorded run did fail |
| OH2 | `ρ = 0.5`, `D = 4`: +77%, outside the interval | **Falsified as run, and the test was flawed.** The 10 principals of a group share their provider, so the samples are clustered, and the binomial interval is too narrow; at `D = 4` only a handful of provider outages decide the figure. The diagnostic uses one principal per provider, so the samples are independent, with 400,000 of them: at `ρ = 0.9` every point is inside; at `ρ = 0.5`, `a(D)` is **really higher**: +3%, +7 to +9% and +14 to +21% at `D` = 1, 2 and 4, within the 25% the hypothesis allowed. Two outage sources lengthen an offline spell: a principal that is waiting for one can be caught by the other |
| OH3 | At `ρ = 0.9`, `D = 2`: no epoch capped, and 4.9 mean runs. At each `D`, mean runs at `ρ = 0.9` is at most that at `ρ = 0` (4.9 against 50.0, 1.4 against 5.8, 1.01 against 1.03) | **Holds. The earlier guess was wrong:** correlated outages make the cascade less likely, not more |
| OH4 | `ρ = 0.9`: 27 of 1,000 epochs (2.7%) exclude 10% or more; `ρ = 0`: none | **Holds** |
| OH5 | `T` identified in 474 epochs at `ρ = 0.9` against 71 at `ρ = 0` (6.7 times); `T`'s group found in 32.5, under half of 474 | **Holds** |

## 4. What this means

1. **Correlated outages ease the cascade.** The cascade is driven by the number of miss events
   per run, about `N · a_i + G · a_s`, not by `N · a`. With 90% of offline time due to providers,
   a deadline of 2 mean offline periods goes from 50 runs to 5 at `N = 1,000`. The earlier guess,
   recorded in `deadline-length-study.md` §4, was wrong.
2. **But exclusions come in blocks.** When a provider's outage outlasts the deadline, its whole
   group is excluded at once: 2.7% of epochs at `D = 4` exclude 10% or more of principals, and up
   to 20%; at `D = 2`, up to 41%. In those epochs the installed roster's anonymity set shrinks by
   that much for everyone, not only for the excluded.
3. **The leak moves from the individual to the group.** Grouped exclusions identify the target
   about 7 times more slowly, but find its provider group in about 33 epochs. If provider membership
   is public, that is nothing new; if it is not, exclusion now reveals it. A forced outage of a
   whole provider (a denial of service against a region, say) tells the adversary about the group,
   and much less about an individual than a targeted denial does (S25).
4. **For choosing the deadline:** `deadline-length-study.md` §4 gives `D = ln(10 · N · π_off)`
   for independent outages. With provider outages, the event count `N · π_i + G · π_s` replaces
   `N · π_off`, so the deadline can be shorter. Two outage sources also raise `a(D)` somewhat
   (OH2 diagnostic: up to about 20% at `D = 4`), which the formula ignores.
5. **The recommendation, as a research finding and not a design decision:** when measuring
   availability, as `deadline-length-study.md` recommends, also measure how outages are shared
   between principals. That changes the right deadline, and whether exclusion leaks individuals or
   groups.

### Limits

- **Assumed availability:** exponential periods only; no heavy tail here, which
  `deadline-length-study.md` found to dominate. One level of grouping, with equal groups.
- **OH1 and OH2 failed as run:** their verdicts rest on a diagnostic run afterwards (§3.4), which is
  recorded separately and does not replace the recorded results.
- **The intersection model (Q3)** draws exclusions directly at fixed rates, not from the outage
  process, and uses a perfect behaviour signal.
- **Instantaneous checks and re-runs**, as before.
