# Identification from re-run exclusions

This follows from `heavy-correlated-outages-study.md` §4, Limits: "Identification counts only
first-run exclusions within an epoch; re-runs would add a few more."

| Item | Value |
|---|---|
| Base | `main` at `fcadcb2` |
| Branch | `research/rerun-identification` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

Under P1 an epoch's registration is re-run until a run has every remaining applicant checked
(`non-checker-exclusion-study.md`). The installed roster's present set is the applicants minus
everyone excluded in **any** run. `heavy-correlated-outages-study.md` HH4 used only the first
run's exclusions. Using all of them gives the adversary more absences to intersect, so
identification should be faster. The question is how much, and whether it changes the qualitative
findings: in particular, that with heavy-tailed shared outages and light-tailed individual ones
the target is never identified.

### 1.1 Model

The model is that of `heavy-correlated-outages-study.md` §1.1:

- `N = 40` principals in 4 provider groups;
- epochs every `T = 100` time units;
- dummy cover at rate 0.5, with a perfect behaviour signal.

Within an epoch starting at `s`, run `k` opens at `s + (k − 1) D`, and P1 excludes the run's
non-checkers. Runs continue until one has no non-checker, up to 50 runs. If the cap is reached, no
roster is installed that epoch, and the adversary observes no behaviour for it.

Each variant is scored with the existing `exclusion_likelihoods`:

| Variant | Excluded set used |
|---|---|
| **first** | The first run's non-checkers, as in HH4 |
| **all** | The union over all runs, which is the installed roster's true absent set |

**Paired design.** Each trial gives every principal and provider its own seeded process, and draws
cover and behaviour from a separate stream that consumes the same random numbers in both variants.
The two variants therefore see the same outages and the same draws, and differ only in the
exclusions they use.

Cases:

| Case | `ρ` | `D` |
|---|---|---|
| both-heavy | 0 | 10 |
| both-heavy | 0.9 | 10 |
| provider-heavy | 0.9 | 10 |
| both-exp | 0 | 1, chosen so that exclusions are frequent (`a = 0.037`, `N · a = 1.5`) |

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| RH1 | The **first** variant reproduces `heavy-correlated-outages-study.md` HH4 within sampling error: for both-heavy `ρ = 0` (HH4: 361.5) and `ρ = 0.9` (HH4: 2,308.5), medians within 20%; for provider-heavy `ρ = 0.9`, the target identified in no run | `rerun.py` (the **first** rows) | Any of these fails |
| RH2 | **Re-runs speed identification, in proportion to the extra exclusions.** For both-heavy `ρ = 0` and both-exp: the **all** variant identifies no later than **first** in at least 90% of paired trials, and the ratio of medians (first/all) is within a factor of 1.5 of the ratio of mean excluded shares (all/first) | `rerun.py` | Either part fails |
| RH3 | **Re-runs do not rescue individual identification when individuals are never excluded alone.** Provider-heavy, `ρ = 0.9`: the **all** variant still identifies `T` in no run within the cap, and finds the group no later than **first** in the median | `rerun.py` | `T` is identified in any run, or the group median is later |

Each case has 200 paired trials, capped at 4,000 epochs.

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `2618848` | `scripts/research/rerun.py` and `test_rerun.py` (5 tests; 54 in the directory, all passing) | `results/2026-12-16-2618848/rerun-identification/` (`rh.json`, `rh.txt`, `COMMANDS.md`; about 3.4 minutes) |

200 paired trials per case, capped at 4,000 epochs. No epoch reached the 50-run cap.

| Case | `ρ` | `D` | Runs per epoch | Excluded share, first / all | Ratio | Median epochs to `T`, first / all | Ratio | **all** no later than **first** | Median epochs to group, first / all |
|---|---|---|---|---|---|---|---|---|---|
| both-heavy | 0 | 10 | 1.75 | 0.0218 / 0.0262 | 1.20 | 386.5 / 308.5 | 1.25 | 96% | 345 / 284 |
| both-heavy | 0.9 | 10 | 1.17 | 0.0212 / 0.0222 | 1.05 | 2,407.5 / 2,298.5 (182 and 187 of 200 identified) | 1.05 | 92.5% | 199.5 / 188 |
| provider-heavy | 0.9 | 10 | 1.08 | 0.0190 / 0.0194 | 1.02 | never / never (0 of 200 each) | — | 100% | 190.5 / 189 |
| both-exp | 0 | 1 | 2.89 | 0.0369 / 0.0786 | 2.13 | 187 / 96 | 1.95 | 99% | 173.5 / 86.5 |

### 3.1 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| RH1 | **first** variant: 386.5 against HH4's 361.5 (+7%); 2,407.5 against 2,308.5 (+4%); provider-heavy identified in no run | **Holds** |
| RH2 | both-heavy `ρ = 0`: **all** no later in 96% of trials; median ratio 1.25 against share ratio 1.20. both-exp: 99%; 1.95 against 2.13. Both within a factor of 1.5 (1.04 and 0.91) | **Holds** |
| RH3 | provider-heavy: **all** identifies `T` in no run; group median 189 against 190.5 | **Holds** |

## 4. What this means

1. **Identification speed follows the per-epoch exclusion share, counted over every run.**
   Re-runs speed identification about in proportion to the extra exclusions they cause: twice as
   fast where re-runs double the exclusions (both-exp, `D = 1`), 1.25 times where they add 20%.
   The first-run model of HH4 therefore understated the leak by that ratio, and no more.
2. **The qualitative findings stand.** With heavy-tailed shared outages and light-tailed
   individual ones, re-runs add almost nothing (2% more exclusions) and the target is still never
   identified. Only the group is found, in about 190 epochs (S27).
3. **For the earlier studies:** the `a` that sets identification time in
   `non-checker-exclusion-study.md` XH7 and `unequal-cover-rates-study.md` is the excluded share
   over all runs. `deadline-length-study.md` measured that share as 0.9 to 5.7 times the
   single-run miss rate `a(D)`, where no epoch reached the cap. Those multiples now translate
   directly into identification speed.

### Limits

- **`N = 40`**, so re-runs are fewer than at the `N = 1,000` of `deadline-length-study.md`, where
  the excluded share reached 5.7 times `a(D)`. The proportionality found here is expected to carry
  over, but that is not tested: identification at `N = 1,000` is not simulated.
- **Perfect behaviour signal**, one level of grouping, assumed availability, as before.
- **The excluded share** averages over epochs that installed a roster; none reached the cap here.
