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
| RH1 | The **first** variant reproduces `heavy-correlated-outages-study.md` HH4 within sampling error: for both-heavy `ρ = 0` (HH4: 361.5) and `ρ = 0.9` (HH4: 2,308.5), medians within 20%; for provider-heavy `ρ = 0.9`, the target identified in no run | `rerun.py rh1` (= the first-variant rows) | Any of these fails |
| RH2 | **Re-runs speed identification, in proportion to the extra exclusions.** For both-heavy `ρ = 0` and both-exp: the **all** variant identifies no later than **first** in at least 90% of paired trials, and the ratio of medians (first/all) is within a factor of 1.5 of the ratio of mean excluded shares (all/first) | `rerun.py rh2` | Either part fails |
| RH3 | **Re-runs do not rescue individual identification when individuals are never excluded alone.** Provider-heavy, `ρ = 0.9`: the **all** variant still identifies `T` in no run within the cap, and finds the group no later than **first** in the median | `rerun.py rh3` | `T` is identified in any run, or the group median is later |

Each case has 200 paired trials, capped at 4,000 epochs.

## 3. Results

To be filled after the runs.

## 4. What this means

To be filled after the runs.
