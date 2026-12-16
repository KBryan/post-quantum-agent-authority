# Unequal cover rates, exclusion and the status leak

This follows from two limits of `non-checker-exclusion-study.md`: its model assumed that every
principal registers a real pseudonym at the same rate, and it ignored E2, the real-or-cover status
that a re-run's counts reveal for each excluded principal.

| Item | Value |
|---|---|
| Base | `main` at `b27f301` |
| Branch | `research/unequal-cover-rates` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned: the mechanisms are already in the prototype (`non-checker-exclusion-study.md` XH4), and this is a question about inference |

## 1. The question

Under dummy-letter cover every principal applies every epoch, and each is a **real** sender (it
registers a pseudonym) with its own rate `ρ_c`, otherwise a cover sender. `cover-cost-study.md`
CH1 found:

- with equal rates, the intersection posterior stays uniform;
- with **known** unequal rates, the adversary finds the target's rate group, but learns nothing
  within it.

Exclusion under P1 adds two things:

1. an observed present set, which lets the intersection work again
   (`non-checker-exclusion-study.md` XH7, with equal rates);
2. E2: each exclusion reveals the excluded principal's real-or-cover draw for that epoch, a sample
   of `ρ_c`.

So the questions are:

- **Q1:** with known unequal rates, how does exclusion interact with the rate groups?
- **Q2:** if the adversary does **not** know the rates, does E2 let it learn them, and so turn on
  the CH1 leak that cover was hiding?

### 1.1 Why E2 matters only when rates are unknown

With known rates, the status draw of an excluded principal has probability `ρ_c` whichever
principal is the B-principal, so it carries no information about that question: it cancels in the
posterior. With unknown rates it is the adversary's only direct sample of one principal's rate in
this model. Without exclusions, the adversary sees only `n_e`, the sum over everyone, and learns
nothing about any one principal's rate.

### 1.2 Model

The setup extends `ExclusionRun` in `scripts/research/intersection.py`:

- `N = 40` principals in two groups of 20, with rates `(0.9, 0.1)` and, as a milder case,
  `(0.7, 0.3)`;
- principal 0 is the target `T` and the B-principal;
- a perfect behaviour signal (`q = 1`, `r = 0`) and policy P1, with per-epoch exclusion rate
  `a = 0.1`;
- each excluded principal's status in the expired run is drawn at its rate and recorded.

The adversaries differ only in what they know about the rates:

| Adversary | Knows | Posterior |
|---|---|---|
| **K (known)** | Every `ρ_c` | Exact, with the per-principal rates |
| **U (uninformed)** | The two rate values and that half are in each group, but not who | Plug-in: everyone at the population mean, 0.5. This is the `non-checker-exclusion-study.md` model |
| **E (E2-learning)** | As U, plus the E2 status samples | Plug-in: each principal's group posterior from its own status samples, then its rate set to 0.1, 0.5 or 0.9 for a group posterior of at least 0.95 for low, between, or at least 0.95 for high. The plug-in posterior is recomputed over the whole history at each checkpoint, so later rate estimates are used for earlier epochs |

E and U are plug-in adversaries, not Bayes-optimal ones. What they achieve shows a leak; it does
not bound one.

The metric is the fraction of runs in which the posterior on `T` is at least 0.95 at checkpoints of
25, 50, 100, 200 and 400 epochs. Each case has 100 runs, with fixed seeds.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| UH1 | The generalised run matches the earlier code: with equal rates, its posteriors equal `ExclusionRun`'s on the same history, and with `a = 0` they equal `CoverRun`'s | Unit tests | Any difference above `1e-12` |
| UH2 | K with `a = 0` recovers CH1: all mass on `T`'s group, and `T`'s share within the group exactly 1/20 | `unequal.py uh2` | A share differs from 1/20 by more than `1e-9` |
| UH3 | K with `a = 0.1`, `(0.9, 0.1)`: `T` in the high group is identified at least as often as with equal rates of 0.5 at every checkpoint; `T` in the low group no more often. The B-principal is visible in 90% or 10% of its present epochs, against 50% | `unequal.py uh3` | Either ordering is reversed at a checkpoint of 100 or more |
| UH4 | E's group classification from E2 alone. At `a = 0.1` and `(0.9, 0.1)`, at least 80% of principals reach a group posterior of 0.95 by 50 epochs and at least 99% by 200, with at most 1% of those wrong. At `a = 0` none is classified | `unequal.py uh4` | Any bound is missed |
| UH5 | With true rates `(0.9, 0.1)` and `T` in the high group, E identifies `T` at least as often as U at every checkpoint of 100 or more, and at 200 and 400 epochs at least half as often as K | `unequal.py uh5` | E below U, or below half of K, at those checkpoints |
| UH6 | The milder `(0.7, 0.3)` case shows the same orderings as UH3 and UH5, with smaller gaps | `unequal.py uh6` | An ordering reverses |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `7399593` | `scripts/research/unequal.py` and `test_unequal.py` (7 tests; 25 in the directory, all passing) | `results/2026-12-16-7399593/unequal-cover-rates/` (`uh.json`, `uh.txt`, `COMMANDS.md`; about 29 s) |

The fractions below are of 100 runs, so each has a sampling error of up to about ±0.1 (95%).

### 3.1 Fraction of runs identifying `T` (posterior ≥ 0.95), `a = 0.1`, perfect signal

| Case | 25 | 50 | 100 | 200 | 400 |
|---|---|---|---|---|---|
| K, rates `(0.1, 0.9)`, `T` high | 0.59 | 0.98 | 1.00 | 1.00 | 1.00 |
| K, rates `(0.1, 0.9)`, `T` low | 0.00 | 0.00 | 0.00 | 0.03 | 0.69 |
| K, all rates 0.5 | 0.00 | 0.10 | 0.83 | 1.00 | 1.00 |
| UH5, `(0.1, 0.9)`, `T` high: K | 0.60 | 0.98 | 1.00 | 1.00 | 1.00 |
| UH5: U (rates unknown, mean plugged in) | 0.01 | 0.75 | 1.00 | 1.00 | 1.00 |
| UH5: E (rates learnt from E2) | 0.51 | 0.96 | 1.00 | 1.00 | 1.00 |
| K, rates `(0.3, 0.7)`, `T` high | 0.10 | 0.75 | 1.00 | 1.00 | 1.00 |
| K, rates `(0.3, 0.7)`, `T` low | 0.00 | 0.01 | 0.37 | 0.91 | 1.00 |
| K, all rates 0.5 (second seed set) | 0.00 | 0.11 | 0.91 | 1.00 | 1.00 |
| UH6, `(0.3, 0.7)`, `T` high: K | 0.10 | 0.75 | 1.00 | 1.00 | 1.00 |
| UH6: U | 0.00 | 0.31 | 0.96 | 1.00 | 1.00 |
| UH6: E | 0.01 | 0.39 | 0.97 | 1.00 | 1.00 |

### 3.2 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| UH1 | The grouped likelihood equals `exclusion_likelihoods` for equal rates and `cover_likelihoods` with everyone present, to 12 places; it sums to one; the scorer matches a direct accumulation | **Holds** |
| UH2 | `a = 0`, 50 runs per group of 200 epochs: `T`'s group holds all the mass (minimum 1.0), and `T`'s share within it is 1/20 to within `1.4e-17` | **Holds**: CH1 is recovered through the new code |
| UH3 | `T` high is identified at least as often as with equal rates at every checkpoint, and `T` low no more often (§3.1) | **Holds.** The gap is large: by 100 epochs, all runs for `T` high, 83% with equal rates, none for `T` low. `T` low reaches only 69% by 400 |
| UH4 | `a = 0.1`: 89.0% of principals classified by 50 epochs, 0.28% of them wrongly; 100% by 200, none wrongly. `a = 0`: none classified | **Holds** |
| UH5 | At 100, 200 and 400 epochs, K, U and E all identify `T` in at least 99 of 100 runs (E = U = K = 1.00) | **Holds, but the test chose checkpoints too late to separate the adversaries.** The difference shows at 25 and 50 epochs, which the hypothesis did not compare: E 0.51 and 0.96, against U 0.01 and 0.75 and K 0.60 and 0.98. This is an observation, not a tested claim |
| UH6 | `(0.3, 0.7)`: the UH3 orderings hold at every checkpoint; E is at least U and at least half of K from 100 epochs | **Holds**, with smaller gaps: at 50 epochs E 0.39, U 0.31, K 0.75 |

## 4. What this means

1. **A principal's own propensity sets its exposure.** With exclusions observed, the B-principal
   is found through the epochs in which it registers for real. A principal that registers 90% of
   the time is found in all runs by 50–100 epochs; one that registers 10% of the time, in 69% of
   runs by 400 (UH3). Cover, plus exclusion, protects the infrequent registrant best.
2. **Exclusion with E2 makes every principal's propensity public.** At a 10% exclusion rate, 89%
   of principals' rate groups are known by 50 epochs, and all by 200, from the E2 status samples
   alone (UH4). Without exclusions, nothing is learnt. Under cover without exclusion, per-principal
   activity was hidden (CH1 needed the rates to be known in advance); under P1 it leaks at a rate
   set by how often each principal is excluded, about `a · t` samples after `t` epochs. **This is a
   leak in its own right**, whatever any pseudonym does: who registers often is who is active.
3. **For identification, learning the rates is a speed-up, not the main channel.** Even the
   uninformed adversary U identifies a high-propensity target by 100 epochs, because the observed
   present set does the work (`non-checker-exclusion-study.md` XH7). E2 brings that forward: at 25
   epochs, 51% against 1% (observed, §3.2 UH5). With milder rates the gain is small (UH6).
4. **What a deployment can do about it, within this model:** keep exclusions rare, since the E2
   samples per principal grow as `a · t`. A generous deadline lowers `a`. Nothing here removes the
   leak; `non-checker-exclusion-study.md` found no mitigation for E2 within R-SEP.

### Limits

- **Plug-in adversaries:** U and E are not Bayes-optimal, so their results show a leak and do not
  bound one. E uses only E2; the observed present sets also carry per-principal rate information
  through `n_e`, which it ignores.
- **Two known rate values**, half the principals in each, and a perfect behaviour signal. Noisy
  signals were not run here.
- **100 runs per case**, so differences of under about 0.1 in §3.1 are within sampling error.
- **UH5's checkpoints** were too late to separate the adversaries (§3.2).
