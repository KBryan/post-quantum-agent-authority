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

To be filled after the runs.

## 4. What this means

To be filled after the runs.
