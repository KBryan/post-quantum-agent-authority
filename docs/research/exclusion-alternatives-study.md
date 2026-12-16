# Alternatives to excluding non-checkers

This follows from `target-episode-rate-study.md` and the studies before it. Under fail closed with
exclusion (PA-DEADLINE, PA-EXCLUDE), every exclusion removes a principal from that epoch's
anonymity set. Across epochs, those absences identify a principal whose pseudonyms show a
recurring behaviour (S25, S26). This happens passively, from honest outages, in about `ln(20N)/s`
epochs, where `s` is the excluded share per epoch. An adversary that keeps a single target offline
during check windows (E4) forces it much faster. Modelling outages further has not changed that
picture. This study goes back to the design question instead: is there a way to handle
non-checkers that does not take them out of the roster?

| Item | Value |
|---|---|
| Base | `main` at `4e75f92` |
| Branch | `research/exclusion-alternatives` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/tests/`, `scripts/research/` and `docs/research/`. No change to the Rust library or to TLA+ is planned: the policy studied here is already expressible with `DeadlinePolicy::FailOpen` and `Issuer::rerun` |

## 1. The question

### 1.1 Why exclusion leaks, and what avoids it

The leak comes from one fact: **an excluded principal has no letter in the installed roster**. Any
policy that keeps the letters of absent principals in the roster avoids it. That is what fail
open does (`window-deadline-study.md`). Fail open was set aside for its soundness cost (S24): an
unchecked letter may carry a Sybil, and no one is there to prove the swap.

That cost needs to be stated precisely, because it is not "any mix gets a Sybil":

- **A mix cannot aim at an absentee's letter.** The cascade hides which final item belongs to
  which sender. The last mix sees final items in plaintext, so it can tell dummies from real keys,
  but not whose they are. A swap goes undetected only if the swapped item's sender happens to be
  absent from the window. Otherwise the sender's receipt discards the roster and names the mix's
  hop (CP2, PA-WINDOW).
- **So a swap of one random item escapes detection with probability about equal to the absent
  share** of the senders of that kind. At honest absence rates of about 1%, a mix that tries one
  swap is caught about 99 times in 100.
- **An adversary that can keep principals offline raises that probability**, but only in proportion
  to how many it holds offline. To make one swap undetected with probability one half, it needs
  half of the senders offline.

A bound limits the damage: **fail open up to `b` unchecked, and exclude above it** (call it H-b).
The Rust prototype already supports this, because `close` under `FailOpen { max_unchecked: b }`
returns `Expired` above the bound, after which `non_checkers()` and `Issuer::rerun` apply P1.

### 1.2 Policies compared

| Policy | At the deadline | Leak from absence | Sybil slots per installed roster |
|---|---|---|---|
| **P1** (= H-0) | Expire if anyone is unchecked; exclude the unchecked and re-run | Every absence | 0 |
| **H-b** | Install if at most `b` are unchecked; otherwise exclude them all and re-run | Only in epochs with more than `b` absences | Up to `b`, each only usable by a swap whose sender happened to be absent |
| **FO** (= H-∞) | Always install | None | Every unchecked letter |

### 1.3 Adversaries

| Adversary | Under P1 | Under H-b |
|---|---|---|
| **Passive** (honest outages only) | Identifies in about `ln(20N)/s` epochs | Sees exclusions only in fallback epochs, at rate `f = P(absences > b)` |
| **Single-target denial** (E4): the target is held offline in every check window | The target is excluded every epoch; about `k = log₂(19(N − 1))` = 14.2 such epochs identify it at `N = 1,000` | The target stays in the roster unless the epoch falls back. Falls back when honest absences reach `b`: rate `f' = P(absences ≥ b)`, so about `k/f'` epochs |
| **Denial of `b + 1`**: the target and `b` fresh, randomly chosen decoys each epoch | As single-target | Every epoch falls back, so as P1. The decoys must change each epoch: a fixed set is excluded every epoch alongside the target and ties with it |
| **`c` corrupt non-checkers** that never check | No effect beyond their own exclusion | With `c > b`, every epoch falls back, and honest absentees are excluded as under P1 |

### 1.4 Model

Python, `scripts/research/alternatives.py`, reusing `n1000.py`:

- `N = 1,000` independent principals with long-outage Poisson availability (`n1000.Outages`). Two
  cases from that study: Lomax offline periods with deadline `D = 100`, and exponential with
  `D = 4`. Their absence rates per window are `a(D)` = 0.00705 and 0.00183, so about 7.05 and 1.83
  absences per window on average.
- Dummy cover at rate 0.5, a perfect behaviour signal, the `n1000.Scorer` posterior, checked every
  10 epochs, and a cap of 20,000 epochs.
- Policies P1, H-5, H-10, H-20 and FO, **paired**: every policy sees the same outages and cover
  draws.
- A run under H-b installs when its unchecked count, among principals not yet excluded, is at most
  `b`. Denied and corrupt principals are unchecked in every run.

Rust, a new test in `tests/exclusion.rs`, so that the existing tests stand unchanged. The harness
gains a window helper that takes a policy; the existing helper keeps fail closed.

## 2. Hypotheses, recorded before the code and the runs

Fallback rates below use a Poisson approximation to the number of absences.

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| AH1 | **The prototype supports H-b.** With `FailOpen { max_unchecked: 1 }` and one absent real sender, the window installs with `unchecked() = 1` and the absentee's pseudonym can act. With two absent, it expires, `non_checkers()` names both, and the re-run without them installs | Rust `hybrid_keeps_an_absentee_within_the_bound` | Any step differs |
| AH2 | **Passive.** P1's median is within 25% of `n1000-identification-study.md`'s all-run figures (1,110 Lomax, 1,190 exponential). Under FO no epoch excludes anyone, and no trial identifies. Under H-20 fewer than 0.1% of epochs fall back, and at least 95 of 100 trials do not identify within the cap, in both cases | `alternatives.py` | Any of these fails |
| AH3 | **Exposure.** Under FO, the mean number of unchecked letters per installed roster is within 10% of `N·a(D)`: 7.05 Lomax, 1.83 exponential. Under H-b it never exceeds `b` | `alternatives.py` | Either fails |
| AH4 | **Single-target denial.** Under P1, the median is at most 30 epochs. Under FO, no trial identifies. Under H-b, where some trials identify, the median is within a factor of 2 of `k/f'`, with `f'` the measured fallback rate. Predicted: Lomax H-10 about 81 epochs (`f'` ≈ 0.175), exponential H-5 about 370 (`f'` ≈ 0.039) | `alternatives.py` | Any of these fails |
| AH5 | **Denial of `b + 1`** with fresh decoys each epoch: every epoch falls back, and the H-b median is within a factor of 2 of P1's single-target median | `alternatives.py` | Either fails |
| AH6 | **Corrupt non-checkers.** With `c = b + 1` corrupt non-checkers and passive observation, every epoch falls back, and the H-b median is within a factor of 1.5 of P1's passive median | `alternatives.py` | Either fails |

AH4 and AH5 together are the point of the study. Under P1, denial against one principal identifies
it. Under H-b, it takes denial against `b + 1` principals at once in every epoch. AH6 is the
matching limit: corrupt principals can switch the protection off.

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `8c7d329` | `scripts/research/alternatives.py` and `test_alternatives.py` (7 tests; 73 in the directory, all passing); Rust `tests/exclusion.rs` `hybrid_keeps_an_absentee_within_the_bound` (55 Rust tests, all passing) | `results/2026-12-16-8c7d329/exclusion-alternatives/` (`ah.json`, `ah.txt`, `rust-tests.txt`, `diagnostic-ties.*`, `COMMANDS.md`; about 2 minutes) |

One pilot trial was run before the main run to time the script, after the hypotheses were
committed. It hinted at AH4's Lomax failure. The hypotheses were not changed (`COMMANDS.md`).

`N = 1,000`, 100 paired trials, a cap of 20,000 epochs. "Fallback" is the share of epochs that
excluded anyone. "Unchecked" is the mean number of unchecked letters in an installed roster.

### 3.1 Passive observation and exposure

| Case | Policy | Identified | Median epochs | Fallback | Excluded share | Unchecked (max) |
|---|---|---|---|---|---|---|
| Lomax, `D = 100` | P1 | 100 | 1,040 | 0.999 | 0.0219 | 0 |
| | H-5 | 100 | 3,005 | 0.692 | 0.0058 | 2.60 (5) |
| | H-10 | 84 | 15,265 | 0.094 | 0.0011 | 6.00 (10) |
| | H-20 | **0** | — | 0.00001 | 0.000001 | 6.94 (20) |
| | FO | **0** | — | 0 | 0 | 6.94 (24) |
| Exponential, `D = 4` | P1 | 100 | 1,170 | 0.840 | 0.0106 | 0 |
| | H-5 | **0** | — | 0.011 | 0.00007 | 1.78 (5) |
| | H-10, H-20, FO | **0** | — | 0 to 0.000002 | 0 | 1.83 (10 to 12) |

### 3.2 Attacks

| Case | Attack | P1 | H-5 | H-10 | H-20 | FO |
|---|---|---|---|---|---|---|
| Lomax | Single-target denial: median (fallback) | **85** (1.0) | 90 (0.82) | 290 (0.16) | none (0.00004) | none |
| | Denial of `b + 1`, fresh decoys | — | 70 (1.0) | 70 (1.0) | 70 (1.0) | — |
| | `b + 1` corrupt non-checkers | — | 2,545 (1.0) | 2,625 (1.0) | 2,600 (1.0) | — |
| Exponential | Single-target denial | **20** (1.0) | 380 (0.038) | none (0.00002) | none | none |
| | Denial of `b + 1`, fresh decoys | — | 20 (1.0) | 20 (1.0) | 20 (1.0) | — |
| | `b + 1` corrupt non-checkers | — | 6,140 (1.0) | 6,440 (1.0) | 6,340 (1.0) | — |

"None": no trial identified within 20,000 epochs. Every other cell identified all 100 trials.

**Diagnostic, run afterwards with the same seeds (`diagnostic-ties.txt`).** Under P1 with the
target denied, rivals in long outages are excluded alongside it in every epoch, and tie with it:

| Epoch | Lomax: mean tied rivals | Lomax: trials with one or more | Exponential |
|---|---|---|---|
| 10 | 7.5 | 97% | none |
| 20 | 2.48 | 83% | none |
| 50 | 0.99 | 58% | none |
| 100 | 0.60 | 40% | none |

### 3.3 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| AH1 | Within the bound the roster installs with `unchecked() = 1`, and the absent sender's pseudonym acts; above it the window expires, names both absentees, and the re-run installs. A mutant that ignores the bound fails the test | **Holds** |
| AH2 | P1: 1,040 against 1,110 (−6%) and 1,170 against 1,190 (−2%). FO: no exclusions, no identification. H-20: fallback 0.001% and 0%, and no trial identifies | **Holds** |
| AH3 | FO unchecked: 6.94 against 7.05 (−1.6%) and 1.83 against 1.83. H-b's maximum never exceeds `b` | **Holds** |
| AH4 | P1: 20 epochs (exponential) but **85 (Lomax)**, against at most 30. FO: no identification. H-b against `k/f'`: exponential H-5 380 against 371 (1.02 times); Lomax H-5 90 against 17.3 (5.2 times), H-10 290 against 87.7 (3.3 times) | **Falsified** for Lomax. The diagnostic shows why: persistent outages tie rivals with the target. The exponential case holds |
| AH5 | Every epoch falls back. H-b medians 70 against P1's 85 (Lomax) and 20 against 20 (exponential) | **Holds** |
| AH6 | Every epoch falls back, but the medians are 2.4–2.5 times P1's passive (Lomax) and 5.2–5.5 times (exponential) | **Falsified.** Corrupt non-checkers restore much less leak than predicted |

**Why AH6 failed (post hoc).** Under H-b, the fallback excludes the first run's non-checkers, but
the re-run then installs with up to `b` unchecked. So honest principals who miss only a later run
are not excluded. The leak returns to the **first-run** level, not to P1's all-run level. The
medians match `n1000-identification-study.md`'s first-run figures: 2,545–2,625 against 2,700
(Lomax) and 6,140–6,440 against 6,530 (exponential).

## 4. What this means

1. **A bounded fail open removes the exclusion leak at honest absence rates.** With `b` three
   to six times the mean number of absences per window (H-20 for Lomax, 2.8 times; H-10 for
   exponential, 5.5 times), no
   trial identified the target in 20,000 epochs. That held passively and under single-target
   denial, which identifies under P1 in 20–85 epochs.
2. **The price is unchecked letters in installed rosters: about `N·a(D)` of them** (6.9 and 1.8
   here). Each is a slot in which a swapped item would go unnoticed. A corrupt last mix cannot aim
   at these slots. A blind swap of a dummy goes unnoticed with probability about equal to the
   absent share of cover senders, here 0.2–0.7%; otherwise the sender's receipt discards the roster
   and proves which hop swapped. This rests on the measured unchecked counts and the argument in
   §1.1; swaps were not simulated.
3. **The bound turns the cost of forced identification from one denial into `b + 1`.** An
   adversary that denies the target and `b` fresh decoys in every epoch identifies as fast as
   single-target denial does under P1 (AH5). At `b = 20`, that is 21 principals held offline in
   every check window.
4. **Corrupt principals can switch the protection off, but only partly.** `b + 1` corrupt
   non-checkers force every epoch to fall back, which restores the first-run leak: 2.5 times (Lomax)
   to 5.4 times (exponential) slower than P1. Under P1 the same corrupt principals change nothing,
   because P1 already leaks fully.
5. **Under persistent outages, even P1's forced identification is slower than its estimate**
   (85 epochs against about 15). Rivals in long outages are excluded alongside the target and tie
   with it until they return. This is a property of heavy-tailed outages, not of H-b.
6. **What H-b trades.** P1 is sound (CP3) and leaks identity. FO keeps privacy and gives up CP3 for
   every unchecked letter. H-b sits between them: within the bound it is FO, and above it P1.
   Choosing `b` sets how many Sybil slots per epoch the protocol accepts to stop the exclusion
   leak. That is the owner's decision. This study provides the trade-off, not an approval.

### Limits

- **The Sybil cost is argued, not simulated.** A corrupt last mix that combines swaps with denial
  of service was not modelled. Section 1.1 gives the argument: to make one swap go unnoticed with
  probability one half, half of the senders of that kind must be held offline.
- **An absent real sender's own pseudonym can be swapped.** Under fail open it then loses its
  pseudonym for the epoch without recourse, because late receipts are refused (PA-DEADLINE). A
  policy that accepts late receipts was not studied.
- **Independent outages only.** Provider outages (`correlated-outages-study.md`) make many
  absences coincide, so a fixed `b` falls back more often in exactly the epochs that leak a
  provider group.
- **The model has a perfect behaviour signal, one `N`, and two outage cases.** TLA+ was not changed:
  `PR_Open_RosterSound` and `SybilsOnlyUnchecked` already cover fail open's soundness bound.
