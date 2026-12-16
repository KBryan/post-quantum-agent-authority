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

To be filled after the runs.

## 4. What this means

To be filled after the runs.
