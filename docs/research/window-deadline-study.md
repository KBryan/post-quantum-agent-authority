# A deadline for the check window

This follows from `check-window-study.md` §4, Limits: "the window has no deadline, so one absent
applicant stalls installation".

| Item | Value |
|---|---|
| Base | `main` at `fbe0e16` |
| Branch | `research/window-deadline` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/`, `tla/privacy/` and `docs/research/` |

## 1. The choice a deadline forces

PA-WINDOW installs a roster only when every applicant has checked. A deadline has to say what
happens when it passes with applicants still unchecked. There are two answers.

| Policy | At the deadline, with unchecked applicants | Soundness (CP3) | Liveness |
|---|---|---|---|
| **Fail closed** | The roster expires: not installed, and the epoch is re-run | Kept: no unchecked letter can carry a Sybil into an installed roster | One absent or uncooperative applicant blocks every epoch it applies in |
| **Fail open** (with a bound `b`) | Installs if at most `b` applicants are unchecked; otherwise expires | Weakened: a Sybil may replace any unchecked letter | Absences up to `b` no longer block |

Either way, a valid receipt recorded before the deadline still discards the roster, and checks
after the deadline are refused.

### 1.1 What fail open costs, and who can exploit it

| Situation | Effect |
|---|---|
| A **corrupt principal** that does not check | The mix may swap its letter, but that gains nothing: the principal could have registered the mix's key itself, within its one admitted pseudonym (PA-ELIG). Fail open adds no authority here |
| An **honest principal** that is absent | Its letter can carry a Sybil undetected. This is the real cost: up to `b` Sybils per epoch, each in place of an honest absent applicant's pseudonym |
| The swapping mix's ability to aim | A mix before the last sees only sealed, same-size items. **The last mix sees final items in plaintext** (`decode_final`), so it can tell dummies from real keys and target dummies |

If cover senders are absent more often than real senders, a last mix that swaps dummies evades
detection with probability `a_c^k` for `k` swaps, where `a_c` is a cover sender's absence rate.
Fail open is therefore only as strong as **idle** principals are diligent.

### 1.2 Design

| Component | Design |
|---|---|
| Rust: `CheckWindow` | Gains `with_deadline(deadline, policy)`, a logical clock `advance_to(now)`, and `DeadlinePolicy::{FailClosed, FailOpen { max_unchecked }}` |
| Rust: `confirm` and `receipt` | Return `TooLate` once `now >= deadline` |
| Rust: `close` | Returns `Expired { unchecked }` or, under fail open within the bound, a `CheckedRoster` that records `unchecked()` |
| Rust: without `with_deadline` | Unchanged, so the earlier tests stand |
| TLA+: `PrivacyRoster.tla` | Gains `Absent` (senders offline for the whole window), `Deadline`, `FailOpen` and `MaxUnchecked`. With `Absent = {}` and `Deadline = FALSE` it behaves exactly as before, and the earlier configurations are re-run to confirm it |

The TLA+ model assumes that present senders check before the deadline.

## 2. Hypotheses, recorded before the code and the model

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| DH1 | Fail closed: before the deadline, `close` returns `StillOpen`; after it, with an applicant unchecked, `Expired`. A roster never installs with an applicant unchecked | Rust `fail_closed_expires_with_an_absent_applicant` | Either differs |
| DH2 | Fail open with bound `b`: at most `b` unchecked installs and records the count; more expires | Rust `fail_open_installs_within_the_bound_only` | Either differs |
| DH3 | Checks after the deadline return `TooLate`. A receipt before the deadline still discards under fail open | Rust `late_checks_refused_and_early_receipt_still_discards` | Either differs |
| DH4 | Fail open: the last mix swaps an absent **cover** sender's dummy and the Sybil installs. The same swap of a present sender's letter discards | Rust `fail_open_admits_a_sybil_through_an_absent_dummy` | Either differs |
| DH5 | TLA+: with an absent sender, fail closed keeps `RosterSound`, and every invariant holds. Expiry is reachable | `PR_Safe_DeadlineClosed`, `PR_Can_Expire` | An invariant is violated, or the canary holds |
| DH6 | TLA+: fail open violates `RosterSound`, but `SybilsOnlyUnchecked` holds: every Sybil sits in an unchecked applicant's place. A control that ignores receipts at the deadline violates it | `PR_Open_RosterSound` (violation expected), `PR_Safe_DeadlineOpen`, `PR_Bug_OpenIgnoresReceipt` | Otherwise |
| DH7 | TLA+: with an absent sender and no deadline, the window never closes (the stall) | `PR_Stall_NoDeadline` (invariant `Stalled` holds) | It closes |
| DH8 | The earlier `PR_*` configurations, regenerated with the new constants at their defaults, give the same verdicts and state counts as at `bad57f2` | Re-run | Any differs |
| DH9 | Each deadline check is needed: mutants D1–D5 are killed | Mutants | A non-equivalent mutant survives |

## 3. Results

| Commits | Holds | Raw output |
|---|---|---|
| `5779184` | Rust | — |
| `175ba24` | TLA+ | `results/2026-12-16-175ba24/window-deadline/tlc/` (TLC 2026.12.06, rev `5073dc5`; every run about 1 s) |
| `af8c6cd` | One added Rust test | `results/2026-12-16-af8c6cd/window-deadline/`: the full Rust run, with fmt and clippy (`-D warnings`) clean and 49 tests passing (the earlier 45, plus 4 in `tests/window.rs`), and the mutants |

Each directory has a `COMMANDS.md`.

### 3.1 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| DH1 | Fail closed, one applicant absent: `StillOpen(1)` at time 9, `Expired { unchecked: 1 }` at 10. With everyone present the deadline changes nothing (`unchecked() = 0`) | **Holds** |
| DH2 | Fail open, bound 1: one unchecked installs with `unchecked() = 1`; two unchecked gives `Expired { unchecked: 2 }`; before the deadline it still waits | **Holds** |
| DH3 | `confirm` and `receipt` at or after the deadline give `TooLate`. A present sender's receipt before the deadline discards the roster under fail open | **Holds** |
| DH4 | The last mix can see which final items are dummies, and their count equals the roster's dummy count. It swaps the absent cover sender's dummy. Fail open installs with `unchecked() = 1`, **and the Sybil acts**. Fail closed returns `Expired` for the same round | **Holds: the attack succeeds under fail open**, as predicted |
| DH5 | `PR_Safe_DeadlineClosed` holds (755 states, depth 12), with every invariant including `SybilsOnlyUnchecked`. `PR_Can_Expire` is violated in 10 steps: an absent cover sender alone expires the roster | **Holds** |
| DH6 | `PR_Open_RosterSound` is violated in 11 steps: the mix swaps the absent `p3`'s letter and fail open installs it. `PR_Safe_DeadlineOpen` holds (830 states): every Sybil sits in an unchecked applicant's place. `PR_Bug_OpenIgnoresReceipt` is violated in 11 steps: present `p1` proves its swap, and the roster installs anyway | **Holds** |
| DH7 | `PR_Stall_NoDeadline`: `Stalled` holds over all 651 states. The window never closes | **Holds** |
| DH8 | Complete runs reproduce `bad57f2` exactly: `PR_Safe` 1,190 states at depth 14, and `PR_Safe_HonestNoChecks` 78. Every verdict and trace length matches. **The distinct-state counts of violation runs do not**, for example `PR_Bug_NoCoverCheck` 488 against 502 | **Falsified as worded, and the wording was wrong.** TLC stops at the first violation, and with 2 workers that point varies between runs: two runs of the same configuration at one commit gave 488 and 489. What matches is everything that is deterministic |
| DH9 | D1–D7 all killed at `af8c6cd`, with W2 (rewritten for the new `close`) and W4 re-run and killed. **D7 survived at `5779184`/`175ba24`** | **Holds after one test was added** (§3.2) |

### 3.2 Mutants

| Mutant | Change | Killed by |
|---|---|---|
| D1 | `close` ignores the deadline: it waits for ever | `fail_closed_expires_with_an_absent_applicant` |
| D2 | Fail open ignores its bound | `fail_open_installs_within_the_bound_only` |
| D3 | Checks accepted after the deadline | `late_checks_refused_and_early_receipt_still_discards` |
| D4 | A receipt is ignored when a deadline is set | `late_checks_refused_and_early_receipt_still_discards` |
| D5 | Fail open records `unchecked() = 0` | `fail_open_installs_within_the_bound_only` |
| D6 | Deadline compared with `>` instead of `>=` | `fail_closed_expires_with_an_absent_applicant` |
| D7 | `advance_to` may move the clock back | **Survived before `af8c6cd`.** Not equivalent: a stale time would reopen an expired window to late checks. Killed by an assertion added to the DH3 test |
| W2, W4 | As in `check-window-study.md` | Killed |

D6 and D7 were added after the plan, while the mutants were being written.

## 4. What this means

1. **Fail closed is the policy that keeps CP3.** It has a cost: any applicant that is absent, or
   chooses not to check, expires the roster, and that includes a corrupt principal doing it on
   purpose. This is a denial-of-service lever held by **every** applicant, not just by mixes.
   Fail closed therefore needs a policy outside this model, such as excluding non-checkers from
   the next epoch's eligibility. That has privacy effects of its own, which are not studied here.
2. **Fail open is bounded but weak where it matters.** Each unchecked letter may carry a Sybil, and
   no checked letter can (`SybilsOnlyUnchecked`). Because the last mix sees which finals are
   dummies, it can aim at cover senders. If idle principals are the ones most often absent, fail
   open turns cover into a Sybil channel. The study's estimate is `a_c^k` undetected for `k` swaps,
   at a cover absence rate `a_c`.
3. **No deadline is the original PA-WINDOW: sound, but one absence stalls it** (DH7).
4. **The recommendation, as a research finding and not a design decision:** fail closed, with the
   deadline set by how long honest senders need, and with exclusion of non-checkers treated as an
   open question. Fail open only with `max_unchecked = 0`, which is fail closed.

### Limits

- **Time:** the clock is logical, with no network, and the TLA+ model assumes that present senders
  check before the deadline.
- **Arithmetic only:** the `a_c^k` estimate is not measured.
- **Out of scope:** exclusion of non-checkers, and its effect on the anonymity set; equivocation in
  the published lists; sender authentication.
