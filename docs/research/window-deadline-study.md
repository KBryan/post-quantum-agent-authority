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

Filled in after the runs.
