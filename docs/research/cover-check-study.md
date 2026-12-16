# Inclusion checks on the registration path (PA-COVER-CHECK)

This follows from `cover-cost-study.md` §4, item 2, and adds PA-COVER-CHECK to the threat model and
to TLA+.

| Item | Value |
|---|---|
| Base | `main` at `1df4c85` |
| Branch | `research/cover-check` |
| Status | Research only |

## 1. What reading the existing evidence shows

The cover study found that a corrupt mix can replace a **dummy** with its own pseudonym letter
without breaking the issuer's count (CH5). Before modelling that, I checked whether the same holds
for a **real** letter. It does, for the same reason: a registration letter carries a pseudonym
public key that nobody has signed. The issuer cannot open it, and the count is preserved.

The existing evidence does not cover this:

| Evidence | What it covers | Why it misses the registration path |
|---|---|---|
| `tla/privacy/PrivateAuthority.tla`, `Admit(p, k)` | CP3, as `Sound` | The issuer admits `k` for `p` directly, so the cascade is abstracted out of registration. A substitution cannot be expressed |
| Rust `mix_cannot_alter_signed_action` | CP3 for **actions** | Actions are signed by the pseudonym, so a replaced action is refused. Registration letters are not signed |
| Rust `dropped_item_is_provable_with_receipt` | CP6 | Shows a replacement is provable. It says nothing about whether a signed roster can contain the substitute |

So CP3 and design rule R-SEP depend, on the registration path, on a check nobody has stated: **every
sender confirms its own letter came out of the cascade, and a roster is not installed until that
has had time to happen.** PA-COVER-CHECK, the cover sender's half, is one case of it.

This changes nothing already recorded:

- `PA_Safe` still holds for the model it checks;
- the abstraction is now named, and this study models the path it left out.

## 2. Model: `tla/privacy/PrivacyRoster.tla`

One epoch's roster formation:

1. Every principal applies, sending either a real letter (its own key) or a dummy.
2. A corrupt mix may replace any letter's final item with an adversary key.
3. The issuer checks the count and signs the roster.
4. During a **check window**, each sender checks inclusion and, on a mismatch, publishes a receipt.
5. The verifier installs the roster only if the window closes with no valid receipt. Otherwise the
   roster is discarded and the epoch is re-run, which costs liveness.
6. Installed keys act.

Receipts are idealised as sound: a receipt exists only for a letter that was actually replaced.
This is the property that the Rust tests `dropped_item_is_provable_with_receipt`,
`forged_drop_evidence_is_refused` and `honest_last_mix_gives_no_drop_proof` exercise.

## 3. Hypotheses, recorded before the model is written

| ID | Hypothesis | Configuration | Falsified if |
|---|---|---|---|
| KH1 | With a corrupt mix, both kinds of sender checking, and installation only after the window, no adversary key is installed or acts | `PR_Safe` | Any invariant is violated |
| KH2 | Without the cover sender's check (PA-COVER-CHECK), a corrupt mix's key is installed | `PR_Bug_NoCoverCheck` | `RosterSound` holds |
| KH3 | Without the real sender's check, the same happens. This exposure predates the cover study | `PR_Bug_NoRealCheck` | `RosterSound` holds |
| KH4 | Installing before the window closes lets the adversary key act, even with every check in place: detection after the fact is too late | `PR_Bug_InstallEarly` | `SybilNeverActs` holds |
| KH5 | A roster is discarded only if a replacement happened, so honest senders cannot be framed and a mix cannot be blamed falsely | `NoFalseDiscard` in `PR_Safe` | It is violated |
| KH6 | The safe configuration is not vacuous: a roster with a cover sender is installed and acts, and a discard is reachable | Canaries `PR_Can_CoverInstall` and `PR_Can_Discard` | Either canary holds |
| KH7 | With an honest mix and no checks at all, `RosterSound` holds. The checks matter only against a corrupt mix | `PR_Safe_HonestNoChecks` | It is violated |

## 4. Results

The model was committed at `bad57f2` and run there, with TLC 2026.12.06 (rev `5073dc5`) on
OpenJDK 17. Raw output is in `results/2026-12-15-bad57f2/cover-check/tlc/`, and the table is in
`tla/privacy/README.md`. Every run finished in about a second.

### 4.1 Modelling errors found and fixed before the recorded runs

1. **A sentinel type error.** A string sentinel was compared with tuple contents, and TLC stopped
   with an exception. Fixed with a tuple sentinel, as in the epochs study.
2. **The first safe design was wrong.** The window could close before any sender had checked.
   - TLC returned a 9-step trace in `PR_Safe`: a real letter replaced, the issuer signs, the window
     closes, the Sybil is installed.
   - **This falsified KH1 as I first modelled it**, and it is a genuine finding, not an artefact:
     the check has a timing part.
   - The design now waits until every sender has checked, and `PR_Bug_ShortWindow` is the control
     that keeps the old behaviour. The threat model records this as **PA-WINDOW**.
3. **An editing slip made the safe run vacuous.** A bulk edit added `checked` to `Check`'s own
   `UNCHANGED` list, so `Check` could never fire.
   - It was caught because both canaries then held.
   - Fixed before the commit. The recorded canaries are violated, as they must be.

### 4.2 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| KH1 | `PR_Safe` holds: 1,190 distinct states, depth 14, a corrupt mix and both checks | **Holds, with the window condition** (see §4.1, item 2) |
| KH2 | `PR_Bug_NoCoverCheck`: violated in 9 steps. Every principal sends a dummy, `p1`'s is replaced with `a1`, and `a1` is installed | **Holds** |
| KH3 | `PR_Bug_NoRealCheck`: violated in 9 steps | **Holds.** The exposure predates the cover study |
| KH4 | `PR_Bug_InstallEarly`: `Act(a1)` happens in step 9, before any check | **Holds** |
| KH5 | `NoFalseDiscard` holds in `PR_Safe` | **Holds** (it rests on the idealised receipts, tested in Rust) |
| KH6 | Both canaries are violated in 12 steps | **Holds** |
| KH7 | `PR_Safe_HonestNoChecks` holds: 78 states | **Holds** |

## 5. What changes

### 5.1 Threat model (`privacy-threat-model.md`)

| Section | Change |
|---|---|
| CP3 | A dated amendment: on the registration path, condition 1 depends on sender checks |
| §7 | New scenarios: S21 (dummy replaced), S22 (real letter replaced) and S23 (installation before the window closes, or a window that closes too early) |
| §9 | New assumptions: PA-COVER-CHECK, PA-REG-CHECK and PA-WINDOW |

Nothing earlier is rewritten.

### 5.2 Effect on R-SEP

R-SEP holds on the registration path only with these three assumptions:

- a corrupt mix cannot create authority;
- it can force a roster to be discarded, which costs liveness and is what R-SEP allows.

Without the checks, a mix can create authority: one Sybil per replaced letter.

### 5.3 Costs of the defence

| Cost | Detail |
|---|---|
| Liveness | Every sender, including idle cover senders, must be online and check during the window. A sender that misses the window weakens CP3 for everyone, not only for itself |
| Delay | The roster is installed only after the window closes, so registration latency grows by the window's length |
| Privacy | A complaint reveals the complainant's mode for that one discarded epoch |
| Liveness, attacker-driven | A corrupt mix can force a re-run every epoch at the price of being caught every time. Expelling a mix proven to have replaced a letter is policy, not modelled |

### 5.4 Is there a fix without sender checks?

A letter that the issuer could check without linking would need a construction such as a blind
signature on the pseudonym key. That is not in M79/9, and its post-quantum status would need its
own evidence. It is out of scope, and nothing here claims it works.

### Limits

- **Bounded and symbolic:** 3 principals and 2 adversary keys, one epoch, idealised receipts.
- **Not modelled:** the window's length, and sender availability, are not quantified; a sender
  either checks or does not.
- **Not checked against the code:** the correspondence with the Rust prototype is by inspection,
  and the prototype has no check window.
