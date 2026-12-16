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

Filled in after the runs.
