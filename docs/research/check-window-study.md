# The check window in the Rust prototype

This follows from `cover-check-study.md` §5 ("the Rust prototype has no check window"). It
implements PA-REG-CHECK, PA-COVER-CHECK and PA-WINDOW (`privacy-threat-model.md` §9) in
`rust/chaum-privacy-research`.

| Item | Value |
|---|---|
| Base | `main` at `9a7409c` |
| Branch | `research/check-window` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/` and `docs/research/` |

## 1. Design, recorded before the code

A new module, `window`, holds three pieces.

### 1.1 Sender side: `check_inclusion(hops, prepared)`

The sender walks the cascade with what it kept from preparation: each layer, and each layer's
randomness. At hop `i` it looks for the hash of `layers[i + 1]` in mix `i`'s signed output list.

- **Every hop present:** it confirms.
- **A hop missing:** at the first such hop it returns a `Receipt { hop, m, expected }`.
  `proves_drop` checks that receipt against that hop's lists.

The sender does not need to know which mix misbehaved. This also covers a middle mix that swaps an
item for one it prepared itself through the remaining mixes, a case the cover study (CH5–CH6)
only noted.

### 1.2 Window: `CheckWindow`

**`open`** checks that the published evidence is one consistent chain:

- every hop's accepted and output lists verify under that mix's announced key;
- the issuer's mailed letters hash to hop 0's accepted list;
- each hop's output list equals the next hop's accepted list;
- the last output list equals the hashes of the final items;
- the final items decode to exactly the roster's entries and dummy count;
- `accepted` equals the number of applicants.

A broken chain means the roster cannot be installed, which costs liveness, not authority.

During the window:

- **`confirm(p)`** records that applicant `p` checked and found its item.
- **`receipt(p, r)`** records `p`'s check and, if `proves_drop` accepts `r`, marks the roster for
  discard.
- Unknown principals and second checks are refused.

**`close`** returns a `CheckedRoster` only if every applicant has checked (PA-WINDOW) and no valid
receipt was recorded. Otherwise it returns `StillOpen` or `Discarded`.

### 1.3 Verifier: `RosterVerifier::install_checked(&CheckedRoster)`

A `CheckedRoster` can be built only by `CheckWindow::close`. The existing `install(&SignedRoster)`
stays, so the earlier tests and recorded results are unchanged. It is documented as the
**unchecked** path, the one `PR_Bug_InstallEarly` models.

### 1.4 What the design does not do

- **Sender authentication:** `confirm` trusts the principal id, as `apply` already does.
- **A letter missing from hop 0's accepted list:** if the issuer did not mail it, or mix 0 refused
  it, the sender has no receipt to offer. That is a liveness and issuer-honesty question
  (PA-ISSUER), out of scope here.
- **The window's duration:** the window stays open until every applicant has checked, with no
  deadline.

## 2. Hypotheses

| ID | Hypothesis | Test | Falsified if |
|---|---|---|---|
| WH1 | Honest round with real and dummy senders: every sender confirms, the window closes, and `install_checked` installs the issuer's roster | `honest_round_installs_after_every_check` | Any step fails |
| WH2 | Last mix replaces a dummy: the dummy's sender gets a receipt at hop 2; the window discards; the Sybil is never installed and its action is refused | `last_mix_swaps_dummy_and_window_discards` | The roster installs, or the receipt fails |
| WH3 | The same for a real letter (S22) | `last_mix_swaps_real_letter_and_window_discards` | As WH2 |
| WH4 | A middle mix swaps a dummy for an item it prepared through the remaining mixes: the receipt is at hop 1, and the window discards | `middle_mix_swap_is_located_and_proven` | The receipt names another hop, or fails |
| WH5 | The window does not close while any applicant is still to check (PA-WINDOW) | `window_waits_for_every_sender` | `close` succeeds early |
| WH6 | A receipt from an honest round is refused and discards nothing. An unknown principal, or a second check, is refused | `false_receipt_and_bad_checks_are_refused` | Any is accepted |
| WH7 | `open` refuses inconsistent evidence: a broken chain, finals that do not match the roster, or a list under the wrong key | `inconsistent_evidence_is_refused` | Any is accepted |
| WH8 | Each check in `window` is needed: a mutant removing it is killed by a test above | Mutants W1–W7 | A mutant survives that is not equivalent |

## 3. Results

| Commit | What it holds | Raw output |
|---|---|---|
| `e702724` | Code | `results/2026-12-15-e702724/check-window/` (W1 survives there) |
| `47fc558` | Code plus one added test | `results/2026-12-15-47fc558/check-window/`, the final run |

Each directory has a `COMMANDS.md`. The final run passes `cargo fmt --check` and
`cargo clippy --all-targets -- -D warnings`, and 45 tests pass: the earlier 37 plus 8 in
`tests/window.rs`.

### 3.1 Found while writing the code

**The chain check first compared lists in the wrong order.** A mix signs its accepted list in hash
order, but its output list in output-byte order. A direct comparison therefore failed on every
honest round, and all 7 tests failed with `BrokenChain`. The window now compares the lists as sets.
This was a bug in my window, not in the cascade.

### 3.2 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| WH1 | 4 applicants (2 real, 2 cover): all confirm, the window closes, `install_checked` installs, and a real pseudonym acts | **Holds** |
| WH2 | The last mix swaps a dummy. The issuer signs the Sybil. The dummy's sender gets a receipt at hop 2, and the window returns `Discarded { hop: 2 }`. The Sybil's action is refused with `NoRoster`. Through the unchecked `install`, the same Sybil acts (S23) | **Holds** |
| WH3 | The same with a real letter swapped | **Holds** |
| WH4 | The middle mix swaps a dummy for an item it prepared through mix 2. The sender's walk stops at hop 1, the receipt verifies there, and the window discards | **Holds** |
| WH5 | `close` returns `StillOpen(3)` with nobody checked, and `StillOpen(1)` with one applicant still to check | **Holds** |
| WH6 | Refused: a receipt for an item that was output, a receipt naming a hop that does not exist, an unknown principal, and a second confirmation. The window then closes clean | **Holds** |
| WH7 | `open` refuses each of the following. Mix 1's lists from another batch, which verify under its key, are refused only by the middle-link check (§3.3) | **Holds** |
| WH8 | 11 mutants, all killed at `47fc558`, after one added test | **Holds after one test was added** (§3.3) |

Inconsistent evidence that `open` refuses (WH7):

| Evidence | Error |
|---|---|
| A list signed by the wrong mix | `BadList` |
| A mailed letter left out | `BrokenChain` |
| A final item left out | `BrokenChain` |
| A roster entry or dummy count that does not match the finals | `RosterMismatch` |
| An applicant count that does not match the roster | `CountMismatch` |
| Too few hops | `BrokenChain` |

### 3.3 Mutants

| Mutant | Change | Killed by |
|---|---|---|
| W1 | No check that each hop's outputs equal the next hop's inputs | **Survived at `e702724`.** Not equivalent: a window that accepts another batch's lists, or a corrupt mix's output list that disagrees with what it forwarded, checks senders against the wrong evidence. Killed at `47fc558` by `lists_from_another_batch_break_the_chain` |
| W1b | No check of the final items against the last output list | `inconsistent_evidence_is_refused` |
| W1c | No check of the mailed letters against hop 0 | `inconsistent_evidence_is_refused` |
| W2 | `close` ignores applicants still to check (PA-WINDOW) | `window_waits_for_every_sender` |
| W3 | Receipts accepted without `proves_drop` | `false_receipt_and_bad_checks_are_refused` |
| W4 | `close` ignores a valid receipt | `last_mix_swaps_dummy_and_window_discards` |
| W5 | No check of the finals against the roster | `inconsistent_evidence_is_refused` |
| W6 | Unknown principals may check | `false_receipt_and_bad_checks_are_refused` |
| W7 | Senders check the last hop only | `middle_mix_swap_is_located_and_proven` |
| W8 | Output lists not verified under the mix's key | `inconsistent_evidence_is_refused` |
| W9 | No check of the applicant count | `inconsistent_evidence_is_refused` |

## 4. What this means

1. **The prototype now enforces PA-REG-CHECK, PA-COVER-CHECK and PA-WINDOW on its checked path.**
   - A substituted key never reaches an installed roster through `install_checked`.
   - The unchecked `install` still exists, and the tests show it admitting the Sybil. Any later
     use should remove it.
2. **The sender check must walk every hop.** A check of the last hop alone misses a middle mix's
   swap, as mutant W7 shows. The cover study's last-mix test did not cover this.
3. **The window must bind the lists into one chain** from mailed letters to the roster. Valid
   signatures alone are not enough, as W1 and the splice test show.
4. **This matches the TLA+ model.** `PrivacyRoster.tla`'s `RosterSound` corresponds to
   `install_checked` accepting only a clean window, and its controls correspond to these tests:

   | TLA+ control | Rust test |
   |---|---|
   | `PR_Bug_InstallEarly` | The unchecked `install` |
   | `PR_Bug_ShortWindow` | `StillOpen` |
   | `PR_Bug_NoCoverCheck` | A dummy that is never checked |

   The correspondence is by inspection; there is no refinement check.

### Limits

- **Sender authentication:** `confirm` trusts principal ids.
- **Duration:** the window has no deadline, so one absent applicant stalls installation. The model
  makes the same choice (PA-WINDOW). A deadline would trade soundness for liveness, and would need
  its own analysis.
- **Hop 0:** a letter missing at hop 0 has no receipt (§1.4).
- **The sender's view:** senders check lists they are given by the window. The study assumes every
  sender sees the same published lists. Equivocation, where different senders are shown different
  lists, is not modelled.
- **Concurrency:** single process, no network.
