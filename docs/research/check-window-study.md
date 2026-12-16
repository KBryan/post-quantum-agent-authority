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

Filled in after the run.
