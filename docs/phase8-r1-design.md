# Review findings R1, R5, R6, R7: the signer refuses what the account refuses (design)

**Approved 2026-12-07 (option A with A1); implemented** (`rust/src/frame.rs`, `rust/src/main.rs`,
`rust/tests/phase8_r1_signer_gap.rs`). Below is the design as approved, with what the implementation found in §7.

## 1. Findings

The Phase 8 stage 2 independent review (2026-12-07, at `b413067`; `rust/src` and `frame/yul` are unchanged on `main`
since, apart from R2's key-store change) found that the signer spends one-time leaves on transactions the account
always rejects. No forgery follows; each case wastes a leaf, and recovery leaves are the scarcest.

- **R1 (medium).** `FrameTx::check_rotation` (`rust/src/frame.rs`) checks the rotation's shape, but none of the checks
  G5-R added to the recovery VERIFY (`PqaaFrameAccountR.yul` and `RB.yul`: `check_new_key`, the rotate frame's
  execution and state gas), nor frame 0's approval scope. Its doc comment says the signer "refuses anything else
  rather than spend a leaf on it"; it does not.
- **R5 (low).** `--retiring-key` is checked only for its length. `Drec` names slot 0, so a malformed value can never
  verify.
- **R6 (low).** `--n0` is accepted, and ignored, on the recovery path.
- **R7 (low, hardening).** Under strategy a, an operational key signs a transaction whose VERIFY data is the recovery
  frame's (`RECOVERY_TAG ‖ cap`). R and RB send 64-byte VERIFY data to the recovery path, which verifies under the
  recovery key, so the signature can never verify there.

## 2. Reproduction

**Fixture** [TEST]: `frame/phase8_r1_cases.py` builds 29 rotations, runs each on EELS (`52ca492`) against R and against
RB, and writes them with both verdicts to `rust/tests/data/phase8_r1_rotations.json`. The script asserts that each
verdict matches its category, on both accounts; `--check` confirms that the committed file is what it writes. The
categories:

| Category | Meaning | Cases |
|---|---|---|
| accept | the account rotates; the signer must sign | 5: no sponsor, sponsored, after a rotation, exact execution gas, exact state gas before the first rotation |
| reject | the account rejects, and the signer has what it needs to see it | 21: the new key (equal to the retiring or the recovery key; `lmsType` 4 or 10; `otsType` 0 or 5; low bytes non-zero; zero root); the rotate frame's gas (execution 57,999; state gas one short before and after the first rotation; 0); approval flags (frame 0's flags 0, 1, 7; 2 with no sponsor; 3 with a sponsor; a sponsor without `APPROVE_PAYMENT`; `ATOMIC_BATCH` on the rotate frame); `--retiring-key` zero or with `lmsType` 1 |
| residual | the account rejects, for a reason the signer cannot see | 2: a new key in the retired-tree set; a well-formed but wrong `--retiring-key` |
| stricter | the account rotates, but a signer that cannot see slot 2 may refuse (§4) | 1: one slot's state gas after a rotation |

**Tests** [TEST]: `rust/tests/phase8_r1_signer_gap.rs`, each asserting today's unsafe behaviour:
- `r1_check_rotation_accepts_rotations_the_account_rejects`: `check_rotation` accepts all 19 transaction-level
  "reject" cases (the two `--retiring-key` cases are R5's);
- `r1_cli_spends_recovery_leaves_on_rotations_the_account_rejects`: `frame-sign --recovery-floor` signs three of them
  at leaves 0, 1 and 2;
- `r5_cli_signs_for_a_malformed_retiring_key`, `r6_cli_ignores_n0_on_the_recovery_path`,
  `r7_cli_operational_key_signs_a_rotation_shaped_transaction`.

## 3. Cause

The rotation predicate exists twice, in Yul (the account) and in Rust (the signer), and nothing ties them together.
G5-R (PR #65) added checks to the Yul; the Rust kept its older shape check. The approval-scope rules are the
protocol's (EELS `vm/__init__.py` `attempt_approval` at `52ca492`: the scope must be non-empty and within the frame's
flags; only the sender approves execution; payment needs execution approved and no payer yet), and the signer never
encoded them.

## 4. Options

**A (recommended): the signer runs every check of the account that it can see, and a committed differential fixture
keeps the two in step.**

`check_rotation` takes what the signer knows, `--retiring-key` K, `--recovery-floor` F and its own key, and refuses,
before any leaf is used:

| Check | Account rule | Signer rule |
|---|---|---|
| new key format | `lmsType` 5..9, `otsType` 1..4, low 8 bytes 0, root ≠ 0 (`check_new_key`) | the same |
| new key is new | `I` ≠ slot 0's, ≠ slot 3's, not retired | `I` ≠ K's, ≠ its own key's; the retired set is residual |
| rotate execution gas | ≥ `rotate_exec_min()` = 58,000 | ≥ 58,000 |
| rotate state gas | ≥ 97,920 × (1 + [slot 2 = 0] + [slot 5 = 0]) | ≥ 97,920 × (2 + [F = 0]); see below |
| approval | frame 0 approves its flags' scope; a sponsor approves payment | frame 0's flags are 3 with no sponsor, 2 with one; the sponsor's include `APPROVE_PAYMENT`; no `ATOMIC_BATCH` on frame 0, the sponsor or the rotate frame |
| `--retiring-key` (R5) | `Drec` names slot 0 | K has the slot-0 format above (non-zero `I` not required; zero `lmsType` already fails) |
| `--n0` on recovery (R6) | none | refused, like `--strategy`, `--nonce` and `--sig-hash` |
| strategy a (R7) | R and RB route 64-byte VERIFY data to recovery | refuse a sender VERIFY frame whose data starts with `RECOVERY_TAG` |

Slot 5 is F. The signer cannot see slot 2 (n0). Two choices for the state gas:
- **A1 (recommended): conservative**, 97,920 × (2 + [F = 0]), which assumes slot 2 may be zero. Unused state gas is
  refunded ([SPEC] `frame_processing.py:302`, `tx_unused_gas` includes `state_gas_left`), so the cost is one more
  slot of escrow (97,920 × the fee per gas) after the first rotation, never a fee. The "stricter" case is refused,
  and the message says to raise the rotate frame's state gas.
- **A2: exact**, 97,920 × (1 + 2·[F = 0]), assuming slot 2 ≠ 0 whenever F ≠ 0. Every rotation writes both, but a
  deployment could set a floor with n0 = 0, and then the signer would waste a leaf.

R7 is narrow on purpose. `PqaaFrameAccount.yul` (account A) never reads its VERIFY data [INSP], so "refuse any
non-empty data" (the reviewer's suggestion) would refuse transactions A accepts, and the signer cannot tell which
account it signs for. `RECOVERY_TAG` is a domain tag that nothing else uses.

The constants in the signer (58,000, 97,920) duplicate the Yul's. The fixture ties them together. CI runs the
Rust test over the committed fixture. Regenerating the fixture needs EELS, so after any change to the accounts the
PR must run `frame/phase8_r1_cases.py --check`, and the exact-gas cases fail if the two drift.

**B: simulate against the chain before signing** (e.g. `eth_call` or a node's frame simulation). This sees the
retired set and slot 2. Rejected: the signer is offline by design, and simulation would trust an RPC endpoint with
the decision to spend a recovery leaf. It could be an optional pre-flight later.

**C: the signer records every new key it has signed a rotation to.** That approximates the retired set (every
rotation goes through the recovery key). Rejected for now: it needs a state-format change. `keygen` draws a random
`I`, so a new key collides with a retired one only if an old key directory is reused, which is an operator act.

**Residuals (A).** The retired set; a well-formed but wrong `--retiring-key`; the sponsor's own code and balance; the
account's balance; the gas schedule (A-GAS); an EIP-7702-delegated account (review finding R4, a separate item).
Each wastes at most the leaf of that one rotation, as today.

## 5. Model

No TLA+ model. The property, "the signer signs no rotation the account always rejects", is a predicate over one
transaction and the account's storage, with no concurrency and no state machine; bounded model checking would add
nothing. The evidence is differential instead: the account's verdict comes from EELS running the real bytecode, not
from a re-implementation, for every rule in the table, on both accounts, with an exact-boundary pair for each
numeric limit.

## 6. Implementation plan (after approval)

1. `rust/src/frame.rs`: `check_rotation(&self, ctx: &RotationContext)`, where `RotationContext` holds the retiring key
   word, F and the recovery key's `I`. It runs the checks in §4, A1, and its doc comment lists the residuals.
   `check_retiring_key(word)` serves R5. Each refusal names the rule and the field.
2. `rust/src/main.rs`: `recovery_sign` passes the context and refuses `--n0` (R6). The strategy-a path refuses
   `RECOVERY_TAG` VERIFY data (R7).
3. Tests: flip the five tests in `phase8_r1_signer_gap.rs`. Every "reject" case is refused, every "accept" signed,
   "stricter" refused with the state-gas message, and "residual" accepted (pinned as documented). The CLI tests
   refuse with no leaf used (`status` `next` unchanged).
4. Negative controls (mutations): drop the new-key checks, the gas checks and the approval checks, one at a time.
   Each must fail the flipped test.
5. Docs: `rust/README.md` (recovery signing), `frame/ROTATION.md`, `docs/phase5-review-findings.md` (a review section
   for R1, R5–R7), the ledger and the threat model.

## 7. Implementation notes

- **R7 is narrower than §4's table says.** "Data that starts with `RECOVERY_TAG`" would refuse an ordinary RB
  strategy-B transaction whose 32-byte fee cap equals the tag (`frame/rust_signer_e2e.py`
  `rb-cap-equal-to-recovery-tag-is-an-ordinary-cap`, which the first implementation failed). RB routes by length
  (32 operational, 64 recovery), so the signer refuses only 64-byte data that starts with the tag.
- **Fixtures with a malformed retiring key.** R5 refuses an all-zero or otherwise malformed `--retiring-key`, so three
  tests that used one as an arbitrary 32-byte value now build a well-formed key: `kill_boundaries.rs` (`retiring`: an
  H5/W2 word whose `I` is the request's first 16 bytes), `frame_recovery_digest.rs`'s CLI test (a second epoch changes
  a digit of `I`, not of the low bytes), and the Drec vector `rotation_zero_retiring_key`, which stays a `Drec` vector
  and is now refused for signing.
- `rotation_tx` in `frame_rotation.rs` gets the state gas of a first rotation, and its sponsored variant frame 0's
  flags 2.

