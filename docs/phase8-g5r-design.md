# Phase 8, finding G5-R: the recovery VERIFY refuses a rotation whose `rotate` would fail (design)

**Approved 2026-12-06, with the exact state-gas need; implemented** (`frame/ROTATION.md`, `frame/eels_phase8_g5r.py`).
`ROTATE_EXEC_MIN` = 58,000 (`rotate` measured at 57,926). Measured gas [TEST, EELS]: the recovery VERIFY +4,963 and
`rotate` −3,850, so +1,113 per rotation; §4's estimate (+2,300 and −2,000) was low on both. Not foreseen in §6: the
58,000 relies on the warm slots the prechecks read (`frame/ROTATION.md`). Below is the design as approved.

Design only, for approval. Nothing in `frame/yul/`, `rust/` or `contracts/` changes in this PR. It builds on PR #63
(G5 option 3, head `4cd316e`). The owner chose option 1 of `docs/phase5-review-findings.md` G5-R (2026-12-06).
Order of work: this design and its model, then the implementation after approval.

## 1. The finding

Under G5 option 3 the recovery signature covers `Drec`, which has no nonce. An epoch ends only when a rotation changes
slot 0, and only a `rotate` frame that **succeeds** does that. A rotation whose `rotate` frame fails is still included:
the recovery VERIFY approved payment, so it takes the nonce and the fee. Slot 0 and the floor are unchanged, so the
same bytes are valid at the next nonce. Anyone can replay them, and each copy burns a nonce and up to gas × cap.
- [TEST] `frame/eels_phase8_g5_replay.py`: a rotation to a retired tree, replayed at three later nonces.
- [MC] `RV_Bug_NoPrecheck` below.

## 2. The claim the fix must meet

**If the recovery VERIFY accepts a rotation, its `rotate` frame succeeds.** Then every rotation that is included
changes slot 0. That ends its epoch, and its signature cannot be included again (`Drec` names the old slot 0; the
floor rises past its leaf). So no recovery signature is included twice. [INSP; MC §5 at small bounds]

VERIFY and `rotate` see the same state:
- they are frame 0 and the last frame of one transaction;
- the frames between them are at most one sponsor's VERIFY frame;
- VERIFY frames cannot write: [TEST] `nethermind_engine.py verify-effects`, where `SSTORE`, `TSTORE`, `LOG0` and the
  like in VERIFY make the block invalid on EELS and Nethermind.

## 3. Every way `rotate` can fail, and where it is now checked

From `rotate()` in `frame/yul/PqaaFrameAccountR.yul` at `4cd316e` (RB's is the same) [INSP]:

| `rotate` reverts or halts when | Checked by the recovery VERIFY today? | Change |
|---|---|---|
| its frame is not a SENDER frame, or is frame 0 | yes: the last frame is SENDER (mode 2); VERIFY is frame 0 | none |
| frame 0 is not a VERIFY frame on this account with `RECOVERY_TAG ‖ cap` | yes: VERIFY is that frame | none |
| it is not the last frame | yes: VERIFY fixes the shape | none |
| calldata is not 68 bytes, or the selector is not `rotate` | yes: length and selector of the last frame | none |
| `lmsType ∉ 5..9`, `otsType ∉ 1..4`, the low 8 bytes non-zero, or `root = 0` | **no** | **format** precheck |
| the new `I` is the current tree's (slot 0) | **no** | **current** precheck |
| the new `I` is the recovery tree's (slot 3) | **no** | **recovery** precheck |
| the new `I` was retired (`retired_slot(I) ≠ 0`) | **no** | **retired** precheck |
| the frame runs out of execution gas | **no** | **gas** precheck: `FRAMEPARAM(last, 0x01) ≥ ROTATE_EXEC_MIN` |
| the frame runs out of state gas | **no** | **gas** precheck: `FRAMEPARAM(last, 0x09) ≥ state need` |
| value is sent | yes: VERIFY requires value 0 | none |

Nothing else in `rotate` can revert: `SIGDATACOPY` of entry 0 reads bytes VERIFY has already verified, and the
`SSTORE`s and `LOG3` cost only gas.

State gas in a frame transaction [SPEC, EELS `52ca492`, `vm/gas.py` `charge_frame_state_gas`]:
- it comes only from the frame's own declared pool;
- execution gas cannot fund it;
- a charge beyond the pool halts the frame.

So both gas limits matter. Unused gas of either kind is not charged (`frame_processing.py`, `tx_unused_gas`).

## 4. The change (for both `PqaaFrameAccountR` and `PqaaFrameAccountRB`)

1. **One function for the key checks.** A new Yul function, `check_new_key(key, root)`, holds `rotate`'s checks:
   format; not slot 0's `I`; not slot 3's `I`; not retired. It is called by:
   - `rotate`, as today, on its calldata;
   - the recovery VERIFY, on the last frame's data: `framedataload(4, last)` and `framedataload(36, last)`.

   One source means the two cannot drift.
2. **Gas.** The recovery VERIFY also requires:
   - `FRAMEPARAM(last, 0x01) ≥ ROTATE_EXEC_MIN`, a code constant. It is set from the measured worst case of `rotate`
     on EELS after this change, rounded up to the next 1,000. [TEST] Today `rotate` uses 61,776 at both H5/W2 and
     H10/W4, first or later rotation (`frame/results/eels-rotation-gas.csv`); after the change the retired-tree slot
     is warm, so it will be lower.
   - `FRAMEPARAM(last, 0x09) ≥ SLOT_STATE_GAS × (1 + iszero(sload(2)) + iszero(sload(5)))`, the exact state need:
     - one new retired-tree record;
     - `n₀` and the floor, if they are still zero (first rotation only). `rotate` writes non-zero values to both
       (`n₀ = n + 1`, `floor = q + 1`).
     - `SLOT_STATE_GAS = 97,920`. [TEST] the same CSV: 293,760 for a first rotation (3 slots), 97,920 after.

   **Alternative (not recommended):** a constant 293,760. It is simpler, but every later rotation would have to
   reserve, and its payer fund, two slots it never uses.
3. **`rotate` keeps all its own checks** (defence in depth). It now calls `check_new_key`.
4. **No change** to `Drec`, the frame layout, the Rust signer or the CLI.
   - The signer keeps refusing malformed shapes.
   - A rotation that the account will refuse still uses up a recovery leaf in the store if the owner signs it. That
     is the cost of an owner error after this fix, instead of repeated nonce and fee burns.
   - Signer-side checks (option 2 of G5-R) are not part of this design.

**Gas** [ASSUMED until measured]:
- the recovery VERIFY gains about 2,300 gas: a cold `SLOAD` of the retired-tree slot, `SLOAD(2)`, two
  `FRAMEDATALOAD`s, two `FRAMEPARAM`s and a few comparisons;
- `rotate` loses about 2,000, because the retired-tree slot and slot 2 are then warm;
- per rotation, the net is close to zero. The operational path is unchanged.

## 5. Model: `tla/RecoveryReplay.tla`

`RecoveryDrec.tla` treats a rotation as always succeeding, so it cannot show G5-R. This new module (separate, so no
recorded result changes):
- signed rotations are `[q, ep, k, gas]`: the leaf, the epoch named, the key installed (an operational tree, the
  recovery tree or a malformed word), and whether the gas limits cover `rotate`;
- the owner may sign any of them (the errors G5-R is about);
- anyone includes any signed rotation that VERIFY accepts, at the current nonce, and other transactions take nonces;
- a failed `rotate` takes the nonce and changes nothing else;
- `Checks` is the set of prechecks the recovery VERIFY makes, and `rotate` makes all of them.

Properties:
- `NoReplay`: no signed rotation is included twice;
- `NoFailedRotation`: every included rotation rotates;
- `SoundKey`: the operational tree is never the recovery tree, a malformed key or a retired tree.

Configurations come from `gen_rv.py`. Results come from a detached worktree at `2b2dc78` (`tla/README.md` §19,
`results/2026-12-06-2b2dc78/`); a trial run had the same verdicts:

| Config | Checks | Expected | Result |
|---|---|---|---|
| `RV_Fixed` | all five | holds | holds [MC]: 185,384 distinct states, depth 10 |
| `RV_Can_RetiredKeySigned` | all five; canary | reachable | violated as intended: two rotations, then a rotation to a retired tree signed |
| `RV_Bug_NoPrecheck` | none (G5-R as found) | `NoReplay` violated | violated, trace 4: a rotation with too little gas included at nonces 0 and 1 |
| `RV_Bug_No_format` / `_current` / `_recovery` / `_gas` | all but one | `NoReplay` violated | each violated, trace 4 |
| `RV_Bug_No_retired` | all but `retired` | `NoReplay` violated | violated, trace 6: T0 → T1, then a rotation back to T0 included twice |

Each of the five prechecks is therefore necessary at these bounds, and together they are sufficient. The model takes
"the gas limits cover `rotate`" as a boolean. Whether the account's constants make it true is §6's question.

## 6. What remains

- **A-GAS (new assumption).** `ROTATE_EXEC_MIN` and `SLOT_STATE_GAS` match the fork's gas schedule (EELS `52ca492`,
  EIP-8037 as implemented there). The accounts cannot be upgraded:
  - if a later fork raised `rotate`'s cost above the constants, VERIFY could accept a rotation whose `rotate` then
    runs out of gas, and G5-R would reopen;
  - if it lowered them, the prechecks stay safe and only ask for more gas than needed.

  The rounding margin on `ROTATE_EXEC_MIN` covers small changes only: 74 gas over the measured 57,926.
  A-GAS also assumes contract deployment: under EIP-7702 delegation `rotate` needs 58,026 (independent review
  finding R4); delegated deployment is out of scope (decided 2026-12-07).
- **An owner error costs one recovery leaf** (signed, refused by the account, never included). No nonce or fee is
  burnt.
- **Nethermind's pool must accept the new reads in the validation prefix.** The recovery VERIFY already reads the
  sender's slots 0–5 [TEST, existing suites]. The retired-tree slot is also the sender's own storage, at a
  keccak-derived key. This must be shown on Nethermind (risk: its validation tracer's storage rules); the
  implementation PR includes it.

## 7. Implementation plan (after approval)

1. Yul: `check_new_key`, the VERIFY prechecks and the constants in R and RB. Headers and `frame/ROTATION.md`
   ("A rotation whose `rotate` frame fails…" becomes: only if A-GAS fails).
2. EELS: new cases, each with a control that is included and rotates:
   - each format error (the six of `eels_rotation.py` §5), current, recovery and retired: refused at VERIFY;
   - execution gas `ROTATE_EXEC_MIN − 1` refused, and `ROTATE_EXEC_MIN` included with `rotate` succeeding;
   - state gas `need − 1` refused, and `need` included, for a first and a later rotation;
   - `rotate` at exactly the limits uses no more than them.
3. Cases that flip from "included, `rotate` fails" to "rejected", named here so that the PR can check each:
   - `eels_rotation.py`: `rotate_back_to_retired_tree`, `rotate_to_recovery_tree`, `rotate_to_current_tree`,
     `rotate_lms_type_4`, `rotate_lms_type_10`, `rotate_ots_type_5`, `rotate_low_bytes_set`, `rotate_zero_root`;
   - `eels_rotation_b.py`: `rotate_back_to_retired_tree`;
   - `eels_phase5_review.py`: `R1_T0_T1_T2_back_to_T0`, `R2_retired_I_other_params`, `R3_recovery_I_other_params`;
   - `scenarios_p5.py` `same-block`: the rotation back to a retired tree;
   - `eels_phase8_g5_replay.py`: G5-R's reproduction becomes "refused, no nonce burnt" (its control is unchanged).

   The operational-key and DEFAULT-mode `rotate` cases are not on the recovery path and do not change.
4. Mutation controls, each expected to make a named case include a failing rotation: drop each precheck in turn (five
   mutants), and `ROTATE_EXEC_MIN − 1,000`.
5. Nethermind: `nethermind_run.py rotation` and `rotation --strategy b`, all engine scenarios, and `nethermind_g5.py`,
   on a node at 127.0.0.1:8546. New reference outputs are committed and named.
6. Gas: `eels-rotation-gas.csv` and `eels-rotation-b-gas.csv` regenerated; the recovery VERIFY and `rotate` deltas
   reported.

Budgets (mandate §2.5): EELS and Nethermind as for #63 (about 6 minutes in all); TLC under 30 minutes per run (the
trial runs above take seconds).
