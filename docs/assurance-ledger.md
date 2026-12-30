# Assurance Ledger

Each security property is listed with **all** the evidence for it, kept in separate classes.
Never read a stronger class into a weaker one. The classes are those of the research mandate
(`docs/PQAA-Research-Mandate-v2.5-Final.md` §13):

- **[SPEC]**: supported by a normative specification, cited by revision.
- **[PAPER]**: a written mathematical argument that has not been machine-checked ([proofs.md](proofs.md), [authority-properties.md](authority-properties.md) §12; of the latter, only §12.3 was read by a reviewer, in Phase 3).
- **[MC]**: TLC model checking with small, fixed constants and idealised cryptography (`tla/`). "Holds" means no counterexample exists within the bounds. A run stopped by its time budget is **INCOMPLETE**, not [MC].
- **[TEST]**: executed tests and measurements: Foundry unit, fuzz and stateful-invariant tests (`contracts/test`), Rust unit, property, crash-injection and real-process kill tests (`rust/tests`), and the EELS and Nethermind harnesses (`frame/`).
- **[INSP]**: inspection of the implementation or a specification.
- **[ASSUMED]**: unverified ([threat-model.md §3](threat-model.md)).
- **[PROOF]**: a completed, machine-checked, appropriately scoped proof. **No claim in this repository is [PROOF].** Before the label is used, the entry must name the proof checker and its version, the exact statement proved and its relation to the property stated here, every axiom or assumption the proof uses, and a command that re-checks it from the repository.

Sections 1–5 cover the ERC-1271 account's properties P1–P9 (`docs/protocol-spec.md` §8). Section 6
covers the mandate's authority properties AP1–AP8 (`docs/authority-properties.md`), for the
approved A → C → D scope, at head H = `336241e`. The two schemes are related only as
`authority-properties.md` §10 states.

Every counterexample the models are expected to find ("teeth") is listed next to the property it supports.

## 1. Mandatory properties

| Property (spec §8) | [PAPER] | [MC] | [TEST] | Rests on [ASSUMED] |
|---|---|---|---|---|
| **P1 single-use key safety (signer)** | — | `KS_AMONO` holds: 23.4M states. `KS_AMONO_L` (more crashes, restores, backups) holds: 65.1M. `KS_AMONO_noWB` holds: 24.3M. With `Invalidate`, `KS_INV` holds (21.3M), and `KS_INV_ANY` (targets the store has not issued) still holds P1 (24.1M). With the exhaustion reserve (`R = 1`), `KS_ROT` (13.7M) and `KS_ROT_INV` (11.9M) hold, with `TailForRotate` and `TailOnChain`. **Teeth:** `KS_ALL` (all-replica rollback, 22-step trace), `KS_PARTIAL` (sequential restores of both replicas), `KS_RACE` (unserialised writes); for the reserve, `KS_ROT_NOTAIL` (ordinary ops ignore it) and `KS_ROT_INV_TAIL` (the master invalidates it) | Rust: crash injection at 168 fault points × 6 power-loss models (1,008 runs) plus 4,704 double-crash runs; 4/4 mutants caught. Keygen into new directories crashed at all 34 of its fault points and after it returns (210 runs); a mutant that skips the parent-directory fsync is caught. Equivocation, primary-rollback and all-replica-rollback tests. A replica without a state file is refused until an explicit repair (`wiped_witness_is_refused_until_repaired`, `missing_primary_state_is_refused_until_repaired`, `rolled_back_primary_with_wiped_witness_is_refused`, `new_witness_needs_the_repair_option_once`, `adding_a_witness_does_not_repair_a_wiped_one`, `cli_refuses_missing_replica_without_the_flag`); a rolled-back witness is detected (`rollback_of_witness_is_detected`). Concurrency with 8 threads, 6 handles and 12 processes | A-MONO, A-RNG |
| **P2 on-chain single use / atomic consumption of leaves** | P2 + corollary | `MC_Safety` holds (11.2M), `MC_Safety3`, `MC_Deleg`. **Teeth:** `MC_Bug_View1271_P2`, `MC_Bug_ConsumeOnSuccess_P2` | `test_replay_rejected`, `test_leaked_leaf_accepts_at_most_one`, `test_nonce_must_equal_leaf`. Invariants `no_replay` and `no_leaf_reuse` over 8,192 calls; mutant "no bitmap write" caught | A-HASH (forgery needs two signatures on one leaf) |
| **P3 replay resistance** | P3 | `MC_Safety` holds (two accounts × two chain IDs, abstracted). **Teeth:** `MC_Bug_NoDomain_P3`, `MC_Bug_ConsumeOnSuccess_P3` | `test_cross_account_replay_rejected`, `test_cross_chain_replay_rejected`, `invariant_no_replay` | A-KECCAK, A-HASH |
| **P4 bounded execution** | P4 | `MC_Safety`, `MC_Deleg` (depth 3) hold. **Teeth:** `MC_Bug_NoAncestorCheck_P4`, `…_Deleg_P4` | `test_value_bounds`, `test_use_bounds`, `test_monotonic_budget`, `test_failed_call_refunds_budget`. Invariants `bounded`, `budget_accounting` (exact ghost model) and `balance_conservation`; mutant "no budget debit" caught | — |
| **P5 revocation correctness** | P5 | `MC_Safety`, `MC_Deleg` hold. **Teeth:** `MC_Bug_NoAncestorCheck_P5`. `MC_P5Literal` shows the original wording was too strong (spec fixed, S5) | `test_revoke_parent_kills_child`, `test_typed_approval_and_1271`, `test_parent_replaces_child_approval_and_takes_it_over` (a replaced approval follows the replacing grant), `test_revoked_agent_cannot_accept` (ERC-8001), `test_revoked_agent_cannot_attest` (ERC-8107, mainnet fork). `invariant_revocation`; mutant "no revoked check" caught | A-REORG (a revocation can be reorged out) |
| **P6 delegation monotonicity** | P6 | `MC_Safety`, `MC_Deleg` hold. **Teeth:** `MC_Bug_NoAncestorCheck_P6`, `…_Deleg_P6`; `MC_Can_WideChild` confirms wider child grants really are created | `test_monotonic_scope`, `test_monotonic_budget`, `test_subdelegation_requires_delegate_item`, `test_depth_limit`; a transfer item and a call item never stand in for each other (`test_transfer_item_does_not_cover_zero_selector_calldata`, `test_zero_selector_call_item_does_not_cover_transfer`); mutant "check level 0 only" caught | A-KECCAK (Merkle) |
| **P7 signature downgrade resistance** | P7 | `MC_Down_P7` holds (112.8k), with downgrade attempts. **Teeth:** `MC_Bug_NoAlgCommit_P7` | RFC 8554 type-mismatch and length rejection; bit-flip fuzz on signature, key and message (512 runs per suite); 27 Rust negative vectors rejected by Solidity | A-KECCAK |
| **P8 atomic authority consumption** | P8 | `MC_Safety` holds. `MC_Inv` (43.0M states) holds with `Invalidate`, together with `Withdrawn` (a leaf burnt by `Invalidate` is never used afterwards) and P2–P7. **Teeth:** `MC_Bug_View1271_P8`, `MC_Bug_ConsumeOnSuccess_P8`, `MC_Bug_InvalidateAnyKey_P8` (`Invalidate` burns another key's leaves); `MC_Can_Invalidated`, `MC_Can_WithdrawnBlocked` and `MC_Can_InvalidateLostRace` confirm an `Invalidate` lands, withdraws a released op, and can lose the race | `test_inner_failure_consumes_leaf_not_value`, `test_relayer_cannot_burn_leaf_with_low_gas`, `testFuzz_tampered_auth_rejected` (nothing consumed on revert). `GasGriefTest`: `test_relayer_burns_leaf_with_large_calldata`; `test_tightest_gas_forwards_full_callGas_*` (large calldata, value to a cold target, value with large calldata, EIP-7702 delegated EOA) and `testFuzz_tightest_gas_forwards_full_callGas` (the target receives all of `callGas` at the lowest accepted gas limit); `test_honest_inner_failure_with_ample_gas_consumes_leaf_and_refunds_value`, `test_target_exhausting_callGas_with_ample_gas_consumes_leaf`, `test_target_exhausting_callGas_at_tightest_gas` (honest failures are still consumed); `test_return_bomb_reverts_whole_execute_and_consumes_nothing` (a return bomb reverts the whole transaction and consumes nothing); `test_relayer_cannot_burn_leaf_with_value_delegated_eoa` (fails with the earlier `CALL_OVERHEAD` of 14,500 under Amsterdam). All run under Osaka and Amsterdam rules. The `Invalidate` exception: `InvalidateTest` (`test_master_cancels_pending_execute`, `test_delegate_cancels_own_pending_execute_and_consumes_no_use`, `test_only_the_signing_keys_leaves_are_burnt`, `test_already_used_leaf_is_skipped`, `test_target_list_is_signed`, `test_empty_list_is_refused_and_consumes_nothing`); a mutant that skips the burn fails 10 of its 11 tests | EVM atomicity (A-EVM); `CALL_OVERHEAD` covers the call's charge (A-GAS) |
| **P9 trust liveness** (refined, spec §8) | — | `MC_Live_P9R` and `MC_Live2_P9R` (5.4M states) hold under the stated fairness, with the contract's approval-replacement rule; `MC_Live_Inv_P9R` holds with `Invalidate` (an op withdrawn by its own key is not owed inclusion; another key's `Invalidate` cannot withdraw it). **Teeth:** `MC_Live_Bug_InvalidateAnyKey_P9R` (another key's `Invalidate` blocks an honest op); `MC_Live_NoGasCheck_Effect`, `MC_Live2_NoGasCheck_Effect` (gas griefing without `callGas`); `MC_Live_SPEC_P9R` (old "absent or expired" approval rule, S3); `MC_Live_IMPL_P9R` (earlier contract rule: a valid approval is never replaced, so the master cannot replace a delegate's approval); `MC_Can_Replaced` confirms replacements happen in the safety model; `MC_Live_P9` (original wording cannot hold, S4) | `test_relayer_cannot_burn_leaf_with_low_gas`, `test_relayer_burns_leaf_with_large_calldata`, `test_tightest_gas_forwards_full_callGas_*`, `testFuzz_tightest_gas_forwards_full_callGas`. `ApproveReplaceTest`: `test_owner_extends_own_approval`, `test_owner_shortens_own_approval`, `test_parent_replaces_child_approval_and_takes_it_over`, `test_master_replaces_delegate_approval` (replacement from the same grant or above lands); `test_sibling_cannot_replace`, `test_child_cannot_replace_parent_approval`, `test_delegate_cannot_replace_master_approval` (the P9 exception: refused, nothing consumed) | Weak fairness of honest inclusion with full gas; bounded reorgs |

## 2. Adversary and fault models, and where each is exercised

| Adversary or fault | [MC] | [TEST] |
|---|---|---|
| Adversarial agents (scope, budget and use overrun, wide sub-delegation, revoked use) | `Account.tla` (`MC_Safety`, `MC_Deleg`, `MC_Inv`) | `PQAuthorityAccountTest`, invariant handler |
| Concurrent signing | `KeyStore.tla` (two concurrent requests; `KS_RACE`) | Rust: threads, handles, processes |
| Transaction failure | `MC_Can_InnerFailed` (reachable), P8 | `test_inner_failure_*`, `test_failed_call_refunds_budget` |
| Chain reorganisations (bounded depth) | `Account.tla` reorg action; `MC_Can_Reorged` | — (not testable in Foundry) |
| Compromised relayers (withhold, reorder, replay, under-fund gas) | `Account.tla` relayer actions; `MC_Live*` | `test_relayer_cannot_burn_leaf_with_low_gas`, replay tests |
| Key-store crash and recovery, rollback | `KS_*` | Rust crash injection, rollback tests |
| Quantum adversary | Idealised crypto: forgery only from two signatures on one leaf (`MC_Can_ForgedAccepted`) | — ([quantum-dependencies.md](quantum-dependencies.md)) |

## 3. Implementation correctness of the cryptography

| Claim | Evidence |
|---|---|
| Solidity verifier implements RFC 8554 | [TEST] RFC 8554 Appendix F Test Cases 1 and 2 verify; bit-flip, truncation and trailing-byte rejection; the test signer reproduces Test Case 2 public keys and the bottom-level signature byte for byte |
| Rust signer and verifier implement RFC 8554 | [TEST] RFC test cases; RFC seeds reproduce the Test Case 2 public keys; differential testing against `hbs-lms` (both directions, 600 corruptions, with `hbs-lms` weaknesses recorded) |
| Rust and Solidity agree | [TEST] 28 Rust signatures verify in Solidity and 27 negatives fail; all EIP-712 values match; FFI end-to-end (CLI signs, account accepts, replay reverts) |
| Not formally verified | The verifier and signer code is not machine-proven. |

## 4. Reproduced by the coordinator

These TLC configurations were re-run independently from the merged tree (TLA+ v1.8.0 jar, 2 workers),
in addition to the subagent's runs. The reruns predate the `approveTyped` replacement rule, which
changed the Account model, and the fix to `KeyStore.tla`'s resume of an already bound request
(it now writes durably before signing, as the implementation does); current counts for every config are in `tla/results/SUMMARY.md`. Passing configs gave the same verdict and the same distinct-state
count. Violating configs gave the same violated property; their state counts at the first
counterexample differ slightly between runs because of worker scheduling.

| Config | Verdict | States (original / rerun) |
|---|---|---|
| KS_AMONO | holds | 28,861,197 / 28,861,197 |
| MC_Safety3 | holds | 1,177,488 / 1,177,488 |
| MC_Down_P7 | holds | 43,506 / 43,506 |
| MC_Live_P9R | holds | 808 / 808 |
| KS_ALL | P1 violated | 625,314 / 623,873 |
| MC_Live_NoGasCheck_Effect | P9Effect violated | 1,328 / 1,328 |
| MC_Bug_View1271_P2 | P2 violated | 406 / 337 |
| MC_Bug_NoAncestorCheck_P5 | P5 violated | 978 / 1,007 |
| MC_Bug_ConsumeOnSuccess_P2 | P2 violated | 153 / 152 |

## 5. What is not covered

- Cryptography is idealised in every [MC] result, and every [MC] result is bounded (small N, depth, chain length).
- Only one account and abstract EVM semantics are modelled. Re-entrancy is covered only by the `nonReentrant` guard, plus tests that are not adversarial for re-entrancy.
- HSS (`L > 1`), stateless algorithms, and the ERC-4337, EIP-8141 and ERC-7579 adapters are out of scope (design only).
- Side channels, seed encryption at rest, and recovery keys are out of scope.
- `KeyStore.tla` has a fixed replica set, so the refusal of a recorded but unconfigured replica (`ReplicaDropped`, spec §7.3) is [TEST] only: `witness_dropped_from_key_json_is_refused` (a dropped witness next to a rolled-back primary), `added_witness_stays_required_until_retired`, `a_deleted_witness_can_be_retired`, `retire_must_name_a_recorded_unconfigured_replica`, `copied_key_directory_is_refused`, `v1_state_files_are_upgraded`, `cli_retires_a_dropped_replica`; a mutant without the check fails five of them. Phase 8 adds two retire rules (`review_f1_*`, `review_f2_*`, `g3_copy_and_retire_is_refused`, `crash_during_retirement_of_a_witness`): a retire needs a surviving recorded witness, and a retired replica that still exists becomes a tombstone and is refused. Both rules, `ReplicaDropped` and the former-primary rule are also [MC] in `KeyStoreReconfig.tla` (`tla/README.md` §13), at small bounds and with format v3 files only. In the model's terms, configuring fewer replicas hides the one A-MONO keeps, and the refusal makes the store stop instead.
- `KeyStore.tla` has no replica without a state file. Phase 8 adds `KeyStoreRepair.tla` (a module extending `KeyStoreSig.tla`, which is unchanged): `Wipe(r)` loses a state file and `OpenRepair` is the repairing open, enabled only when a witness is present (R2). `KeyStoreReconfig.tla` extends it with a variable replica set: `Reconfig`, `CopyStore`, retiring with tombstones, and recorded replica sets and primaries. `KSC_AMONO`, `_2W`, `_2Ops` and `_L` hold `AP1C`, `AP1BindC`, `P1`, `AP2` and `AP2Gen` (up to 52.0M states). Five controls each violate `AP1C`: R2, review F1 and F2, the third review, and A-MONO before widening. A whole-host clone, unreachable retired replicas and v1/v2 files stay outside the model; see `tla/README.md` §12–13.
- `Invalidate` is [MC] only at small bounds: target lists of at most two leaves, one account, and the targets as a set (`MC_Inv`, `MC_Live_Inv_P9R`). The EIP-712 encoding of the signed target list (`uint256[]`), the empty-list refusal and the `LeafInvalidated` events are [TEST] only (`InvalidateTest`, the EIP-712 vectors and `RustXCheck`).
- Gas is a boolean in the TLA+ model (`gasOk` in `Account.tla`): a submitted `Execute` either forwards all of `callGas` or reverts. EVM gas accounting (memory expansion when `data` is copied for the call, the call's own charge, the 63/64 rule) is not modelled, so [MC] for P8 and P9 takes the contract's gas checks to be exact. That is how a gap in `execute` escaped [MC]: with large `data`, the copy cost more than the pre-check's fixed margin, so the inner call could get less than `callGas` while the leaf was consumed. It was found in review and is fixed by a check immediately before the call. The fix is covered by [TEST] only (`GasGriefTest`), not [MC].

## 6. Authority properties AP1–AP8 (mandate scope A → C → D)

Status at H = `336241e`, plus the Phase 8 changes marked "Phase 8", which are on `main` at `b16c05d`. Statements, controls and acceptance criteria are in
[authority-properties.md](authority-properties.md); the property-by-property detail behind each cell is there and in
`tla/README.md` §10–§11. "Met" means every acceptance criterion of `authority-properties.md` has its evidence; anything
less is stated.

| Property | [MC] | [TEST] | Other | Status | Rests on [ASSUMED] |
|---|---|---|---|---|---|
| **AP1** monotonic key consumption (conditional) | `KSS_ROT_INV` holds (58.6M states); `KSS_Adopt_Small` (Rust bind semantics, small bounds) holds (1.0M). `KSS_AMONO`, `_L`, `_noWB`, `KSS_INV`, `_INV_ANY`, `KSS_ROT`: **INCOMPLETE** (30-min budget, 63.8–80.5M states, no violation); `KSS_AMONO_Adopt_AP2` INCOMPLETE (113.8M). **Teeth:** `KSS_ALL`, `KSS_PARTIAL`, `KSS_SINGLE`, `KSS_RACE`, `KSS_Bug_AckEarly`. `KSS_AMONO_Adopt` violates `AP1Bind` through the model's post-Equivocation `Repair`, which Rust does not have. **Phase 8, the Phase 4 merge rule:** `KeyStoreMerge.tla` refuses on Equivocation and burns a disputed leaf, as Rust does. `KSM_AMONO_Adopt` (`KSS_AMONO_Adopt`'s constants) is INCOMPLETE (30-minute budget, 106.4M states, no violation; every state to BFS depth 27, past the 22-state `KSS_AMONO_Adopt` trace); `KSM_Adopt_Small` (836K) and `KSM_Adopt_NoEquiv` (2.5M, also `NoEquivocation` with one backup) hold; teeth `KSM_Bug_RepairEquivocation` (the `KSS_AMONO_Adopt` trace) and `KSM_Bug_NoBurn`; `KSM_Can_Equivocation` reaches the agreeing-backup residual (`tla/README.md` §14). **Phase 8:** `KeyStoreRepair.tla` adds lost state files and the repair; `KSR_AMONO` (1.4M) and `KSR_AMONO_3` (4.0M) hold `AP1R`/`AP1BindR`; teeth `KSR_Bug_RepairFromPrimary` | Crash suite asserts AP1 per leaf at every fault point (`keystore_crash.rs`); merge rule burns a leaf the replicas disagree on (`ambiguous_reservation_is_burnt_after_a_rollback`, `half_written_reservation_is_burnt`); witness required (`witness_required.rs`) | [PAPER] sufficiency and impossibility (§12.1–12.2) | **Not met in full**: most positive runs INCOMPLETE; the Phase 4 merge rule has an [MC] result at small bounds only (`KeyStoreMerge.tla`; `KeyStoreRepair.tla` and `KeyStoreReconfig.tla` still model the earlier rule); a restore to an agreeing backup still ends in Equivocation (fail closed, pinned by `rollback_to_an_agreeing_backup_still_equivocates`) | A-MONO, A-INDEP, A-FSYNC, A-ONESTORE |
| **AP2** one-time signing safety | Same configurations extended with `C` and context: `KSS_ROT_INV` and `KSS_Adopt_Small` hold; the six above and `KSS_AMONO_Adopt_AP2` INCOMPLETE; `KSS_AMONO_Adopt` stops on its `AP1Bind` violation. **Teeth:** `KSS_Bug_FreshC`, `KSS_Bug_BindNoCheck`, `KSS_Bug_UpgradeNoCheck`, `KSS_Bug_GenEarly(_Adopt)`; canary `KSS_Can_Regenerated` | Condition 4: real-process SIGKILL at all 12 boundaries of `sign`, `frame-sign` and recovery signing gives byte-identical re-requests (`kill_boundaries.rs`). Condition 5: `key.json` v2 context and known answer, refusal of other contexts (`signing_context_is_recorded_and_checked`, `cli_refuses_an_unsupported_context`), seed tied to the tree (`foreign_seed_is_refused_before_signing`). Sabotage checks in `rust/README.md` | [PAPER] value uniqueness (§12.3), read by a cryptography reviewer in Phase 3 | **Not met in full**. The design closes conditions 1–5, with stated deviations: the context is in unauthenticated `key.json` (tampering only causes refusal), and an unsupported context refuses the key rather than burning bound leaves. Most [MC] positives are INCOMPLETE. Two Phase 5 findings reached one-time use through operator procedures: G2 (`--repair-missing-replica` after a rollback; fixed in Phase 8 by R2, `KSR_AMONO` and `KSR_AMONO_3` hold `AP2`, `KSR_Bug_RepairFromPrimary_AP2` violates it) and G3 (`--retire-replica` of a replica that still exists; fixed for reachable originals by R3a) | AP1's, A-DET, A-NOFAULT, A-PRF (security), A-HASH |
| **AP3** nonce confinement | `FSA_Safe_A`, `FSA_Safe_B` hold `AP3Verifier` (by construction of the admission rule). **Teeth:** `FSA_Bug_ReuseOld_NoRange` | `frame_window.rs`: `FrameParams::window` equals `W` wherever it returns a window, over the boundary set and 20,000 random inputs; 3 of 4 mutants caught (the fourth equivalent). `eels_window.py`: 100 of 100 cases agree with `W` on EELS | [SPEC] `n < 2^64 − 1` | **Not met in full**: the [TEST] criteria are met, but the two new Phase 3 [MC] controls (off-by-one window, wrapping subtraction) were not built, and `AP3Verifier` holds by construction of the admission rule. The signer refuses a partial last window (fail closed, costs at most `K − 1` leaves) | A-EVM, A-NONCE |
| **AP4** namespace isolation | `FSA_TwoChains_SharedStore` holds. **Teeth:** `FSA_Bug_TwoChains_SeparateStores` (`AP4Leaf`), `FSF_SharedStore_AP4Key` (`AP4Key`) | `one_purpose_per_key`, `copied_key_directory_is_refused` | — | **Not met in full**: `AP4Leaf` holds [MC]; `AP4Key` has no positive [MC] result (only its violating control) and rests on the Rust rule (`one_purpose_per_key`, [TEST]). The two-namespace `KeyStoreFrame` configuration and the control of one key served by both allocators were not built. A copied store is excluded by A-ONESTORE, which G3 shows an operator procedure can break (§7) | A-ONESTORE, A-KECCAK |
| **AP5** retired authority exclusion | `FSA_Safe_A`, `FSA_Safe_B` hold `AP5F1`; `FSF_Safe_A` holds `AP5` with history. **Teeth:** `FSA_Bug_RotKeepsOld`, `FSF_Bug_ReorgPastFinal`; in the base model `FS_Bug_RotKeepsOld` (a verifier that keeps accepting the retired tree) and `FS_Bug_LeakBeforeFinal` (the retired tree leaks before finality) violate `Authentic`. `FSA_LeakBeforeFinal_AP5` INCOMPLETE | Direct block validation, Nethermind and EELS agree at every head through a 2-block reorg that orphans a rotation (`nethermind_engine.py reorg`, `rust-signer`). Re-installing a retired tree refused ([TEST] only, `eels_rotation.py`) | F2 (Casper FFG) not modelled | **Met under F1** within the model's bounds (`MaxReorgs ≤ 1`), with one acceptance control (no re-installation of a retired tree) covered by [TEST] instead of [MC]. After protocol finality it rests on A-FFG: the execution client follows a consensus client that moves finality backwards (Phase 5) | A-REORG for F1, A-FFG for F2, C3 |
| **AP6** recoverable authority | `FS_Live_Rot` / `FSA_Live_Rot3` hold `Progress`. **Teeth:** `FS_Live_NoRot`; `FSA_Live_NoMoreTrees` marks the model's bound | `eels_rotation.py` 45/45; `nethermind_run.py rotation` and `nethermind_engine.py rotation` agree with EELS; `exhaustion` on EELS and Nethermind; `eels_phase8_g5.py` 17/17 (G5 fixed: 32 lost races cost one recovery leaf) | Phase 6: 0.4 Mgas per rotation, one storage slot per rotation | **Not met in full**: G1, G4 and G5 are fixed in Phase 8 (G5 by option 3: the recovery path verifies `Drec`, so a lost race or a re-bid costs no recovery leaf [TEST EELS, Nethermind; MC `RecoveryDrec.tla` at small bounds]). Open: G5-R (a failing rotation replayable under `Drec`) is fixed: the recovery VERIFY refuses a rotation whose `rotate` would fail [TEST `eels_phase8_g5_replay.py`, `eels_phase8_g5r.py`], under assumption A-GAS (the gas schedule). G2 was fixed in Phase 8 at a liveness cost: a recovery store whose only witness loses its state file is refused for good (`NoSurvivingWitness`), so recovery keys need two or more witnesses | A-FAIR, A-REC, a fee payer |
| **AP7** bounded authorisation | `FSA_Safe_A`, `FSA_Safe_B` hold `Authentic`. **Teeth:** `FS_Bug_B_NoCap`, `FS_Bug_B_NoFrames`, `FS_Bug_LeakBeforeFinal`. Proof frames (strategy B v3): `FS_Safe_B_PL_Small` holds `Authentic` with the proof limit out of `D` (small bounds, no reorgs); teeth `FS_Bug_B_SenderLimitOut`, `FS_Bug_B_NoCap_PL` (`9f46d05`) | Strategy B: 18 Rust field changes each change `D`; 10 EELS field changes rejected, each with a re-signed control that is included. Proof frames (v3, `3506d51`, `a17e78f`): 18 self-test field changes each change `D`; 9 EELS post-signing changes rejected, each with an included control; a second contract verifier refused; 24/24 geth cases [TEST]. Strategy A: per-field mutation not enumerated | — | **Not met in full**: strategy A mutation evidence missing (deferred Workstream E); S1 (an extra empty-`msg` ARBITRARY entry, rewritable by anyone) is fixed in Phase 8: every frame account refuses it [TEST `eels_phase8_s1.py`; Nethermind regression suites agree]. S1b (on B and RB, an explicit-`msg` ARBITRARY entry, whose bytes `D` leaves out) is fixed too: B and RB refuse every ARBITRARY entry after entry 0 [TEST] | A-KECCAK, C4, A-NONCE (strategy B) |
| **AP8** verification purity | — | `nethermind_engine.py verify-effects`: `SSTORE`, `TSTORE`, `LOG0`, value `CALL`, `CREATE`, `CREATE2`, `SELFDESTRUCT` in `VERIFY` make the block invalid on Nethermind and EELS; controls valid | [SPEC] EIP-8141; [INSP] no PQAA `VERIFY` path writes state | **Met** for EELS and the one client run (Nethermind) | A-EVM |

**EIP-8141 revisions after `dc5d5fa6` (update, 2026-12-08).** Every [SPEC] entry in this table cites
EIP-8141 at `dc5d5fa6`. Every frame [TEST] ran on EELS `52ca492` and Nethermind `master-71667a0`, which implement
that revision. EIP-8141 master is now `d44d2fd4`, after three merges:
- `7188434f`: proof frames replace the signature list;
- `6eb8de50`: removes `PROOF_COMMIT_FLAG`;
- `d44d2fd4`: reserves `nonce_keys`.

As of 2026-12-09 master is `8f987970`: `1f9cc159` specifies leanSPHINCS by its leanVM crate, and #12867
(verifier-defined claims) was merged, then reverted pending review. Neither touches a row here.
As of 2026-12-13 master is `2a8d5a46`: `4ac9c0fd` (frame-byte floor) and `2a8d5a46` (leanSPHINCS at
21,200 gas with a 5,682-byte proof) touch no row either.
As of 2026-12-19 master is `d2bd6d42`: a 40-byte SHAKE256 signature hash, a new claim format, no signature hash in
`TXPARAM`, and an intrinsic cost of 9,000 ([research-baseline.md](research-baseline.md) §7). No status in this table changes, because
its evidence stays at `dc5d5fa6`. The evidence on the new rules is in the Phase 9 rows below.
As of 2026-12-21 master is `9d3f9505`. leanSPHINCS now follows ethereum/lean-sphincs `27c690a` (#12932): a 40-byte public key, a message of exactly 40 bytes (the wide signature hash, unpadded), a 6,772-byte signature and 23,500 gas, against 36 bytes, 32 bytes, 5,646 bytes and 21,200 gas before; master also adds keyed accounts and limits public propagation
to self-paying senders ([research-baseline.md](research-baseline.md) §7). No row's evidence is at this revision, so no
status changes.
Later on 2026-12-21 EIP-8141 is at `19ca3abf`: #13001 lifts the `SELFDESTRUCT` ban of #12946. AP8's `SELFDESTRUCT`
case runs in `VERIFY`, a static context, where `SELFDESTRUCT` halts with or without the ban, so its expected result
is unchanged (not re-run). Lifting the ban reopens a nonce replay for senders created in their own transaction, which
A-NONCE now also has to exclude; no frame account here is created that way ([threat-model.md](threat-model.md) T16).
No status changes.
As of 2026-12-24 EIP-8141 is at `ab15ef23`: a list of possible later changes (#12984), and a mempool rule for senders that deploy
themselves (#13028). Neither changes what is valid in a block, and no row rests on either. No status changes.
As of 2026-12-30 EIP-8141 is at `b02c5f5f`. #13016 keeps `tx.sender` after `SELFDESTRUCT`, so A-NONCE no longer has to exclude senders
created in their own transaction. #12845 replaces the signature hash with an SSZ tree hash
([research-baseline.md](research-baseline.md) §7). No row's evidence is at this revision, so no status changes.

The frame accounts do not run on these revisions as written, and no evidence here was produced on them. No status
changes. One assumption is added, A-NONCE ([threat-model.md](threat-model.md) §3, T16): each nonce value is
consumed at most once per chain history. AP3 rests on it, and so does AP7 under strategy B. It holds while
`nonce_keys` must be empty, and fails under EIP-8250 keyed nonces unless the account refuses non-empty `nonce_keys`.
The refusal reads `TXPARAM(0x0D)`, which only EIP-8250 defines, so it cannot be built or tested before there is an
EIP-8250 target.

**Not established for any AP:** [PROOF]. Every [MC] result is bounded with idealised cryptography. Cross-client
evidence covers one execution client besides EELS (Nethermind `master-71667a0`); no second frame-transaction client
was available.

## 7. Open findings (Phase 5 review)

From [phase5-review-findings.md](phase5-review-findings.md). G1–G4 and S1 have committed reproductions that assert the
current behaviour (`rust/tests/phase5_open_findings.rs` g1–g4; `frame/eels_phase5_review.py` A1); fixing one must flip
its assertion. G5 had none until Phase 8, which added `frame/eels_phase8_g5.py` (EELS, also run on Nethermind by
`frame/nethermind_g5.py`); before that only the cost per lost race was tested (`eels_rotation.py`
`rotation_after_four_lost_races`).
None was fixed at the Phase 5 head. **Phase 8:** G2 (with its generalisation G2b to every key kind) is fixed by R2; its
reproductions are now regression tests, and its row stays below for the record. G3 is fixed where the originals are
reachable (R3a), and the independent review's F1/F2 (G2 through retire) are closed by the same rules. Stage 2 fixed
G1 (G1-a), G4 (G4-a), G5 (option 3), G5-R (option 1), S1 with S1b, and the independent review's R1 with R5–R7
(option A), R3 (option A), and R8 and R12; R9–R11 are documented, and R4 (EIP-7702 delegation) is out of scope. G3 is closed up to A-ONESTORE by option A and review finding R2 (option B).

| Finding | Severity | Property | Summary |
|---|---|---|---|
| G2 | high, **fixed in Phase 8 (R2)** | AP6, one-time use (AP2) | A rolled-back recovery store passes the "Missing state files" check, and a recovery leaf is signed for a second digest. G2b: the same for frame and ERC-1271 keys. Now refused (`NoSurvivingWitness`) [TEST, MC `KSR_*`]; the cost is that a lost only witness loses the key |
| G1 | medium, **fixed in Phase 8** | AP6 | Equivocation in a recovery store refused every operation for good; the recovery tree cannot be replaced, so recovery was lost. Now an opt-in open burns the equivocating leaves (sticky, state format v4) and the store signs again [TEST `g1_recovery_equivocation_repaired_by_burning_the_leaf`; MC `KeyStoreG1.tla`, PR #58]. Residual: a leaf signed for both digests before the repair stays exposed until the recovery floor passes it |
| G3 | medium, **fixed in Phase 8 (R2 + R3a + option A)** | one-time use (AP2); A-ONESTORE | `--retire-replica` accepts replicas that still exist; a copied key and witness become two live stores of one seed. Now a retire needs a surviving recorded witness and marks a retired replica that still exists (`ReplicaRetired`) [TEST]. A retire refuses a replica it cannot reach (`RetireUnreachable`, option A) [TEST `phase8_g3_unreachable.rs`, MC `SF_RuleA`], and a directory holding nothing of the key, such as an empty mount point (`RetireNoEvidence`, review finding R2) [TEST `phase8_r2_mount_point.rs`, MC `SFE_RuleB`]. Boundary (A-ONESTORE): a whole-host clone, or a surviving medium retired with `--retire-destroyed-replica` |
| G5 | medium, **fixed in Phase 8** | AP6 | An attacker could exhaust a recovery tree smaller than the operational tree's nonce count: each lost race and each fee re-bid cost one recovery leaf (reproduced: 32 lost races, H10 operational against H5 recovery). Fixed by option 3: the recovery path of R and RB verifies `Drec` (no nonce, no fees, slot 0; frame data `RECOVERY_TAG ‖ cap`), so the same signature lands at any later nonce or fee; 32 lost races now cost one leaf [TEST EELS and Nethermind, `eels_phase8_g5.py`, flipped; MC `RecoveryDrec.tla`]. Option 1 was skipped |
| G5-R | low, **fixed** in Phase 8 (option 1) | AP6 (liveness), fees | Under `Drec`, a rotation whose `rotate` frame fails (retired or malformed key, too little gas) is included without ending its epoch, so anyone can replay it at later nonces; each copy burns a nonce and up to gas × cap [TEST `eels_phase8_g5_replay.py`]. Needs an owner error; before option 3 the canonical hash bound the nonce (`phase5-review-findings.md` G5-R) Fixed: the recovery VERIFY refuses a rotation whose `rotate` would fail [TEST `eels_phase8_g5r.py` 38/38, reproduction flipped; MC `RecoveryReplay.tla`]; residual A-GAS |
| S1 | low, **fixed in Phase 8** | AP7 | Extra empty-`msg` ARBITRARY entries were not committed and could be rewritten by anyone. All four frame accounts now refuse them (+59 gas per VERIFY) [TEST]. S1b, the same for an explicit-`msg` entry under strategy B and RB (whose `D` commits its length only), is fixed too: B and RB refuse every ARBITRARY entry after entry 0 [TEST] |
| G4 | low, **fixed in Phase 8** | AP6 (liveness) | A rotation that landed at another nonce left the new key's `n0` wrong. Now a rotation key binds `n0` at its first signature (state format v5; since R3 from the `Rotated` log, `frame-sign --rotated-log`, not `--n0`), and a mismatch is refused before any leaf is used [TEST `g4_rotation_key_binds_n0_at_its_first_signature`; MC `RotationBind.tla`, PR #58]. Residual: binding before the rotation is final, then a reorg |
| R1 (+R5–R7) | medium, **fixed in Phase 8** | AP6 (liveness) | The signer spent leaves on transactions the account always rejects: rotations failing the recovery VERIFY's G5-R or approval checks, a malformed `--retiring-key`, `--n0` on recovery, and rotation-shaped transactions under an operational key. Now refused before any leaf is used [TEST `phase8_r1_signer_gap.rs`, 29 rotations run on EELS against R and RB]. Residual: what the signer cannot see (retired trees, a well-formed wrong retiring key, sponsor and account balances, R4) |
| R3 | medium, **fixed in Phase 8** | AP6 (liveness) | A wrong first `--n0` bound a rotation key for good. Now `--n0` never binds; the key's `n0` comes from the `Rotated` log (or receipt) that names its word and root, from the transaction's sender [TEST `phase8_r3_wrong_n0.rs`, EELS `frame/phase8_r3_wrong_n0.py`; MC `RotationBindFrom.tla`]. Residual: a fabricated or reorganised-out log |
| R4 | low, **out of scope** | AP6 (liveness), fees | Under EIP-7702 delegation `rotate` needs 58,026 gas while the recovery VERIFY accepts 58,000, so G5-R would reopen. Delegated deployment is out of scope (decided 2026-12-07): the frame accounts are deployed as contracts only, now part of A-GAS (`threat-model.md` §3) |
| R8–R12 | low/info, info | none (R8: evidence; R11: liveness, fails closed) | After a G1 burn a later digest for a burnt leaf was not named (R8, fixed); `Drec`'s resolved targets let a relayer re-encode a target (R9); a refusal message overstated (R10, corrected); two `n0` values refuse the store for good (R11); the recovery output omitted what it authorises (R12, fixed). Documented in `docs/phase8-r8-r12-notes.md` [INSP]; R8 and R12 fixed (`BurntLeafBound`; the recovery output names what it authorises) [TEST `phase8_r8_r12.rs`] |
| R13, R18 | medium, low; **fixed in Phase 8** | one-time use (AP2); A-ONESTORE | A retire could mark a directory other than the replica's (a stale copy beneath a mount point, or an unmount between the check and the write), so a copied store and the original each signed one leaf. Now the directory must have the inode recorded when the store first wrote it, and it is checked and marked through one handle [TEST `phase8_r13_r18.rs`]. Residuals: `phase8-r13-r18-design.md` §7 |
| R14, R16, R17 | low, **fixed in Phase 8** | AP6 (liveness) | A `Rotated` log from a block later reorganised out bound a wrong `n0` for good (R14: now needs the canonical block at its height and a finalized number); the recovery signer spent a leaf on rotations the protocol rejects before execution (R16: now refused); rotation data was built for a key the account can never use (R17: now refused) [TEST `phase8_r14_r17.rs`; EELS `frame/phase8_r1_cases.py`, `frame/phase8_r16_cases.py`]. Residual: the signer trusts the block and number it is given |
| R15 | medium, **fixed in Phase 8** | none (R8's evidence) | The burnt-leaf warning was lost when the command failed after the open. Now the digest is recorded on every replica before the rewrite, and `status` lists it [TEST `phase8_r14_r17.rs`] |
| R20 | low, **fixed in Phase 8** | AP6 (liveness) | The recovery signer did not check frame 0's execution gas, so a rotation that can never land spent a leaf. Now it computes the gas that signature's VERIFY uses, before the leaf is bound, and refuses less [TEST `phase8_r20.rs`; EELS `frame/phase8_r20_cases.py`, exact on 45 runs and at the boundary]. Rests on A-GAS |
| R19 | info; **closed, refusal kept** | AP6 | The signer refuses rotations with a VERIFY frame that approves nothing, so a rotation cannot carry an expiry. The accounts accept one only without a sponsor, and only where the public mempool does not [TEST `frame/phase8_r19_cases.py`; SPEC for the mempool] |

## 8. Cost and capacity (Phase 6)

Measured at `3b34ada`, the Phase 6 head (no signer, contract or model change from there to H), on one machine;
detail and raw output in [phase6-measurements.md](phase6-measurements.md). They bound practical use, not safety.
Measurements are [TEST]; figures derived from them are [INSP], as marked.

- **Per signature:** Phase 4's checks add 0.2–0.4 ms at W1–W4 and 1.8 ms at W8. Each replica adds about 8 ms of durable writes on the measured machine; the required witness doubles latency.
- **History:** the state file keeps every binding and is rewritten in full on every signature. Signing cost grows linearly with signatures made: an H20 key with a full K = 1 history takes about 0.9 s per signature [TEST]. Derived [INSP]: about 0.24 s at the end of a K = 4 account key; total writes grow quadratically, about 20 TB per replica over an H20 K = 1 key's life; H25 is impractical with this state format.
- **Losses:** a crash costs at most one leaf, and none if the request is retried; out-of-order signing of one account's nonces refuses about 80% of 16 concurrent requests and burns K leaves per refused nonce.
- **On chain:** a rotation costs about 0.4 Mgas after the first (about 0.59 Mgas) and adds one storage slot that is never freed [TEST, EELS]; at most 2^h_R rotations [INSP].

## 8a. Phase 9: proof replacement and transaction identity

Branch `research/phase9-proof-replacement`, EIP-8141 master `d2bd6d42`. Report:
[phase9-report.md](phase9-report.md).

| Claim | Label | Evidence | Limits |
|---|---|---|---|
| The key store's rule (keyed by `D`, durable before release, never released) keeps one-time use under RLP-M, RLP-74, strategies A and B, with fee replacement, proof replacement, a reorg and guarded restore | [MC] | `tla/ProofReplacement.tla`, `PR_Safe_*` (4 + 2 configurations hold; negative controls `PR_Bug_*` violated) | 2 agents, 2 nonces, `K = 2`; the 3-nonce `_Large` runs are INCOMPLETE (30-minute budget, no violation in 54 M / 58 M states) |
| Deciding consumption from transaction-ID lookups loses one-time use under every identifier | [MC] | `PR_Rpc_A_M`, `PR_Rpc_A_74`, `PR_Rpc_B_74` | bounded |
| RLP-M IDs support proof inference but not payload inference; RLP-74 the reverse | [MC] [TEST] | `PR_Infer_*`; Nethermind R2 shows a miss with a consumed nonce (different payload) | the same-payload miss is [MC] only |
| Identities of all four profiles computed independently match upstream vectors | [TEST] | `frame/txid.py`, 198/198 fields | SSZ-45B has no vectors |
| Proof-only changes keep the signature hash, `D` and `D_B`; payload changes change all | [TEST] | 24-case matrix, 23 as expected (case 17's expectation was wrong) | EELS 4209 + #12958 patch |
| Designs A and D work under #12958 with a zero `msg`; TXPARAM accounts are refused | [TEST] | EELS 4209+12958: controls 8/8, extra negatives 24/24, DH6 17/17; Nethermind #17051: 36/36 | EELS and Nethermind PRs are open and unmerged |
| Second client agrees with EELS on gas and identity | [TEST] | Nethermind #17051 @ `a24e8a9956`: gas 8/8 frame by frame, tx hashes 14/14 | intrinsic 12,000 on both; Geth blocked (pre-#12931) |
| Master's intrinsic 9,000 moves every transaction by −3,000 and nothing else | [TEST] | 720/720 rows | EELS with a one-line patch |
| Admission at `MAX_VERIFY_GAS = 100,000` needs counting before signing | [ARITH] on [TEST] | `phase9_verify_budget.py`, `phase9_limit_search.py` | 100k not tested on a node (Nethermind floor is 300k) |
| Random-`C` re-signing of the same `D` is OTS reuse | [TEST] | stage 4 case 2c | no forgery demonstrated |
| LMS strong unforgeability against parties without the key | [ASSUMED] | — | no reduction written |

## 9. Outstanding (not done, or not approved)

- **INCOMPLETE TLC runs:** the AP1/AP2 positive `KSS_*` configurations, `KSF_AMONO` (121M states) and `FSA_LeakBeforeFinal_AP5` reached the 30-minute budget. Complete runs need approval (mandate §2.5).
- **Model–implementation gaps:** `KeyStore.tla`'s post-Equivocation `Repair` differs from Rust (which refuses), and `KeyStoreSig.tla` models the pre-Phase-4 merge rule. `KeyStoreMerge.tla` models both as Rust has them (`tla/README.md` §14), but `KeyStoreRepair.tla` and `KeyStoreReconfig.tla` still keep a disputed reservation; writing witnesses before the primary is modelled with one witness at small bounds (`KeyStoreWF.tla`, `tla/README.md` §15) and not implemented.
- **Phase 5 open findings** (§7).
- **Missing [MC] controls:** AP3's two new controls; AP4's two-namespace `KeyStoreFrame` configuration and cross-allocator control (§6).
- **Earlier documents with the old labels:** `docs/paper.md` still uses "[PROOF]" for paper proofs and "[ASSUMPTION]"; read them as [PAPER] and [ASSUMED]. The paper draft is not approved for Phase 7.
- **Second execution client:** none available at the time of Phase 5. Phase 9 used Nethermind PR #17051 (open) for the claim accounts (§8a); Geth's frame branch predates the claim format.
- **Later EIP-8141 revisions:** the frame accounts are not rebuilt on proof frames. The refusal of non-empty
  `nonce_keys` that A-NONCE needs under EIP-8250 is not built, and cannot be before an EIP-8250 target exists:
  on EIP-8141 alone, `TXPARAM(0x0D)` halts (§6; [threat-model.md](threat-model.md) T16).
- **Phase 7 drafts not approved:** standards impact assessment, draft EIP-8141 Security Considerations text, paper draft.
- **Workstream B** (renewable post-quantum authority: `docs/authority-continuity.md`, `docs/renewable-recovery-analysis.md`) and deferred Workstreams E–G were not approved, and their documents do not exist.
