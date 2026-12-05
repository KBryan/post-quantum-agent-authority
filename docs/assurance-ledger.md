# Assurance Ledger

Each security property is listed with **all** the evidence for it, kept in four separate classes.
Never read a stronger class into a weaker one.

- **[PROOF]**: a paper proof over the contract's transition system ([proofs.md](proofs.md)). Rigorous but not machine-checked.
- **[MC]**: TLC model checking with small, fixed constants and idealised cryptography (`tla/`). "Holds" means no counterexample exists within the bounds.
- **[TEST]**: executed tests: Foundry unit, fuzz and stateful-invariant tests (`contracts/test`), and Rust unit, property and crash-injection tests (`rust/tests`).
- **[ASSUMPTION]**: unverified ([threat-model.md §3](threat-model.md)).

Every counterexample the models are expected to find ("teeth") is listed next to the property it supports.

## 1. Mandatory properties

| Property (spec §8) | [PROOF] | [MC] | [TEST] | Rests on [ASSUMPTION] |
|---|---|---|---|---|
| **P1 single-use key safety (signer)** | — | `KS_AMONO` holds: 23.4M states. `KS_AMONO_L` (more crashes, restores, backups) holds: 65.1M. `KS_AMONO_noWB` holds: 24.3M. With `Invalidate`, `KS_INV` holds (21.3M), and `KS_INV_ANY` (targets the store has not issued) still holds P1 (24.1M). With the exhaustion reserve (`R = 1`), `KS_ROT` (13.7M) and `KS_ROT_INV` (11.9M) hold, with `TailForRotate` and `TailOnChain`. **Teeth:** `KS_ALL` (all-replica rollback, 22-step trace), `KS_PARTIAL` (sequential restores of both replicas), `KS_RACE` (unserialised writes); for the reserve, `KS_ROT_NOTAIL` (ordinary ops ignore it) and `KS_ROT_INV_TAIL` (the master invalidates it) | Rust: crash injection at 168 fault points × 6 power-loss models (1,008 runs) plus 4,704 double-crash runs; 4/4 mutants caught. Keygen into new directories crashed at all 34 of its fault points and after it returns (210 runs); a mutant that skips the parent-directory fsync is caught. Equivocation, primary-rollback and all-replica-rollback tests. A replica without a state file is refused until an explicit repair (`wiped_witness_is_refused_until_repaired`, `missing_primary_state_is_refused_until_repaired`, `rolled_back_primary_with_wiped_witness_is_refused`, `new_witness_needs_the_repair_option_once`, `adding_a_witness_does_not_repair_a_wiped_one`, `cli_refuses_missing_replica_without_the_flag`); a rolled-back witness is detected (`rollback_of_witness_is_detected`). Concurrency with 8 threads, 6 handles and 12 processes | A-MONO, A-RNG |
| **P2 on-chain single use / atomic consumption of leaves** | P2 + corollary | `MC_Safety` holds (11.2M), `MC_Safety3`, `MC_Deleg`. **Teeth:** `MC_Bug_View1271_P2`, `MC_Bug_ConsumeOnSuccess_P2` | `test_replay_rejected`, `test_leaked_leaf_accepts_at_most_one`, `test_nonce_must_equal_leaf`. Invariants `no_replay` and `no_leaf_reuse` over 8,192 calls; mutant "no bitmap write" caught | A-HASH (forgery needs two signatures on one leaf) |
| **P3 replay resistance** | P3 | `MC_Safety` holds (two accounts × two chain IDs, abstracted). **Teeth:** `MC_Bug_NoDomain_P3`, `MC_Bug_ConsumeOnSuccess_P3` | `test_cross_account_replay_rejected`, `test_cross_chain_replay_rejected`, `invariant_no_replay` | A-KECCAK, A-HASH |
| **P4 bounded execution** | P4 | `MC_Safety`, `MC_Deleg` (depth 3) hold. **Teeth:** `MC_Bug_NoAncestorCheck_P4`, `…_Deleg_P4` | `test_value_bounds`, `test_use_bounds`, `test_monotonic_budget`, `test_failed_call_refunds_budget`. Invariants `bounded`, `budget_accounting` (exact ghost model) and `balance_conservation`; mutant "no budget debit" caught | — |
| **P5 revocation correctness** | P5 | `MC_Safety`, `MC_Deleg` hold. **Teeth:** `MC_Bug_NoAncestorCheck_P5`. `MC_P5Literal` shows the original wording was too strong (spec fixed, S5) | `test_revoke_parent_kills_child`, `test_typed_approval_and_1271`, `test_parent_replaces_child_approval_and_takes_it_over` (a replaced approval follows the replacing grant), `test_revoked_agent_cannot_accept` (ERC-8001), `test_revoked_agent_cannot_attest` (ERC-8107, mainnet fork). `invariant_revocation`; mutant "no revoked check" caught | A-REORG (a revocation can be reorged out) |
| **P6 delegation monotonicity** | P6 | `MC_Safety`, `MC_Deleg` hold. **Teeth:** `MC_Bug_NoAncestorCheck_P6`, `…_Deleg_P6`; `MC_Can_WideChild` confirms wider child grants really are created | `test_monotonic_scope`, `test_monotonic_budget`, `test_subdelegation_requires_delegate_item`, `test_depth_limit`; a transfer item and a call item never stand in for each other (`test_transfer_item_does_not_cover_zero_selector_calldata`, `test_zero_selector_call_item_does_not_cover_transfer`); mutant "check level 0 only" caught | A-KECCAK (Merkle) |
| **P7 signature downgrade resistance** | P7 | `MC_Down_P7` holds (112.8k), with downgrade attempts. **Teeth:** `MC_Bug_NoAlgCommit_P7` | RFC 8554 type-mismatch and length rejection; bit-flip fuzz on signature, key and message (512 runs per suite); 27 Rust negative vectors rejected by Solidity | A-KECCAK |
| **P8 atomic authority consumption** | P8 | `MC_Safety` holds. `MC_Inv` (43.0M states) holds with `Invalidate`, together with `Withdrawn` (a leaf burnt by `Invalidate` is never used afterwards) and P2–P7. **Teeth:** `MC_Bug_View1271_P8`, `MC_Bug_ConsumeOnSuccess_P8`, `MC_Bug_InvalidateAnyKey_P8` (`Invalidate` burns another key's leaves); `MC_Can_Invalidated`, `MC_Can_WithdrawnBlocked` and `MC_Can_InvalidateLostRace` confirm an `Invalidate` lands, withdraws a released op, and can lose the race | `test_inner_failure_consumes_leaf_not_value`, `test_relayer_cannot_burn_leaf_with_low_gas`, `testFuzz_tampered_auth_rejected` (nothing consumed on revert). `GasGriefTest`: `test_relayer_burns_leaf_with_large_calldata`; `test_tightest_gas_forwards_full_callGas_*` (large calldata, value to a cold target, value with large calldata, EIP-7702 delegated EOA) and `testFuzz_tightest_gas_forwards_full_callGas` (the target receives all of `callGas` at the lowest accepted gas limit); `test_honest_inner_failure_with_ample_gas_consumes_leaf_and_refunds_value`, `test_target_exhausting_callGas_with_ample_gas_consumes_leaf`, `test_target_exhausting_callGas_at_tightest_gas` (honest failures are still consumed); `test_return_bomb_reverts_whole_execute_and_consumes_nothing` (a return bomb reverts the whole transaction and consumes nothing). The `Invalidate` exception: `InvalidateTest` (`test_master_cancels_pending_execute`, `test_delegate_cancels_own_pending_execute_and_consumes_no_use`, `test_only_the_signing_keys_leaves_are_burnt`, `test_already_used_leaf_is_skipped`, `test_target_list_is_signed`, `test_empty_list_is_refused_and_consumes_nothing`); a mutant that skips the burn fails 10 of its 11 tests | EVM atomicity (A-EVM) |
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
- `KeyStore.tla` has a fixed replica set, so the refusal of a recorded but unconfigured replica (`ReplicaDropped`, spec §7.3) is [TEST] only: `witness_dropped_from_key_json_is_refused` (a dropped witness next to a rolled-back primary), `added_witness_stays_required_until_retired`, `a_deleted_witness_can_be_retired`, `retire_must_name_a_recorded_unconfigured_replica`, `copied_key_directory_is_refused`, `v1_state_files_are_upgraded`, `cli_retires_a_dropped_replica`; a mutant without the check fails five of them. In the model's terms, configuring fewer replicas hides the one A-MONO keeps, and the refusal makes the store stop instead.
- `KeyStore.tla` has no replica without a state file, so the key store's refusal of a missing state file (`ReplicaStateMissing`, spec §7.3) is [TEST] only. In the model's terms a wiped replica is a restore of that replica to nothing, which A-MONO already rules out; the refusal makes the store stop instead of continuing when that happens next to a rolled-back primary.
- `Invalidate` is [MC] only at small bounds: target lists of at most two leaves, one account, and the targets as a set (`MC_Inv`, `MC_Live_Inv_P9R`). The EIP-712 encoding of the signed target list (`uint256[]`), the empty-list refusal and the `LeafInvalidated` events are [TEST] only (`InvalidateTest`, the EIP-712 vectors and `RustXCheck`).
- Gas is a boolean in the TLA+ model (`gasOk` in `Account.tla`): a submitted `Execute` either forwards all of `callGas` or reverts. EVM gas accounting (memory expansion when `data` is copied for the call, the call's own charge, the 63/64 rule) is not modelled, so [MC] for P8 and P9 takes the contract's gas checks to be exact. That is how a gap in `execute` escaped [MC]: with large `data`, the copy cost more than the pre-check's fixed margin, so the inner call could get less than `callGas` while the leaf was consumed. It was found in review and is fixed by a check immediately before the call. The fix is covered by [TEST] only (`GasGriefTest`), not [MC].
