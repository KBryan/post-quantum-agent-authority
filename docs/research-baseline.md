# Research baseline (Phase 1)

This document is the Phase 1 deliverable of [`PQAA-Research-Mandate-v2.5-Final.md`](PQAA-Research-Mandate-v2.5-Final.md) (§11). It records:

- what exists at the baseline commit;
- what was run and what each run showed;
- how the mandate's properties `AP1`–`AP8` relate to the repository's `P1`–`P9`;
- where the gaps are.

It changes no code, model or ledger entry.

Evidence labels follow mandate §13: SPEC, MC, TEST, INSP, ASSUMED, PAPER, PROOF. Labels in [`assurance-ledger.md`](assurance-ledger.md) are read through the §13 mapping: `[PROOF]` → PAPER and `[ASSUMPTION]` → ASSUMED. `[MC]` and `[TEST]` keep their names. No claim in this repository is PROOF.

## 1. Commits, environment, budgets

| | |
|---|---|
| Baseline B | `314953d291437a274cfb4a404e12003c654550a0` (merge of #21; parents `5a9d809`, `02821e2`) |
| Phase 0b merge | `bde372e6ce9ba316a8aa1c55c0d0e66d01905da6` (#22). Only the Rust suite and `KS_SINGLE` were run here, as §11 requires |
| Head H / model M | N/A (Phase 1 changes nothing) |
| Not in B | `feat/the-final-stage` commits after `73464dc` (`cd8e05a`, `0629bab`, `18653ea`). Merged into `main` after B, with the owner's approval on 2026-12-06; this inventory does not cover them |
| Hardware | Apple M5 Pro, 15 cores, 24 GB, macOS 26.6.2 (aarch64) |
| Tools | OpenJDK 17.0.21.1; `tla2tools.jar` 2026.12.03.193208, as `tla/README.md` states; rustc/cargo 1.98.0; forge 1.8.5; Docker 29.8.2; EELS `eips/bogota/eip-8141` @ `52ca4927`; Nethermind `master-71667a0` |
| Raw output | [`results/2026-12-05-314953d/`](../results/2026-12-05-314953d/README.md), with the command for every run |

Every run took place in a disposable worktree at the commit under test. The reference directories (`tla/results/`, `frame/results/`, `bench/`) in the main tree were not written.

**Budget use:**

| Budget | Cap | Used |
|---|---|---|
| TLC | 8 h | 2 h 6 min (4 runs at a time, the most §2.5 allows on 24 GB) |
| EELS | 60 min | under 1 min |
| Nethermind | 90 min | about 4 min, plus one 6-second rerun (§3.6) |
| All of Phase 1 | 12 h | well under the cap |

No budget was exceeded.

## 2. Classification summary

| Area | Items | PASS | EXPECTED VIOLATION | FAIL | INCOMPLETE | NOT RUN |
|---|---|---|---|---|---|---|
| TLC at B | 86 configurations | 23 | 61 | 0 | 2 | 0 |
| TLC at `bde372e` | `KS_SINGLE` | — | 1 | 0 | 0 | 0 |
| Rust fmt, clippy, `cargo test --release` | B and `bde372e` | 2 | — | 0 | 0 | 0 |
| Foundry | `forge fmt --check`, `forge test`, FFI, mainnet fork | 1 | — | 2 | 0 | 1 |
| `scripts/tests/*.sh` | 1 | 1 | — | 0 | 0 | 0 |
| EELS harness | 9 steps | 9 | — | 0 | 0 | 0 |
| Nethermind harness | 7 steps | 6 | — | 1 (first run) | 0 | 0 |

No item was `NO DOCUMENTED EXPECTATION`: all 86 configurations at B have a recorded result in `tla/results/`.

## 3. Inventory and results

### 3.1 TLC at B

Each configuration was run with `tla/run.sh <Module> <Config>`, under a wall-clock wrapper set to its §2.5 budget. Two groups ran in order:

1. expected violations, 10 minutes each;
2. configurations expected to hold, shortest recorded time first, each with a budget of `max(10 min, 2t)` capped at 90 minutes.

`KSF_AMONO` had a 30-minute budget.

Every recorded result was reproduced:

- Each of the 23 configurations expected to hold, holds again, with exactly the recorded number of distinct states.
- Each of the 61 expected violations violates the recorded property.
- For violations, the state count at the first counterexample differs a little from the record. TLC stops at the first error, and with 2 workers the point at which it stops depends on scheduling. `assurance-ledger.md` §4 records the same effect. Every violation trace is between 2 and 25 states long.

Two runs stopped at their budget:

- **`MC_Inv`** (ledger P8, `Invalidate`) is recorded as holding with 42,987,902 states in 6,816 s. That is over the 90-minute cap, so §2.5 makes it INCOMPLETE here. It reached 35,185,585 distinct states (82 %) and BFS level 13, where the complete search reaches level 14.

  `Account.tla`, `MCAccount.tla` and `MC_Inv.cfg` are byte-identical at `5a9d809` and at B. Under the §2.0 carry-over rule, the recorded result therefore remains MC evidence at B. It was not reproduced within the Phase 1 budget.
- **`KSF_AMONO`** is recorded as INCOMPLETE. It stopped at 30 minutes with 122,490,630 distinct states at level 19, which matches the record (§2.5: "counts as reproduced"). A complete run needs separate approval.

Full table (wall time includes JVM start; distinct states are "recorded at B / observed"):

| Configuration | Module | Recorded | Budget | Observed | Distinct states (recorded / B) | Depth | Wall | Class |
|---|---|---|---|---|---|---|---|---|
| `FS_Bug_B_NoCap` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 16 / 14 | 3 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_B_NoFrames` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 22 / 21 | 3 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_ChainDerived` | FrameSigner | violated: NoDoubleSign | 10 min | violated: NoDoubleSign | 95 / 82 | 4 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_TwoChains_SeparateStores` | FrameSigner | violated: NoDoubleSign | 10 min | violated: NoDoubleSign | 27 / 33 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_ConsumeOnSuccess_P3` | MCAccount | violated: P3 | 10 min | violated: P3 | 190 / 190 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_InvalidateAnyKey_P8` | MCAccount | violated: P8 | 10 min | violated: P8 | 21 / 21 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoAlgCommit_P7` | MCAccount | violated: P7 | 10 min | violated: P7 | 15 / 15 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoAncestorCheck_P4` | MCAccount | violated: P4 | 10 min | violated: P4 | 170 / 171 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoAncestorCheck_P5` | MCAccount | violated: P5 | 10 min | violated: P5 | 2,493 / 1,972 | 5 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_View1271_P2` | MCAccount | violated: P2 | 10 min | violated: P2 | 633 / 611 | 5 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_View1271_P8` | MCAccount | violated: P8 | 10 min | violated: P8 | 14 / 14 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_CompromisedUsed` | MCAccount | violated: Can_CompromisedUsed | 10 min | violated: Can_CompromisedUsed | 15 / 15 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Depth3Used` | MCAccount | violated: Can_Depth3Used | 10 min | violated: Can_Depth3Used | 417 / 453 | 5 | 5 s | EXPECTED VIOLATION |
| `MC_Can_ForgedAccepted` | MCAccount | violated: Can_ForgedAccepted | 10 min | violated: Can_ForgedAccepted | 647 / 423 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Can_InnerFailed` | MCAccount | violated: Can_InnerFailed | 10 min | violated: Can_InnerFailed | 19 / 19 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_InvalidateLostRace` | MCAccount | violated: Can_InvalidateLostRace | 10 min | violated: Can_InvalidateLostRace | 267 / 268 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Invalidated` | MCAccount | violated: Can_Invalidated | 10 min | violated: Can_Invalidated | 21 / 21 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Reorged` | MCAccount | violated: Can_Reorged | 10 min | violated: Can_Reorged | 159 / 159 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Revoked` | MCAccount | violated: Can_Revoked | 10 min | violated: Can_Revoked | 38 / 64 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Can_WideChild` | MCAccount | violated: Can_WideChild | 10 min | violated: Can_WideChild | 15 / 15 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_WithdrawnBlocked` | MCAccount | violated: Can_WithdrawnBlocked | 10 min | violated: Can_WithdrawnBlocked | 213 / 157 | 4 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_LeakBeforeFinal` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 2,532 / 2,020 | 6 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_ReleaseFirst` | FrameSigner | violated: NoDoubleSign | 10 min | violated: NoDoubleSign | 118 / 118 | 4 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_Restore` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 505 / 453 | 5 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_ReuseOld_NoRange` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 326 / 303 | 5 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_UnconsumeOnReorg` | FrameSigner | violated: NoDoubleSign | 10 min | violated: NoDoubleSign | 276 / 251 | 5 | 5 s | EXPECTED VIOLATION |
| `FS_Bug_UnconsumeOnReorg_Mono` | FrameSigner | violated: ConsumedMonotone | 10 min | violated: ConsumedMonotone | 80 / 74 | 4 | 5 s | EXPECTED VIOLATION |
| `FS_Live_NoFeeFairness` | FrameSigner | violated: Progress | 10 min | violated: Progress | 34 / 34 | 8 | 5 s | EXPECTED VIOLATION |
| `FS_Live_NoRot` | FrameSigner | violated: Progress | 10 min | violated: Progress | 22 / 22 | 5 | 5 s | EXPECTED VIOLATION |
| `FS_ReuseOld_Range_Reorg` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 1,171 / 1,808 | 6 | 5 s | EXPECTED VIOLATION |
| `KSF_Bug_LowerNext` | KeyStoreFrame | violated: MonoNext | 10 min | violated: MonoNext | 51 / 42 | 4 | 5 s | EXPECTED VIOLATION |
| `KS_RACE_MONO` | KeyStore | violated: MonoNext | 10 min | violated: MonoNext | 213 / 231 | 7 | 5 s | EXPECTED VIOLATION |
| `KS_ROT_INV_TAIL` | KeyStore | violated: TailOnChain | 10 min | violated: TailOnChain | 97,247 / 97,432 | 15 | 5 s | EXPECTED VIOLATION |
| `KS_ROT_NOTAIL` | KeyStore | violated: TailForRotate | 10 min | violated: TailForRotate | 24,280 / 25,122 | 12 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_ConsumeOnSuccess_P2` | MCAccount | violated: P2 | 10 min | violated: P2 | 186 / 186 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_ConsumeOnSuccess_P8` | MCAccount | violated: P8 | 10 min | violated: P8 | 19 / 19 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoAncestorCheck_Deleg_P4` | MCAccount | violated: P4 | 10 min | violated: P4 | 4,050 / 4,168 | 6 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoAncestorCheck_Deleg_P6` | MCAccount | violated: P6 | 10 min | violated: P6 | 396 / 404 | 5 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoAncestorCheck_P6` | MCAccount | violated: P6 | 10 min | violated: P6 | 157 / 157 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Bug_NoDomain_P3` | MCAccount | violated: P3 | 10 min | violated: P3 | 123 / 123 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Approved` | MCAccount | violated: Can_Approved | 10 min | violated: Can_Approved | 46 / 33 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_ChildUsed` | MCAccount | violated: Can_ChildUsed | 10 min | violated: Can_ChildUsed | 163 / 163 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Can_OtherDomSigned` | MCAccount | violated: Can_OtherDomSigned | 10 min | violated: Can_OtherDomSigned | 10 / 10 | 3 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Replaced` | MCAccount | violated: Can_Replaced | 10 min | violated: Can_Replaced | 1,148 / 1,136 | 5 | 5 s | EXPECTED VIOLATION |
| `MC_Can_Rotated` | MCAccount | violated: Can_Rotated | 10 min | violated: Can_Rotated | 71 / 86 | 4 | 5 s | EXPECTED VIOLATION |
| `MC_Live_IMPL_P9R` | MCAccount | violated: P9R | 10 min | violated: P9R | 3,016 / 3,016 | 12 | 5 s | EXPECTED VIOLATION |
| `MC_Live_SPEC_P9R` | MCAccount | violated: P9R | 10 min | violated: P9R | 2,432 / 2,432 | 11 | 5 s | EXPECTED VIOLATION |
| `MC_P5Literal` | MCAccount | violated: P5Literal | 10 min | violated: P5Literal | 2,199 / 2,335 | 5 | 5 s | EXPECTED VIOLATION |
| `KS_INV_ANY_JUMP` | KeyStore | violated: NoSyncJump | 10 min | violated: NoSyncJump | 40,697 / 46,612 | 13 | 5 s | EXPECTED VIOLATION |
| `MC_Live_P9` | MCAccount | violated: P9 | 10 min | violated: P9 | 7,740 / 7,740 | 14 | 5 s | EXPECTED VIOLATION |
| `KS_Can_RotateInTail` | KeyStore | violated: Can_RotateInTail | 10 min | violated: Can_RotateInTail | 241,431 / 242,058 | 16 | 5 s | EXPECTED VIOLATION |
| `KS_RACE` | KeyStore | violated: P1 | 10 min | violated: P1 | 321,225 / 318,594 | 25 | 10 s | EXPECTED VIOLATION |
| `MC_Live2_NoGasCheck_Effect` | MCAccount | violated: P9Effect | 10 min | violated: P9Effect | 29,050 / 23,843 | 7 | 5 s | EXPECTED VIOLATION |
| `MC_Live_NoGasCheck_Effect` | MCAccount | violated: P9Effect | 10 min | violated: P9Effect | 12,852 / 12,852 | 14 | 5 s | EXPECTED VIOLATION |
| `MC_Live2_SPEC_P9R` | MCAccount | violated: P9R | 10 min | violated: P9R | 21,206 / 18,230 | 7 | 5 s | EXPECTED VIOLATION |
| `MC_Live_Bug_InvalidateAnyKey_P9R` | MCAccount | violated: P9R | 10 min | violated: P9R | 18,856 / 16,623 | 8 | 5 s | EXPECTED VIOLATION |
| `KS_ALL` | KeyStore | violated: P1 | 10 min | violated: P1 | 576,539 / 562,692 | 22 | 10 s | EXPECTED VIOLATION |
| `KSF_Bug_LowerNext_Reuse` | KeyStoreFrame | violated: HandedOnce | 10 min | violated: HandedOnce | 1,041,132 / 1,045,066 | 12 | 15 s | EXPECTED VIOLATION |
| `KS_PARTIAL` | KeyStore | violated: P1 | 10 min | violated: P1 | 984,078 / 1,008,403 | 23 | 15 s | EXPECTED VIOLATION |
| `FS_Bug_RotKeepsOld` | FrameSigner | violated: Authentic | 10 min | violated: Authentic | 86,836 / 122,981 | 10 | 10 s | EXPECTED VIOLATION |
| `KS_Can_Withdrawn` | KeyStore | violated: Can_Withdrawn | 10 min | violated: Can_Withdrawn | 1,680,548 / 1,680,023 | 20 | 20 s | EXPECTED VIOLATION |
| `FS_Live_K1_FeeFairness` | FrameSigner | holds | 10 min | holds | 34 / 34 | 8 | 5 s | PASS |
| `FS_Live_K2_NoFeeFairness` | FrameSigner | holds | 10 min | holds | 166 / 166 | 10 | 5 s | PASS |
| `FS_Live_Rot` | FrameSigner | holds | 10 min | holds | 166 / 166 | 10 | 5 s | PASS |
| `MC_Live_NoGasCheck` | MCAccount | holds | 10 min | holds | 12,852 / 12,852 | 14 | 5 s | PASS |
| `MC_Live_P9R` | MCAccount | holds | 10 min | holds | 7,740 / 7,740 | 14 | 5 s | PASS |
| `MC_Down_P7` | MCAccount | holds | 10 min | holds | 112,794 / 112,794 | 13 | 15 s | PASS |
| `MC_Live_Inv_P9R` | MCAccount | holds | 10 min | holds | 102,828 / 102,828 | 14 | 25 s | PASS |
| `KS_ROT_INV` | KeyStore | holds | 10 min | holds | 11,891,087 / 11,891,087 | 50 | 290 s | PASS |
| `MC_Deleg` | MCAccount | holds | 10 min | holds | 633,424 / 633,424 | 11 | 235 s | PASS |
| `KS_ROT` | KeyStore | holds | 10 min | holds | 13,674,339 / 13,674,339 | 49 | 305 s | PASS |
| `KS_INV` | KeyStore | holds | 10 min | holds | 21,346,365 / 21,346,365 | 50 | 400 s | PASS |
| `KS_AMONO_noWB` | KeyStore | holds | 10 min | holds | 24,317,608 / 24,317,608 | 46 | 345 s | PASS |
| `KS_AMONO` | KeyStore | holds | 10 min | holds | 23,388,373 / 23,388,373 | 49 | 315 s | PASS |
| `KS_INV_ANY` | KeyStore | holds | 10 min | holds | 24,076,536 / 24,076,536 | 50 | 335 s | PASS |
| `FS_ReuseOld_Range_NoReorg` | FrameSigner | holds | 11 min | holds | 1,778,798 / 1,778,798 | 14 | 60 s | PASS |
| `KSF_AMONO_Small` | KeyStoreFrame | holds | 14 min | holds | 34,576,345 / 34,576,345 | 43 | 621 s | PASS |
| `FS_TwoChains_SharedStore` | FrameSigner | holds | 14 min | holds | 2,832,898 / 2,832,898 | 15 | 225 s | PASS |
| `MC_Safety3` | MCAccount | holds | 17 min | holds | 2,733,920 / 2,733,920 | 13 | 490 s | PASS |
| `FS_Safe_A` | FrameSigner | holds | 27 min | holds | 8,978,458 / 8,978,458 | 20 | 600 s | PASS |
| `KS_AMONO_L` | KeyStore | holds | 29 min | holds | 65,075,690 / 65,075,690 | 55 | 1211 s | PASS |
| `MC_Live2_P9R` | MCAccount | holds | 61 min | holds | 5,356,623 / 5,356,623 | 19 | 2283 s | PASS |
| `MC_Safety` | MCAccount | holds | 72 min | holds | 11,235,344 / 11,235,344 | 14 | 2644 s | PASS |
| `FS_Safe_B` | FrameSigner | holds | 90 min | holds | 18,430,626 / 18,430,626 | 20 | 1787 s | PASS |
| `MC_Inv` | MCAccount | holds | 90 min | stopped at budget | 42,987,902 / 35,185,585 | level 13 reached (complete: 14) | 5415 s | INCOMPLETE |
| `KSF_AMONO` | KeyStoreFrame | incomplete | 30 min | stopped at budget | 136,588,266 / 122,490,630 | level 19 reached | 1807 s | INCOMPLETE |

### 3.2 TLC at `bde372e`

| Configuration | Expected | Observed | Distinct states | Trace | Class |
|---|---|---|---|---|---|
| `KS_SINGLE` (Phase 0b; `KS_ALL` with `Replicas = {"p"}`, `Witness = "p"`) | ledger `P1` violated | `P1` violated | 53,772 | 18 states | EXPECTED VIOLATION |

A store whose witness is itself is the single-replica configuration that Phase 0b made opt-in. It violates single-use key safety in the model [MC]. In `KS_ALL` this takes two replicas and an all-replica rollback.

### 3.3 Rust

`cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release` (root `README.md`) exits 0 at both commits. All tests pass at both commits [TEST]:

- **At B:** 84 tests, 40 s wall time.
  - `lib` (unit tests): 19
  - `differential`: 3
  - `frame_keystore`: 11
  - `frame_rotation`: 6
  - `frame_sighash`: 2
  - `frame_strategy_b`: 4
  - `keystore`: 24
  - `keystore_crash`: 4
  - `proptest_lms`: 1
  - `rfc8554`: 6
  - `vectors_cli`: 4
- **At `bde372e`:** 92 tests, adding the 8 in `witness_required`.

### 3.4 Foundry, scripts

| Item | Result | Class |
|---|---|---|
| `forge fmt --check` | Exit 1. Three test files are not formatted: `GasBench.t.sol`, `LmsDifferential.t.sol` and `LmsMemDifferential.t.sol`. All three come from `feat/the-final-stage` (`e4c2ac5`, `7f034f0`, `314c1a4`) and fail the same way at `73464dc`. The documented command chains `&& forge test`, so `forge test` did not run as part of it | FAIL |
| `forge test` (run alone as a diagnostic) | 114 passed, 1 failed, 2 skipped. The failure is `GasBench.t.sol:90` `test_bench_verify_matrix`: OutOfGas at gas 1,073,720,760. It also fails at `73464dc`. The skipped tests are the FFI and fork tests, which have preconditions | FAIL |
| FFI end-to-end (`PQAA_FFI=true … --match-test Ffi`) | 1 passed (`testFfiEndToEnd`) | PASS |
| Mainnet fork (`Erc8107Fork.t.sol`) | No `MAINNET_RPC_URL` was provided | NOT RUN |
| `scripts/tests/erc8107-replay.test.sh` | "all checks passed", 23 s | PASS |

The owner chose to record both Foundry failures as FAIL and continue (2026-12-05). Neither was repaired. Neither affects a ledger claim: `GasBench` is a benchmark, and every test the ledger names passed in the diagnostic run.

### 3.5 EELS

These are the `frame/README.md` steps at `52ca4927`, the pinned commit:

- `build`
- `sync`
- `eels_run`
- `eels_negative`
- `sighash_vectors`
- `eels_strategy_b`
- `strategy_b_vectors`
- `eels_rotation`
- `rust_signer_e2e`

Every step exits 0 [TEST]. Every CSV and vector file they write is byte-identical to the committed reference. `rust-signer-e2e.json` differs only in fields that depend on the freshly generated key (keys, signatures, hashes) and in temporary paths.

### 3.6 Nethermind

These ran on a local node at `127.0.0.1:8546` (`--rpc`, as `frame/README.md` documents), using the pinned image and the committed chainspec. The generated chainspec is identical to the committed one.

| Step | Result | Class |
|---|---|---|
| `send` | 14 transactions included | PASS |
| `compare` | EELS and Nethermind equal on all 14 | PASS |
| `negatives` | 49 cases, no disagreement | PASS |
| `rotation` | 43 cases, 66 transactions, no disagreement | PASS |
| `sponsor-state`, `sponsor-sig` | all as expected | PASS |
| `sponsor-cap` (fresh node, `--Mining.Enabled false`) | **Run 1 (09:43): `all as expected: False`.** Account 1's contract-sponsored transaction was refused with `validation-prefix simulation timed out` (expected: accepted). The paymaster's pending slot was therefore free, so account 2 was accepted (expected: refused). **Run 2 (11:10, fresh node, same command): `all as expected: True`**, all 8 cases as expected | FAIL (run 1), PASS (run 2) |

The `compare`, `negatives` and `send` JSON differ from the reference files only in block-dependent fields: block number, block hash, timestamps and effective gas price.

The `sponsor-cap` result is **not deterministic** across these two runs. Run 1 was the first frame transaction sent to a node started seconds earlier, while four TLC JVMs were also running. Run 2 ran on an idle machine. One hypothesis is that Nethermind's validation-prefix simulation timeout fires on a cold or loaded node. **That is not established.**

Per §2.1 this is reported, not repaired. The harness's expectation, the timeout and the reference result were left unchanged.

## 4. The §4.0 relations, checked against B

| Mandate | §4.0 (provisional) | At B [INSP] | Verdict |
|---|---|---|---|
| AP1 | Related to ledger P1; `KeyStore.tla` `P1`, `MonoNext`; `KeyStoreFrame.tla`; `FrameSigner.tla` `ConsumedMonotone` | `ConsumedMonotone == [][U \subseteq U']_vars` (`FrameSigner.tla:287`) is AP1's `U(t) ⊆ U(t+1)` in the frame abstraction. `MonoNext` (`KeyStore.tla:396`) is the corresponding property of the key store's counter. `KeyStore.tla` `P1` is not a monotonicity property: it is per-leaf message uniqueness (see AP2) | **Confirmed, with that clarification** |
| AP2 | Related to ledger P1, ledger P2 and `NoDoubleSign` | `KeyStore.tla:359`: `P1 == \A x, y \in released : x[1] = y[1] => x[2] = y[2]`, over `<<leaf, op>>`. `P1Bound` (line 363) is the same over `everBound`. `FrameSigner.tla:107` defines `Forgeable(t,q)` as two released signatures on leaf `q` with different messages, and `NoDoubleSign == \A t,q : ~Forgeable(t,q)` (line 275). Each is **message-level**. No model represents the randomiser `C` or signature values. Assumption C1 in the `FrameSigner.tla` header abstracts it away | **Corrected.** No model or ledger property states AP2. Each is the message-level form, which §4 (AP2) calls insufficient. AP2's value-level uniqueness (at most one distinct signature value per leaf) is **not modelled**. Ledger P2 is on-chain acceptance, not generation |
| AP3 | `FS_ReuseOld_*`; no ledger equivalent | `FS_ReuseOld_Range_NoReorg` holds. `FS_ReuseOld_Range_Reorg` and `FS_Bug_ReuseOld_NoRange` violate `Authentic`. `KeyStoreFrame.tla` adds `InWindow` (line 123) and `HandedOnce` (line 127). Rust `FrameParams::window` has an overflow test (`rust/src/frame.rs`, `window_bounds`). There is no invariant of the form `n1 ≠ n2 ⇒ W(n1) ∩ W(n2) = ∅` | **Confirmed. Add `KeyStoreFrame` `InWindow` and `HandedOnce` as related evidence.** Window disjointness itself is implied by the arithmetic and is not stated as a property |
| AP4 | Partial, via ledger P3 and `FS_TwoChains_*` | `FS_TwoChains_SharedStore` holds. `FS_Bug_TwoChains_SeparateStores` violates `NoDoubleSign`. That is an allocation-level control: two stores sharing one tree. The Rust key store binds a frame key to one `(chainId, sender)`, and the ERC-1271 allocator refuses a frame key (`rust/src/keystore.rs` module docs; the error at line 151). Ledger P3 is message-domain separation | **Confirmed (partial).** Operational and recovery trees, epochs, agent coordination and sponsorship as allocation namespaces are not covered in any model |
| AP5 | Partial, via ledger P5, `FS_Bug_RotKeepsOld` and `FS_Bug_LeakBeforeFinal` | Both negative controls violate `Authentic` as recorded. `FrameSigner` models reorgs of bounded depth. Its finality notion was not inspected beyond that | **Confirmed (partial)** |
| AP6 | `FS_Live_Rot`, `FS_Live_NoRot` | `FS_Live_Rot` holds and `FS_Live_NoRot` violates `Progress`, as recorded. The recovery tree is finite (§6) | **Confirmed** |
| AP7 | Partial, via ledger P4, signature-hash coverage, `FS_Bug_B_NoCap` and `FS_Bug_B_NoFrames` | Both controls violate `Authentic`. `FS_Safe_A` and `FS_Safe_B` hold. No committed field set is enumerated as one list in this baseline | **Confirmed (partial)** |
| AP8 | None | EIP-8141 runs VERIFY frames read-only; only APPROVE changes state (SPEC, `dc5d5fa6`). In the accounts in `frame/yul/`, the only `sstore` is in `PqaaFrameAccountR.yul` `rotate()`. That code is reached only when `caller() == address()` and the frame mode is SENDER (`2`). The VERIFY path `verify()` has none. No model property exists | **Confirmed:** no ledger or model equivalent. INSP only |

## 5. The ledger, read through §13

The ledger is not edited in Phase 1.

- **`[PROOF]` (P2–P8):** read as PAPER. Nothing is PROOF.
- **`[MC]`:** at B, every "holds" figure in ledger §1 was reproduced exactly. That covers:
  - `KS_AMONO`, `KS_AMONO_L`, `KS_AMONO_noWB`, `KS_INV`, `KS_INV_ANY`, `KS_ROT`, `KS_ROT_INV`;
  - `MC_Safety`, `MC_Safety3`, `MC_Deleg`, `MC_Down_P7`;
  - `MC_Live_P9R`, `MC_Live2_P9R`, `MC_Live_Inv_P9R`.

  Every "teeth" configuration named there violated its property again. The one exception is `MC_Inv` (P8, `Withdrawn`). Its record carries over (§3.1), but it was INCOMPLETE within the Phase 1 budget.
- **`[TEST]`:** the Rust and Foundry tests the ledger names passed in the runs above. The ledger's counts were not recounted: 1,008 crash runs, 4,704 double-crash runs, 8,192 invariant calls, and the mutant results. Mutation testing was not rerun.
- **`[ASSUMPTION]`** (`A-MONO`, `A-RNG`, `A-HASH`, `A-KECCAK`, `A-REORG`, `A-EVM`, and the fairness assumptions): read as ASSUMED, unchanged.
- **Ledger §4** ("Reproduced by the coordinator") gives counts from earlier models. The ledger already says so. Current counts are in `tla/results/SUMMARY.md` and §3.1 here.
- **Not in the ledger:** frame transactions (`FrameSigner`, `KeyStoreFrame`, EELS, Nethermind) have no ledger rows. Their evidence is in `docs/stateful-signer-security.md`, which already uses the §13 labels.

## 6. AP2 regeneration rule and conformance

### 6.1 Conditions 1–5

| # | Condition | Status at B |
|---|---|---|
| 1 | Durable `Bound(D)` before any bytes leave | Specified in `protocol-spec.md` §7.1 and implemented in `rust/src/keystore.rs` [INSP]. After a crash at every fault point, `keystore_crash.rs` checks that every acknowledged binding and every released signature survives unchanged [TEST]. This shows survival, not ordering before release. Modelled as `KeyStore.tla` `P1Bound` and the fix that makes resume durable [MC, message-level] |
| 2 | Same `D` | Binding a leaf to another digest fails after any crash (`keystore_crash.rs`) and through the CLI: `cli_end_to_end_and_errors` gets "cannot bind leaf 0" and exit 1 [TEST] |
| 3 | `C` and every chain input are deterministic in `(SEED, I, q)` | `rust/src/lms.rs`: `D_RAND = 0xFFFD`; `randomiser(q) = h55(iq(I, q), D_RAND, 0xFF, SEED)` (`protocol-spec.md` §3.3) [INSP]. Output is byte-exact against the committed vectors (`committed_vectors_are_up_to_date`) [TEST] |
| 4 | Byte-identical output across a process restart and after a crash at every boundary | **Partial.** Two kinds of test cover it [TEST]: (a) `keystore_crash.rs::crash_at_every_fault_point` crashes a simulated filesystem (`SimFs`) at every fault point, reopens and asserts that re-signing gives identical bytes (lines 76, 175). `frame_keystore.rs::crash_at_every_fault_point` does the same for frame keys. Both run in one process and only simulate the restart; (b) `vectors_cli.rs::cli_end_to_end_and_errors` re-signs the same digest in a second CLI process and gets identical bytes, without a crash. **Gaps:** no test kills a real process at a persistence boundary and re-signs in a new process. "Between generation and release" has no file operation, so it is not a fault point |
| 5 | The durable binding identifies the full cryptographic context | **Gap.** `Meta` (`key.json`) records `version`, `lms_type`, `ots_type`, `public_key`, `key_id`, `reserved_tail`, `witnesses` and `frame`. It has no identifier for the randomiser derivation or the signature encoding. `version` is written as 1 and **never checked on open** (`rust/src/keystore.rs`, lines 523 and 780 are its only uses). Upgrade compatibility rests only on the vector regression test. Nothing fails closed on an unknown context |

The step from generation-event uniqueness to value uniqueness has no written argument yet (PAPER needed).

### 6.2 Conformance of the deterministic `C`

These quotations were checked against the retrieved texts (`results/…/specs/specs-crypto.md`):

- **RFC 8554 §7.1:** `C` "MUST be chosen uniformly at random or via another unpredictable process". A SEED-keyed hash meets "another unpredictable process" **only under a PRF assumption** that the RFC does not state. **ASSUMED**, not SPEC.
- **RFC 8554 §5.2 / Appendix A:** the secret seed "MUST NOT be used for any other purpose than the generation of the LMS private key". Deriving `C` from SEED is a second purpose. **CONFLICT** on a literal reading, which is the reviewer's interpretation, though a direct one.
- **NIST SP 800-208 §6.1:** `C` "shall be generated using an approved random bit generator". **CONFLICT.**
- **NIST SP 800-208 §8.1:**
  - "shall not use an OTS key to generate a digital signature more than one time". Footnote 9 notes that recreating a signature with the same randomiser is "vulnerable to fault injection attacks". **CONFLICT** with the AP2 regeneration rule itself.
  - Requires validated hardware modules (FIPS 140 Level 3), which a file-replica key store is not. **CONFLICT** if SP 800-208 conformance is claimed.
- **RFC 8708 / RFC 9708 §6** (RFC 8708 is obsoleted by RFC 9708): an LM-OTS private key is used "only one time". **CONFLICT** on a literal reading, for CMS use only.

`protocol-spec.md` §3.3 says RFC 8554 lets the signer choose `C` at random. That much is supported. It does not establish that a deterministic `C` conforms. The deterministic derivation is **not standards-conformant under SP 800-208**. Under RFC 8554 it rests on an ASSUMED PRF and conflicts with §5.2 read literally.

**This is an owner decision** for Phase 2 (§9).

## 7. Specifications reviewed

Upstream was compared with the repository's pins on 2026-12-05. Details and quotations are in `results/…/specs/`.

| Source | Repository pin | Upstream | Change since pin |
|---|---|---|---|
| EIP-8141 | ethereum/EIPs `dc5d5fa6` (`stateful-signer-security.md` §2) | Draft; master `4ed64031` | None: the file blob is identical. PR #12644 (`MAX_VERIFY_GAS` 100,000 → 300,000) is open and approved by three reviewers |
| EELS `eips/bogota/eip-8141` | `52ca4927` | head `52ca4927` | None |
| ERC-1271 | **none** | Final; blob `39f9e4e0` | Not pinned by the repository (gap) |
| ERC-8001 | ethereum/ERCs `d4ede02` (`contracts/external/SOURCE.md`) | Final; master `fb579ff3` | None. Errata PR #2258 is open |
| ERC-8107 | `d4ede02` (vendored assets) | Review | None. No replay record is committed (`scripts/erc8107-replay.sh` takes the ref as an argument). PR #2099 (Last Call) is open |
| RFC 8554 | cited, unversioned (an RFC is immutable) | No relevant errata (EID 7409, 7994, 8907) | — |
| RFC 8708 | not cited | Obsoleted by RFC 9708 (January 2025) | — |
| NIST SP 800-208 | cited | Final, October 2020; no revision | — |
| FIPS 205 | cited for sizes | Final, August 2024 | Public key / signature bytes: 128s 32/7,856; 128f 32/17,088; 192s 48/16,224; 192f 48/35,664; 256s 64/29,792; 256f 64/49,856 |

**Update, 2026-12-08 (EIP-8141 and EELS only; the table above is the 2026-12-05 record and is unchanged).** EIP-8141 has changed three times since master `4ed64031` (2026-12-05 14:02 UTC). The repository pin is still `dc5d5fa6`, and no evidence in this baseline was produced against a later revision.

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `7188434f` | #12714 | 2026-12-05 | `PROOF` frames and `HASCLAIM` replace the signature list (`SIGDATACOPY` and `SIGPARAM` removed); adds a native leanSPHINCS protocol verifier and `PROOF_COMMIT_FLAG` |
| `6eb8de50` | #12848 | 2026-12-07 | Removes `PROOF_COMMIT_FLAG`: the signature hash again commits only to each proof's length |
| `d44d2fd4` | #12852 | 2026-12-07 | Reserves an empty `nonce_keys` list before `nonce` in the payload, for EIP-8250. The encoding and both hashes change |

**Update, 2026-12-09.** Master is now `8f987970`. One normative change since `d44d2fd4`; nothing in this baseline is affected:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `1f9cc159` | #12826 | 2026-12-09 | leanSPHINCS is specified by the `lean_sphincs` crate of leanEthereum/leanVM at `f26be5b1`, not EthLib's Sphincs module. Key (32 bytes), signature (7,740 bytes) and gas (13,200) are unchanged |
| `a36836f9` | #12867 | 2026-12-09 | Verifier-defined claims and a claim/witness split |
| `8f987970` | — | 2026-12-09 | Reverts #12867 "pending review". It is open again as #12882 |

**Update, 2026-12-13.** Master is now `2a8d5a46`. Two normative changes since `8f987970`:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `4ac9c0fd` | #12559 | 2026-12-10 | The EIP-7976 floor prices every encoded frame byte: `FRAME_TX_INTRINSIC_COST` (12,000) + 64 × the RLP length of all frames. Per-frame and value costs move to the standard side only |
| `2a8d5a46` | #12912 | 2026-12-11 | leanSPHINCS follows `formal/Scheme/Spec.lean` of ethereum/lean-sphincs at `e03316df`. The claim key becomes `keccak256(pk)`; the proof is `pk` (36 bytes) ‖ signature (5,646 bytes), 5,682 bytes; gas 21,200 (830 Keccak-f permutations), up from 13,200. The "leanSPHINCS Signature Limit" section now gives 340,000 signatures (standard profile) and 32,610,000 (automated profile), where it said 2^30. The P-256 protocol verifier is removed |

The `1f9cc159` row above is superseded on key, signature and gas by `2a8d5a46`. Evidence produced
since: the proof-frame LMS measurement on EELS `forks/bogota` (`d44d2fd4`; with the `4ac9c0fd` floor
through EELS PR #4167, merged 2026-12-11 as `8e378e1ca`) and on Nethermind `bogota-devnet-3`
(`frame/README.md`), and one leanSPHINCS transaction on EELS PR #4175 (open) at `2a8d5a46`:
385,056 gas for an ETH transfer, 389,536 for a 68-byte call, set by the floor [TEST]
(`frame/results/eels-leansphincs-4175/`). Baseline B (§1) is unchanged.

**Update, 2026-12-19.** Master is now `d2bd6d42`. Changes since `2a8d5a46`:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `17e50434` | #12931 | 2026-12-17 | 40-byte signature hash. A claim is `k ‖ m ‖ key ‖ msg`, with `key` and `msg` of 32 to 64 bytes each. `HASCLAIM(verifier, offset, length)` reads the claim from memory. The leanSPHINCS claim key is the 36-byte public key itself, no longer `keccak256(pk)`; the proof is the 5,646-byte signature |
| `c1574728` | #12946 | 2026-12-17 | `SELFDESTRUCT` is banned in frame transactions |
| `c97a3d15` | #12954 | 2026-12-17 | The signature hash is `shake256(preimage, 40)`; its 32-byte form is the first 32 bytes |
| `e20631d9` | #12958 | 2026-12-17 | `TXPARAM` 0x08 and 0x10 (the signature hash) are removed. In a claim, a `msg` of 32 or 40 zero bytes stands for the signature hash of that length |
| `cd68a8f7` | #12966 | 2026-12-18 | `FRAME_TX_INTRINSIC_COST` is 9,000, down from 12,000 |
| `d2bd6d42` | #12617 | 2026-12-18 | The text says that frame-data cost does not count against `MAX_VERIFY_GAS`. Nothing executable changes |

`PqaaProofAccount` and `LmsProofVerifier` use the fixed 64-byte claim and the stack form of
`HASCLAIM`, so they do not run on `17e50434` or later as written. The claim accounts of
`specs/lms-direct-key-claim.md` and Phase 9 do: they were run on EELS PR #4209 with the #12958 and
#12966 patches, and on Nethermind PR #17051 ([phase9-measurements.md](phase9-measurements.md)).
Baseline B (§1) is unchanged.

**Update, 2026-12-21.** Master is now `9d3f9505`. Changes since `d2bd6d42`:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `cb3cde07` | #12919 | 2026-12-19 | A protocol verifier's proof bytes are floored at `PROOF_FLOOR_GAS_PER_BYTE` (48), not 64 |
| `c1f411a6` | #12882 | 2026-12-19 | The transaction hash leaves out proofs |
| `7b9b4acd` | #12975 | 2026-12-21 | Keyed accounts: an account can delegate to the default code (`DEFAULT_ACCOUNT`, `0x8141`) with a key in state |
| `857e4343` | #12999 | 2026-12-21 | Gas caps: the total gas limit, execution plus state, must fit EIP-8037's `TX_MAX_TOTAL_GAS_LIMIT` |
| `992090a6` | #12991 | 2026-12-21 | Public propagation is limited to self-paying senders |
| `46282a5a` | #12864 | 2026-12-21 | `APPROVE` checks for nonce overflow |
| `26793eea` | #12863 | 2026-12-21 | Fee fields are capped at 2**128 |
| `81a298b6`, `1b3cfa3c`, `8ba1260d`, `9d3f9505` | #12776, #12827, #12839, #12821 | 2026-12-21 | Rollback wording; `APPROVE` halts in a static context outside `VERIFY`; approval scope on every mode but `PROOF`; `APPROVE_NONE` constant |
| `4f04861d` | #12932 | 2026-12-21 | leanSPHINCS follows lean-sphincs `27c690a`: 40-byte public key (the claim key), 40-byte message (the wide signature hash, unpadded), 6,772-byte signature, 23,500 gas. The signature limit is 130,687 signing requests per standard key or 33,981,680 per automated key |

The leanSPHINCS figures elsewhere in this document (36-byte key, 5,646-byte signature, 21,200 gas)
are those of `2a8d5a46` to `c1f411a6`, and the measurements made with them stand for those
revisions. Nothing in this repository has been measured at `9d3f9505` yet; the #12845 devnet builder
already signs with the new parameters (`devnet/treehash/README.md`). `MAX_VERIFY_GAS` is still
100,000 and `MAX_VERIFY_STATE_GAS` 500,000. Baseline B (§1) is unchanged.

**Update, 2026-12-21 (later).** EIP-8141 is now at `19ca3abf`. Changes since `9d3f9505`:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `19ca3abf` | #13001 | 2026-12-21 | Reverts #12946 (`c1574728`): `SELFDESTRUCT` is no longer banned in frame transactions. A protocol verifier can be a `SELFDESTRUCT` beneficiary without being invoked or establishing a claim; EIP-8037 gives `SELFDESTRUCT` no state-gas refill |

The PR names EIP-4758 (`SENDALL`) as the replacement and says that without it the replay #12946 closed
is open again: a sender that deploys itself in a frame transaction and self-destructs in it is deleted
under EIP-6780, nonce included, and `tx.nonce == 0` passes again, so the payer can be charged more than
once [SPEC]. EIP-4758 is Stagnant and only Considered for Hegotá (EIP-8081), where EIP-8141 is Scheduled;
EELS has it on `eips/bogota/eip-4758`. Master's next commit, `fe87cdec`, changes only EIP-8298 (which
accounts count as created in the current transaction). The frame accounts here are not exposed
([threat-model.md](threat-model.md) T16). Baseline B (§1) is unchanged.

**Update, 2026-12-24.** EIP-4758 moved back to Draft (`1465ee1f`, 2026-12-22) and now only sends the balance
and halts, leaving code, storage and nonce alone (`255a0b12`, 2026-12-22). [ACDC #194](https://ethereum-magicians.org/t/all-core-devs-consensus-acdc-194-december-22-2026/30736)
scheduled it for Hegotá on 2026-12-22, with the effect on applications still being analysed. If it ships with
EIP-8141, the replay above closes [SPEC]. The meta EIP, EIP-8081 (`c4f09a4f`), still lists it as Considered.

EIP-8141 is at `ab15ef23`. Changes since `19ca3abf`:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `3c628d52` | #12984 | 2026-12-22 | Adds a "Forward Compatibility" section; changes no rule. Reviewed against our accounts in [threat-model.md](threat-model.md) T16 |
| `ab15ef23` | #13028 | 2026-12-24 | The public mempool admits one deploy frame before `VERIFY`: a `DEFAULT` frame to the EIP-7997 factory that creates `tx.sender`. The sender pays, and its nonce is 0. The initcode follows the rules of `VERIFY`, but may write the sender's storage and execute `SETSELFDELEGATE`. It may not execute `CREATE`, `CREATE2` or `SELFDESTRUCT`. The frame counts toward `MAX_VERIFY_GAS` (100,000) and `MAX_VERIFY_STATE_GAS` (500,000) |

#13028 is a mempool rule. What is valid in a block does not change. The EIP puts a keyed account with a leanSPHINCS key at about 64,000
execution gas and 231,030 state gas for the prefix [SPEC]. `PqaaLeanAccount` does not fit. With a 40-byte leanSPHINCS key it is 656
bytes of deployed code, recovery key included, and three storage slots. At 1,530 state gas per byte and 97,920 per slot that is
1,297,440 state gas [ARITH]. It still has to be deployed by
another account's transaction, as in our tests. The EIP suggests delegating to deployed code instead, but this account keeps its recovery
key in its code, so it would have to be redesigned for that [INSP]. #13025 (open, head `e4859302`) would let the initcode call the
Keystore too, for keyed accounts.

#12845 (open, head `0f923526`) has `ab15ef23` merged in, with unchanged hash vectors. On 2026-12-24 ethrex, Nethermind and nimbus-eth1
builds of it agreed on two devnets (`results/treehash-devnet-1-ethrex-e95c8c5/`). The builds are older than #13028.

**Update, 2026-12-29.** Notes from [ACDE #252](https://github.com/ethereum/pm/issues/2353), not checked against a recording, change two entries above:
- [#13016](https://github.com/ethereum/EIPs/pull/13016) (open, head `35b585b0`) was chosen instead of EIP-4758. It keeps `tx.sender`'s nonce, code
  and storage after `SELFDESTRUCT`, and leaves every other account to EIP-6780 and EIP-8246 [SPEC].
- Frame transactions will use SSZ tree hashes, which is #12845 (open, head `30041216`). That head rewrites the padding in its reference code,
  adds a Lean proof for the signature hash and one vector, `two-blob-hashes`. Our hashes match all its vectors
  (`results/identity-30041216/`) [TEST].

**Update, 2026-12-30.** Both are merged. EIP-8141 is at `b02c5f5f`. Changes since `ab15ef23`:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `0bdafbfe` | #13016 | 2026-12-30 | In a frame transaction, `SELFDESTRUCT` does not delete or reset `tx.sender`, even if the transaction created it. The balance still goes to the beneficiary. Closes the replay in [threat-model.md](threat-model.md) T16 |
| `b02c5f5f` | #12845 | 2026-12-30 | The signature hash is the EIP-6493 hash of an SSZ payload, with SHAKE256/320 trees; the transaction hash is its first 32 bytes. The transaction and receipt tries hold `0x06` and a tree root. The wire format stays RLP. A frame's target must be explicit, `ELIDED_FLAG` is gone, and the floor counts 70 bytes per frame plus its data |

- **Our hashes match the merged vectors** [TEST]. The merged `transaction-hash-vectors.json` and `mixed-signatures.json` are byte-identical
  to our pinned copies of `30041216` and `1d62dd5e`. `frame/txid.py` ran again on the merged files: 111/111 and 7/7 fields.
- **EIP-8250 did not move.** #12845 dropped its changes to that EIP before merging, so EIP-8250 on master still describes the RLP preimage and proof
  elision, which EIP-8141 no longer defines. The profile `SSZ-45U-8250` of `frame/identity_vectors.py` checks the dropped draft.
- **Clients.** Nethermind has merged #13016 (its PR #17320); its port of #12845 to `master` (#17307) and the EELS change for #13016
  (execution-specs #4270) are open. Devnet builds of #12845 from Nethermind, nimbus-eth1 and ethrex have run our transactions
  (`results/treehash-devnet-1-ethrex-e95c8c5/`).
- **Open.** #13067 would move the `SELFDESTRUCT` rule to an EIP of its own, for every transaction type.

Baseline B (§1) is unchanged.

Still open on 2026-12-19: #12644, #12845 (now SHAKE256/320, head `28729d6a`), #12974 and #12882. #12882
has been rewritten: it no longer proposes verifier-defined claims, and now makes the transaction hash
independent of proof bytes (head `74a131cd`, draft). Merged outside EIP-8141: #12937 (EIP-8526, `d80f23fc`) and
#12977 (EIP-6493, `dbc45695`), both moving to SHAKE256/320. The next two paragraphs are as of 2026-12-13.

Still open: #12644 (`MAX_VERIFY_GAS` 100,000 → 300,000). Also open: #12845 (standard SSZ with SHA-256 tree hashes, since PR commit `7a7ed504`; Keccak-256 before it for the transaction and receipt; `Commit_A` under it is described in `authority-properties.md` §8, SPEC only) and #12882 (verifier-defined claims, resubmitting #12867).

EELS: `eips/bogota/eip-8141` is still at `52ca4927`. The default branch `forks/bogota` implements proof frames (`d62ed50`, 2026-12-04; `PROOF` became mode 3 at `46827ec`, 2026-12-07) and is at `05a99ac9` as of this update. Nothing in this repository has run on it. The frame accounts read signature-list entries, so they do not run on `7188434f` or later as written (`feedback-brief.md` Appendix A).

Historical and adjacent work is pinned in `specs/specs-historical.md` (46 sources). Three are directly relevant and are cited nowhere in the repository:

- **EIP-8310**, "Post-Quantum Keystore for Stateful Keys" (Draft): XMSS keystore state management and stale-state rollback (cited since 2026-12-13 in `stateful-signer-security.md` §2.2 and `feedback-brief.md`, Appendix B);
- **ERC-8443**, "Quantum Bridge Shield" (Draft): LMS on the EVM, recording consumed leaves on-chain;
- **McGrew et al.**, "State Management for Hash-Based Signatures" (IACR ePrint 2016/357).

## 8. Gap analysis

Key to the columns:

- **Exists:** present in code or documents [INSP].
- **Demonstrated:** TEST, or MC reproduced at B.
- **Formally established:** PROOF; none exist, so this column gives PAPER where there is any.

| | Exists | Demonstrated | Formally established | Assumed | Incomplete | Unnecessary |
|---|---|---|---|---|---|---|
| AP1 | Primary and witness replicas; recorded replica set (`PQAAST02`); `ReplicaDropped` and missing-state refusals; witness required from `bde372e` | MC: `KS_AMONO*`, `KS_INV*`, `KS_ROT*`, `KSF_AMONO_Small` hold; `KS_ALL`, `KS_PARTIAL`, `KS_RACE`, `KS_SINGLE` violate. TEST: crash injection, rollback and concurrency tests | — (bounded MC only) | A-MONO (not every replica rolled back at once); the witness is on an independent failure domain (§5.1, not checked); A-RNG | `KSF_AMONO` (never completes within budget). No precise statement of the AP1 boundary. Linearizable allocation across hosts is neither modelled nor tested | — |
| AP2 | Conditions 1–3 (§6.1) | Message-level MC (`P1`, `P1Bound`, `NoDoubleSign`); condition 4 in part (TEST) | — | PRF for `C`; C1 in `FrameSigner.tla` | Value-level property not modelled; condition 4 gaps; condition 5 missing; no PAPER argument; standards CONFLICTs (§6.2); the observation boundary for unreleased signatures (logs, dumps) not stated | A durable cache of signature bytes, **if** conditions 4–5 are closed (mandate §5) |
| AP3 | Nonce window in `FrameParams::window` and `FrameSigner` ranges | MC: `FS_ReuseOld_Range_NoReorg` holds and its controls violate; `KSF` `InWindow`/`HandedOnce` (in `KSF_AMONO_Small`). TEST: `window_bounds` | — | — | Disjointness is not stated as an invariant. Window size versus fee-replacement depth, rotation epochs and EVM integer bounds are not analysed | — |
| AP4 | One key per `(chainId, sender)` for frame keys; ERC-1271 and frame allocators kept apart | MC: `FS_TwoChains_SharedStore` holds and `FS_Bug_TwoChains_SeparateStores` violates. TEST: `frame_keystore::one_purpose_per_key` | PAPER for ledger P3, which is message-domain only | A-KECCAK | Operational and recovery trees, epochs, agent coordination and sponsored transactions are not covered as allocation namespaces | — |
| AP5 | Retired-key slot in `PqaaFrameAccountR.yul` | MC: `FS_Bug_RotKeepsOld` and `FS_Bug_LeakBeforeFinal` violate. TEST: EELS and Nethermind `rotation` (43 cases) | PAPER for ledger P5, which is a different property | A-REORG; bounded reorg depth | The finality notion (FFG versus N confirmations) is not stated in a model. A compromised retired authority is only partly covered | — |
| AP6 | Recovery tree and recovery path (`frame/ROTATION.md`) | MC: `FS_Live_Rot` holds and `FS_Live_NoRot` violates. TEST: sponsored rotation on EELS and Nethermind | — | Fairness of inclusion; the recovery key is safe (C3) | Exhaustion of the recovery tree itself (Workstream B, deferred) | — |
| AP7 | Strategy A (canonical signature hash) and Strategy B (`frame/STRATEGY_B.md`) | MC: `FS_Safe_A` and `FS_Safe_B` hold; `FS_Bug_B_NoCap` and `FS_Bug_B_NoFrames` violate. TEST: `frame_sighash` and `frame_strategy_b` pass; the EELS steps regenerate the sighash and Strategy B vector files byte-identically | — | C4 (the verifier checks `Msg(tx)`) | The committed field set is not written as one explicit list per strategy | — |
| AP8 | No `sstore` on the VERIFY path (`frame/yul/`) | INSP only. Protocol enforcement is SPEC (EIP-8141 `dc5d5fa6`) | — | — | No model property and no negative test | Possibly a model property, since EIP-8141 enforces this; to be decided in Phase 2 |

## 9. Sequenced plan: A → C → D (proposal, awaiting approval)

Mandate phases 2–6 apply to this scope. Each step stops for approval.

**Phase 2: Specify.**

1. Relabel the ledger, the `README.md` "Conventions" section and `docs/proofs.md` per §13: one doc-only PR that changes labels and nothing else.
2. **Owner decision on `C` (§6.2).** Three options are open:
   - (a) keep the SEED-derived `C`, record the ASSUMED PRF and state non-conformance with SP 800-208;
   - (b) derive `C` from a dedicated key that is not SEED; this still conflicts with SP 800-208 §6.1;
   - (c) use a random `C` and forbid regeneration, which needs an exact-byte cache (§5).

   The regeneration rule, and so Workstream A's design, depends on this choice.
3. Formal statements of AP1–AP8 with assumptions and negative controls. AP2 must be value-level. AP3 must state window disjointness directly.
4. A written statement of the AP1 boundary: which components may be rolled back together.

**Phase 3: Model (C, for A's fix first).**

1. Add `C` and signature values to `KeyStore.tla` and `FrameSigner.tla`. Add the two AP2 negative controls from mandate §4: a fresh `C` on regeneration, and a different `D` without the binding check.
2. Add configurations for witness unavailability and simultaneous restore of several replicas.
3. Add the `FrameReserve` repairs in the backlog below.
4. Request approval for complete `KSF_AMONO` and `MC_Inv` runs beyond the §2.5 budgets.

**Phase 4: Implement (A).**

1. Record the full cryptographic context in the durable binding: randomiser derivation and signature encoding identifiers.
2. Check `version` and that context on open, and fail closed (condition 5).
3. Add a real-process crash-and-re-sign test at each persistence boundary (condition 4).
4. Leave the witness failure domain ASSUMED unless a cheap check is approved.

**Phase 5: Attack (D).**

1. Repeat `sponsor-cap` N times on a fresh node to characterise the timeout (§3.6).
2. Then run the §8 work: direct block validation independent of the mempool, multi-block reorgs, nonce restoration, and signatures from orphaned blocks.
3. Independent review per §10.

**Phase 6: Measure**, as scoped then.

## 10. Backlog found during Phases 0–1 (not repaired)

- **`KeyStoreFrame.tla`:**
  - `FrameReserve` ignores `Limit`;
  - it lacks the "resume an already bound request durably" fix that `KeyStore.tla` has (ledger §4).
- **Documentation:** frame documentation describes behaviour that has since changed (stale frame docs, noted during Phase 0).
- **Witness migration:** adding a witness to an existing key does not update `key.json` `witnesses`. The recorded replica set lives in the state file (`PQAAST02`).
- **Opt-in output:** under `--insecure-no-witness`, a failing command writes two JSON lines to stderr: the warning, then the error.
- **Foundry:**
  - `forge fmt --check` fails on three feat test files;
  - `GasBench` `test_bench_verify_matrix` runs out of gas (§3.4).
- **Pins:** ERC-1271 is not pinned, and no ERC-8107 replay record is committed (§7).

## 11. Not run, not reviewed

- **Foundry mainnet-fork test:** NOT RUN (no `MAINNET_RPC_URL`).
- **Independent review (§10):** not performed. Phase 1 changes no code or model.
- **Mutation tests and the ledger's run counts:** not rerun (§5).
- **Specifications:** the content of ERCs PR #2258 and #2099, and SP 800-90A (needed to judge whether any approved DRBG has the one-hash form), were not reviewed. See `specs/` for the full lists.
- **`feat/the-final-stage` after `73464dc`:** not in B, so not inventoried. Merged into `main` after B (2026-12-06).
