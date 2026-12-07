# G5-R option 1 (implementation): every check at c15b289

Run by `run_g5r.sh <worktree> <out>` in a **detached worktree** at `c15b289`, 2026-12-07 04:49–04:55 UTC
(2026-12-06 local), 6 minutes. Every step had a wall-clock budget (mandate §2.5); none reached it. `commands.txt`
lists each command, `summary.txt` each exit code. Local paths are written `<worktree>`, `<out>`, `<eels>`,
`<nethermind>` and `<scratchpad>`. Tools: EELS `52ca492`, Nethermind `nethermindeth/nethermind:master-71667a0` on
127.0.0.1:8546 (Engine API 8552), solc 0.8.30.

## Results

- **Build:** R and RB rebuild byte-identical to `frame/out`.
- **CI steps:** all pass (Rust fmt, clippy, release tests and the kill-boundary test; forge fmt, tests, GasBench, FFI).
- **Vectors:** regenerated, identical.
- **EELS:**

  | Suite | Result |
  |---|---|
  | `eels_rotation.py` | 49/49, with 4 new exact-limit cases |
  | `eels_rotation_b.py` | 43/43 |
  | `eels_phase5_review.py` | 18/18 |
  | `eels_phase8_s1.py` | 26/26 |
  | `eels_phase8_g5.py` | 17/17 |
  | `eels_phase8_g5_replay.py` | 2/2 (G5-R flipped) |
  | `eels_phase8_g5r.py` | 40/40 |

  `eels_run`, `eels_strategy_b`, `eels_window`, `eels_measure` and `rust_signer_e2e` also pass.
- **Nethermind JSON-RPC:**
  - `rotation`: 49 cases, 73 transactions, no disagreement. This includes:
    - rotations at exactly 58,000 execution gas and the exact state need, which the pool accepted and which rotate;
    - rotations one unit below either limit, which were refused.
  - `rotation --strategy b`: 43 cases, no disagreement.
  - `send`/`compare`, `negatives`, `sponsor-*`: pass.
- **Nethermind Engine API:** all 10 scenarios agree. In `same-block`, the rotation back to a retired tree is now
  invalid on both clients.
- **G5 on Nethermind:** `cases` 17/17 and `race` pass.

## Negative controls (`controls/build.log`; mutants built by `g5r_mutants.py`)

Each must fail. All did (exit 1), except `inline-all`, which must pass and did.

| Control | Code | Fails |
|---|---|---|
| `ctrl-replay-before-fix` | R at `b9d64a6` (#63) | `G5R_failing_rotation_refused_at_every_nonce` (the copies are included again, nonce 6) |
| `ctrl-g5r-before` | R and RB at `b9d64a6` | 40/40 |
| `no-key-check` | the VERIFY's `check_new_key` call removed | every key case |
| `no-format`, `no-current`, `no-recovery`, `no-retired` | the call inlined without that one check | that check's cases |
| `inline-all` | the call inlined with all four | none (sanity: the inlining is faithful) |
| `no-exec-gas` | the execution-gas check removed | `exec_gas_min_minus_1`, `exec_gas_57000` |
| `exec-min-57000` | the minimum lowered to 57,000 | `exec_gas_min_minus_1`, `exec_gas_57000` (included, `rotate` out of gas) |
| `no-state-gas` | the state-gas check removed | every state-gas case |
| `state-one-slot` | the need fixed at one slot | the first-rotation and n₀-set cases |

Several mutants also fail cases that should rotate. Dropping a check also drops its `SLOAD`, so `rotate` reads that
slot cold and runs out of gas at 58,000. The minimum therefore relies on the slots the prechecks warm
(`frame/ROTATION.md`, A-GAS).

## Reference outputs regenerated (`reference-changes.txt`)

**EELS:**
- `frame/results/eels-rotation-b.csv`: `rotate_back_to_retired_tree` is now rejected.
- `frame/results/eels-rotation.csv` and `eels-rotation-gas.csv` were committed in `c15b289` itself, from a trial run in
  the branch worktree, by mistake. This run regenerated them byte-identical, so they do not appear in the list.

**Nethermind:**
- `frame/results/nethermind/`: `chainspec.json` (new bytecode), `rotation.json`, `rotation-b.json`, `send.json`;
- `frame/results/nethermind-engine/`: all 11 files (new bytecode in the chainspec, and so new block hashes);
- `frame/results/rust-signer-e2e.json`.
