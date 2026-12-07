# R1 (with R5, R6, R7) design: the EELS fixture and the Rust reproductions

Run in a **detached worktree** at `5260c7c`. Local paths are written `<worktree>`, `<eels>`, `<scratchpad>`, `<tmp>`
and `<home>`. `commands.txt` lists every command, and `summary.txt` each result.

- `frame/phase8_r1_cases.py --check` ran 29 rotations on EELS (`52ca492`) against `PqaaFrameAccountR` and `RB`. Every
  verdict matched its category on both accounts, and the output equalled the committed
  `rust/tests/data/phase8_r1_rotations.json`.
- `phase8_r1_signer_gap.rs`: 6 tests pass, which means the findings are reproduced. `check_rotation` accepts all 19
  transaction-level rotations the account rejects; the CLI spends recovery leaves 0, 1 and 2 on three of them; an
  all-zero `--retiring-key` is signed (R5); `--n0` is accepted on the recovery path (R6); an operational key signs a
  rotation-shaped transaction (R7).
- fmt, clippy and `cargo test --release` (152 tests) exit 0.

No TLC run: this design has no model (`docs/phase8-r1-design.md` §5).
