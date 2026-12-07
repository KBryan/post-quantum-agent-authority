# R1 (with R5, R6, R7) implementation: CI steps, e2e and negative controls

Run in **detached worktrees** at `634dd02`. Local paths are written `<worktree>`, `<mutant>`, `<eels>`, `<scratchpad>`,
`<tmp>` and `<home>`. `commands.txt` lists every command, and `summary.txt` each result.

- **CI steps**: fmt, clippy, `cargo test --release` (152 tests) and the kill-boundary test (4), all exit 0.
- **EELS fixture**: `frame/phase8_r1_cases.py --check` reproduces the committed `rust/tests/data/phase8_r1_rotations.json`.
- **End to end** (`frame/rust_signer_e2e.py`, the Rust CLI signs and EELS runs it): all ok. The output is the new
  reference `frame/results/rust-signer-e2e.json`. Every verdict is unchanged from the previous reference; the
  differences are listed in `summary.txt`.
- **Negative controls** (`controls/`), each dropping one group of checks from `check_rotation`: the new key (C1), the
  rotate frame's gas (C2), the approval flags (C3). Each fails both R1 tests.

A first run of the e2e in the branch worktree (before the commit) failed one case, which showed that the R7 rule as
designed was too broad (`docs/phase8-r1-design.md` §7), and rewrote the reference file there. It was restored with
`git checkout` before anything was committed.
