# R2 implementation (option B): CI steps and negative controls

Run in **detached worktrees** at `ba7031a`. Local paths are written `<worktree>`, `<mutant>`, `<scratchpad>`, `<tmp>`
and `<home>`. `commands.txt` lists every command, and `summary.txt` each result.

- **CI steps**: `cargo fmt --check`, `clippy -D warnings`, `cargo test --release` (146 tests) and the kill-boundary
  test (4), all exit 0.
- **Negative controls** (`controls/`), each a one-line mutation of `rust/src/keystore.rs`:
  - M1, the evidence check skipped (option A's behaviour): 5 tests fail, the flipped reproduction
    `r2_retiring_an_empty_mount_point_is_refused` among them.
  - M2, a tombstone not counted as evidence: 3 fail, both crash-retry tests among them. So that part of the rule is
    needed for a retire interrupted after its tombstones to complete.
- **The new tests against the code before the fix** (`3e1021b`) do not compile: they use the fix's new API
  (`retire_destroyed_replicas`, `RetireNoEvidence`, `RetiredAsDestroyed`). M1 is therefore the behavioural control.
  The unsafe behaviour at `3e1021b` is recorded by the reproduction as it was,
  `r2_retiring_an_empty_mount_point_forks_the_store`, passing (`results/2026-12-07-6b8d926/`).

No TLC run: the model (`tla/StoreForkEvidence.tla`) and its results are unchanged from the design PR (#69).
