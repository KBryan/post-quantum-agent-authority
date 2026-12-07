# R2 design: StoreForkEvidence TLC runs and the Rust reproduction

Run in a **detached worktree** at `6b8d926`. Local paths are written `<worktree>`, `<tools>`, `<scratchpad>`,
`<tmp>` and `<home>`. `commands.txt` lists every command, and `summary.txt` each result.

- **TLC** `2026.12.06.191047` (rev `5073dc5`), JDK 17, 2 workers (`tla/run.sh`). Each run is under the 30-minute cap;
  the longest, `SFE_RuleB`, took 785 s. The `.out` files are copied to `tla/` here and to `tla/results/`, where they
  are new reference outputs (new configurations).
- **Rust CI steps**: `cargo fmt --check`, `clippy -D warnings` and `cargo test --release` (144 tests), all exit 0.
  `r2_retiring_an_empty_mount_point_forks_the_store` passes, which means the fork is reproduced.

| Config | Result |
|---|---|
| `SFE_Bug_EmptyMountPoint` | `NoFork` violated, trace 14 (option A as built) |
| `SFE_RuleB` | holds: 4,407,836 distinct states, depth 19 |
| `SFE_RuleB_Destroyed` | `NoFork` violated, trace 14 (the boundary: an empty directory retired as destroyed) |
| `SFE_Can_Moved` | canary reached, trace 6 |

A trial run in the branch worktree before the commit gave the same verdicts and, for `SFE_RuleB`, the same distinct
states and depth. Two of its configurations were run twice at once and wrote the same file; those outputs were
discarded. None of the trial outputs is committed.
