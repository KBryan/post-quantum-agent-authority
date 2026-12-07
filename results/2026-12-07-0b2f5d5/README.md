# G3 (open part) design: StoreFork TLC runs and the Rust reproduction

Run in a **detached worktree**. Local paths are written `<worktree>`, `<out>`, `<scratchpad>` and `<tmp>`.
`commands.txt` lists every command, and `summary.txt` each result.

- **TLC** `2026.12.06.191047` (rev `5073dc5`), JDK 17, 2 workers (`tla/run.sh`), at `0b2f5d5`, each run under the
  30-minute cap (`tlc_cap.py`). The longest took 61 s. The `.out` files are copied to `tla/` here and to
  `tla/results/`, where they are new reference outputs (new configurations).
- **Rust CI steps** at `a6a76e5` (`0b2f5d5` plus fmt and clippy fixes to the new test; the model is unchanged):
  `cargo fmt --check`, `clippy -D warnings`, `cargo test --release` and the kill-boundary test, all exit 0.
  `g3u_retiring_unreachable_originals_forks_the_store` passes, which means the fork is reproduced.
  - At `0b2f5d5` itself, fmt and clippy failed on that test. Those logs were overwritten by the re-run; the failures
    are recorded in `summary.txt`.
  - The first release-test log was overwritten by the kill-boundary run (same log name). It was re-run into
    `rust-test-release.log`.

| Config | Result |
|---|---|
| `SF_Bug_RetireUnreachable` | `NoFork` violated, trace 11 (today's rules) |
| `SF_RuleA` | holds: 815,936 distinct states, depth 19 |
| `SF_RuleA_Recreate` | `NoFork` violated, trace 14 (the boundary: recreating a detached path) |
| `SF_Can_Moved` | canary reached, trace 6 |

A trial run in the branch worktree, at `MaxOps` 8 and then 14, gave the same verdicts at 14. At 8, `SF_RuleA_Recreate`
held, because the bypass needs 14 steps. Its outputs were moved out of `tla/results/` and are not committed.
