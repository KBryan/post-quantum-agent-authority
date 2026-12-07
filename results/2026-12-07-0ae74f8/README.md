# R8 and R12 fixes: runs at 0ae74f8 (2026-12-07)

Run in a detached worktree of `0ae74f8` (branch `fix/r8-r12-warning-and-output`). Paths masked as `<worktree>`, `<mutant>`, `<eels>`, `<scratchpad>`, `<tmp>`, `<home>`.

| Command (in `rust/` unless noted) | Log | Result |
|---|---|---|
| `cargo fmt --check` | `rust-fmt---check.log` | exit 0 |
| `cargo clippy --locked --all-targets -- -D warnings` | `rust-clippy---locked.log` | exit 0 |
| `cargo test --release` | `rust-test-release.log` | exit 0, 158 passed, 0 failed |
| `cargo test --release --features crash-points --target-dir target/crash-points --test kill_boundaries` | `rust-kill-boundaries.log` | exit 0 |
| `frame/`: `PQAA=<worktree>/rust/target/release/pqaa <eels>/.venv/bin/python rust_signer_e2e.py` | `frame-rust_signer_e2e.log` | exit 0, `all ok: True` |

**End to end.** Compared field by field with `frame/results/rust-signer-e2e.json`, the output differs only in the fresh key's material: signatures, `keyId` and temporary paths. Every label, leaf, `reused`, expectation and outcome is the same, so the reference is not replaced.

## Negative controls

Each control applies one script in `controls/` to a fresh detached worktree of `0ae74f8`, then runs `cargo test --release --no-fail-fast`.

| Control | Restores | Exit | Failing tests |
|---|---|---|---|
| `mutant-r8-not-recorded.py` | R8 as found: a binding of a burnt leaf is dropped without being recorded | 101 | `keystore::tests::merge_burns_equivocating_leaves_only_when_asked_and_the_mark_is_sticky`, `r8_a_returning_replica_names_the_digest_it_binds_to_a_burnt_leaf` |
| `mutant-r12-no-fields.py` | R12 as found: the recovery output without `chainId`, `sender`, `cap`, `newKey`, `newRoot`, `sponsor` | 101 | `r12_recovery_output_shows_what_it_authorises` |
