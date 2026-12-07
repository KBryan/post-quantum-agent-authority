# Regression baseline at B = `b16c05d` (Phase 8 stage 2, Step 0)

The checks that CI runs (`.github/workflows/ci.yml`, root `README.md` "Build and test"), run once at `b16c05d` in a
disposable worktree, each step under its mandate §2.5 budget. `run_baseline.sh` is the runner, `commands.txt`
lists each command with its budget, `env.txt` gives versions and hardware, and `summary.txt` gives exit codes and
wall time. The directory carries the local date (2026-12-06); `env.txt` records the start in UTC (2026-12-07).
Machine paths in the logs are replaced by `<worktree>`, `<scratch>` and `~`.

| Step | Budget | Result | Wall time |
|---|---|---|---|
| `cargo fmt --check` | 15 min | PASS | 1 s |
| `cargo clippy --locked --all-targets -- -D warnings` | 15 min | PASS | 5 s |
| `cargo test --locked --release --no-fail-fast` | 60 min | PASS: 133 passed, 0 failed, 0 ignored, 21 test binaries (unit and doc tests included) | 53 s |
| Kill test, `--features crash-points --test kill_boundaries` | 30 min | PASS: 3 passed | 12 s |
| `forge fmt --check` | 5 min | PASS | 0 s |
| `forge test --no-match-contract GasBench` | 30 min | PASS: 114 passed, 0 failed, 2 skipped (the FFI and mainnet-fork tests, which skip without `PQAA_FFI` and `MAINNET_RPC_URL`, as documented) | 20 s |
| GasBench (`--gas-limit 9223372036854775807`) | 30 min | PASS: `test_bench_verify_matrix` | 3 s |
| `cargo build --locked --release` | 15 min | PASS | 5 s |
| FFI end to end (`PQAA_FFI=true forge test --profile ffi --match-test Ffi`) | 15 min | PASS: `RustXCheck::testFfiEndToEnd` | 2 s |

`frame_keystore::processes_frame_sign_under_kills` passed in this run (one run, 15-core host). Not run here: TLC,
EELS, Nethermind and the mainnet-fork test. None of them is part of CI, and Step 0 does not need them.

The worktree had no modified or untracked tracked-path files afterwards (`git status --porcelain` empty), so no
reference output under `tla/results/`, `frame/results/` or `bench/` was touched.
