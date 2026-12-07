# G1-a: burn equivocating leaves (Phase 8 stage 2)

Raw output for commit `37be510` on `fix/g1-burn-equivocating-leaves`; B = `b16c05d`. Versions: `env.txt`; commands:
`commands.txt`. Machine paths replaced by `<scratch>` and `~`.

| Run | Result |
|---|---|
| `cargo fmt --check`, `clippy -D warnings` | pass |
| `cargo test --release` (`test.log`) | 135 passed, 0 failed (baseline 133; +2 unit tests: v4 burnt set, merge burn rules) |
| Kill boundaries (`kill.log`) | 3 passed |
| FFI end to end (`ffi.log`) | 1 passed |
| G1 regression test `g1_recovery_equivocation_repaired_by_burning_the_leaf` | passes |
| Negative control M1: the option ignored (`mutation-M1-*.log`) | the test fails at the burn open (line 69) |
| Negative control M2: a digest wins over the burnt mark (`mutation-M2-*.log`) | the test fails when the backup comes back (line 93) |
| CLI (`cli-check.log`) | plain `status` refuses with Equivocation; `status --burn-equivocating-leaves` burns leaf 0 and names both digests; the next recovery signature takes leaf 1; with the old backup restored again leaf 0 stays burnt |

The pre-fix reproduction (`g1_recovery_equivocation_disables_recovery_for_good`) passed at B
(`results/2026-12-06-b16c05d/`). It cannot run against the fix, whose open succeeds with the option, and the inverted
test cannot compile against B, which has no such option: the mutations above stand in for running it before the fix.
