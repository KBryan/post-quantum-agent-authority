# G4-a: bind a rotation key's n0 at its first signature (Phase 8 stage 2)

Raw output for commit `3f7b612` on `fix/g4-bind-n0-at-first-signature` (stacked on G1-a, PR #59); B = `b16c05d`.
Versions: `env.txt`; commands: `commands.txt`. Machine paths replaced by `<scratch>` and `~`.

| Run | Result |
|---|---|
| `cargo fmt --check`, `clippy -D warnings` | pass |
| `cargo test --release` (`test.log`) | 136 passed, 0 failed (135 on G1-a; +1 unit test: v5 n0 encoding and merge) |
| Kill boundaries (`kill.log`) | 3 passed |
| FFI end to end (`ffi.log`) | 1 passed |
| G4 regression test `g4_rotation_key_binds_n0_at_its_first_signature` | passes |
| Negative control M1: no n0 mismatch check | the test fails at the keygen-bound key's refusal (line 187) |
| Negative control M2: the primary's n0 wins the merge | the test fails after the primary is rolled back (line 212) |
| CLI (`cli-check.log`) | an unbound key refuses without `--n0`, signs leaf 0 for nonce 7 with `--n0 7`, then refuses `--n0 6`; `pubkey` and `frame-rotate-data` show n0 = 7 |

The pre-fix reproduction (`g4_wrong_n0_cannot_be_corrected_after_first_signature`) passed at B
(`results/2026-12-06-b16c05d/`); the inverted test uses API the old store lacks, so the mutations stand in for running
it before the fix.
