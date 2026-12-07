# S1b fix (Phase 8 stage 2, Step 2, continued)

Follows `results/2026-12-06-07e5da3/` (S1). Owner decision: B and RB refuse every ARBITRARY entry after entry 0.
Head `47da3ff` (fix `6c0acce`, case names `1e3a22c`, test helper `47da3ff`). Tool versions as in
`../2026-12-06-07e5da3/env.txt`; Nethermind node `master-71667a0` on port 8546, 2026-12-07T02:33:13Z to 2026-12-07T02:34:22Z.
Every run was in a disposable worktree.

| Run | Bytecode | Result |
|---|---|---|
| `negative-control/` `eels_phase8_s1.py` from `6c0acce` | `07e5da3` (S1 fix only) | 4 failures, exactly the B and RB explicit-`msg` cases (S1b); every other case passes |
| `after-fix/` EELS frame + negative, strategy B, rotation (43), rotation B (42), Phase 5 review (18), S1 (22), Rust signer end to end | `47da3ff` | All pass |
| `nethermind/` `send`+`compare` (14 tx), `negatives` (49), `rotation` (43), `rotation --strategy b` (42), `sponsor-sig` | `47da3ff` | Agree with EELS; no disagreements |

**Gas** against the committed reference CSVs: +59 on all 178 VERIFY figures (A and R carry the S1 check, B and RB
the S1b check; both cost the same with one entry). One exception: `b_signature_entry_appended__control_resigned`,
+8,922, whose transaction now appends a protocol-validated secp256k1 entry.

**Not run.** The S1 and S1b cases on Nethermind (no harness); `nethermind_engine.py`, `sponsor-cap`, `sponsor-state`.
An earlier attempt at `6c0acce` failed in `eels_rotation_b` (a test-helper bug, fixed in `47da3ff`) and its
Nethermind commands did not start (shell quoting); it is not reported.
