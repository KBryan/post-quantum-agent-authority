# S1 fix (Phase 8 stage 2, Step 2)

Raw output for the S1 reproduction (`821c064`) and fix (`07e5da3`); B = `b16c05d`. Versions: `env.txt`; commands
and budgets: `commands.txt`. Machine paths replaced by `<scratch>` and `~`.

| Run | Bytecode | Result |
|---|---|---|
| `before-fix/` EELS suites + `eels_phase8_s1.py` | pre-fix | All pass; every reference CSV under `frame/results/` reproduced byte for byte. `eels_phase8_s1.py` 22/22 asserting S1 and S1b |
| `negative-control/` fixed assertions | pre-fix | `eels_phase8_s1.py` 10 failures, `eels_phase5_review.py` 3 failures (A1 ×2, R6): exactly the S1 cases; all controls pass |
| `after-fix/` EELS frame + negative, strategy B, rotation (43), rotation B (42), Phase 5 review (18), S1 (22), Rust signer end to end | fixed | All pass. Outcome files `eels-rotation.csv` and `eels-rotation-b.csv` unchanged; only gas columns changed |
| `nethermind/` `send`+`compare` (14 tx), `negatives` (49), `rotation` (43 cases, 66 tx), `rotation --strategy b` (42, 54 tx), `sponsor-sig` | fixed | Agree with EELS everywhere; no disagreements |

**Gas** (after-fix CSVs against the committed reference CSVs): **+59** on every VERIFY frame, all four accounts, every
parameter set (178 VERIFY gas figures across the six CSVs, all +59). One other change, +4,140, is
`b_signature_entry_appended__control_resigned`, whose transaction changed in this PR (an explicit-`msg` entry is
appended instead of an empty-`msg` one). Transaction gas changes by the same +59.

**Not run.** The new S1 cases on Nethermind (no harness sends them); `nethermind_engine.py` scenarios and
`sponsor-cap`/`sponsor-state` (each needs its own node setup; S1 changes only VERIFY code, which `negatives` and
`rotation` exercise).

`after-fix/frame-results/rust-signer-e2e.json` also differs from the reference in key ids, paths and signatures (fresh
keys per run) and in an `insecure_no_witness` field that the current `pqaa status` prints and the reference, recorded
at `18653ea`, lacks. Neither comes from S1.
