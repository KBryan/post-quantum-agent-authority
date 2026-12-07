# G5 option 3 design: TLC runs of tla/RecoveryDrec.tla

Seven new configurations (`tla/README.md` §18, `docs/phase8-g5-option3-design.md` §6), run in a detached worktree at
`111b8d7`. Raw output in `tla/`, its table in `tla/SUMMARY.md`; commands in `commands.txt`, versions in `env.txt`.
All [MC]: bounded, not proofs. The same `.out` files are committed under `tla/results/` as these new configurations'
reference output (mandate §2.3); no existing reference file or row changes.

| Config | Expected | Result |
|---|---|---|
| `RD_NonceFree`, `RD_NonceFree_L`, `RD_NonceFree_TwoSigs` | hold | hold (36, 78, 87 distinct states) |
| `RD_Can_LateRotation` | canary reached | reached, trace 10 |
| `RD_Bug_NoEpoch` | `NoStaleRotation` violated | violated, trace 8 |
| `RD_Canonical`, `RD_Canonical_Rebid` | `RecoveryUsable` violated | violated, traces 4 and 7 |

An earlier run of the same model in the branch's worktree gave the same verdicts; two violation runs stopped at a
different counterexample (TLC, two workers): `RD_Bug_NoEpoch` trace 7, `RD_Canonical_Rebid` 63 distinct states.
