# G5 reproduction (Phase 8 stage 2, Step 1)

Raw output for `frame/eels_phase8_g5.py`, `frame/nethermind_g5.py` and `tla/RecoveryRace.tla` at H = M = `9715ff3`
(B = `b16c05d`). Versions and hardware: `env.txt`; commands and budgets: `commands.txt`. Machine paths are replaced
by `<scratch>` and `~`.

| Run | Result |
|---|---|
| EELS, 5 cases (`eels_phase8_g5.log`) | 5/5 as expected. G5: 32 lost races, recovery leaves 0 of 32 left, attacker nonces 222 of 256 left, operational tree unchanged, `n0` = floor = 0 |
| Nethermind `cases` (`nethermind/g5-cases.json`) | 5 cases, 212 transactions (106 included): every outcome, frame status, execution and state gas, event, storage slot and nonce agrees with EELS. Pool refusals: "nonce too low" (103), "validation prefix frame reverted" (3: the q = 32 rotation, the attacker's leaf past its tree in the control, the K = 1 signature) |
| Nethermind `race` (`nethermind/g5-race.json`) | Each step accepted by the pool, each valid on EELS alone; after each, only the latest bid is pending: owner (leaf 0) → attacker (leaf 4) → owner (leaf 1) → attacker (leaf 4 again) |
| TLC `RR_G5` | `RecoveryUsable` violated, 11 distinct states, trace 9 |
| TLC `RR_Rebid` | `RecoveryUsable` violated, 28 distinct states, trace 10 |
| TLC `RR_Bound` | holds (with `Progress`), 15 distinct states, depth 12 |
| TLC `RR_Rebid_Bound` | holds (with `Progress`), 51 distinct states, depth 18 |

EELS has no mempool: there the attacker winning each race is modelled by block order. The Nethermind `race` run shows
the replacement itself in one client's pool; it is a policy observation, not a consensus rule.
