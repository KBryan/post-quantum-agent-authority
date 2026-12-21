# Sponsored recovery at #12845 @ 1d62dd5e: the plan, not a run

`PQAA_RULES=1d62dd5e python3 frame/nethermind_recovery_floor.py prepare --spaceneth ... --run-dir DIR` on 2026-12-21,
then `check-reference --run-dir DIR`. The same 24 cases as
[`frame/results/nethermind-recovery-floor-12919/`](../../frame/results/nethermind-recovery-floor-12919/README.md), on the
same fixture (`frame/yul/RecoveryFixture.yul`, which holds any claim in its code). leanSPHINCS is lean-sphincs 27c690a:
a 40-byte key and claim msg, the wide signature hash signed unpadded, a 6,772-byte signature and a 23,600 limit. No
client implements these rules, so nothing here has run. Every gas figure is ARITH. The LMS limits come from EELS rows
measured under `c1f411a6` and were not re-measured.

**`reference.json`: 24/24 as expected** [TEST]. Each transaction against #12845's own decoder and hashes
(`frame/treehash_builder.py`'s `verify_tx`): every row has the reference's transaction hash, and every leanSPHINCS and
secp256k1 proof verifies, except the corrupt recovery proof and the sponsor proofs by another key. That checker does not
evaluate contract verifiers, so each LMS recovery proof (design D) is checked with `frame/lms.py`'s `verify_hss`
(RFC 8554) over the signature hash, with the public key taken from the claim key: all verify but the corrupt one.

| Case (sponsored = the sponsor pays, account drained) | proof limit | declared prefix | floor | at `c1f411a6` |
|---|---|---|---|---|
| leanSPHINCS, sponsored | 23,600 | 30,700 | 373,400 | 305,592 |
| leanSPHINCS, funded, self-paid | 23,600 | 24,600 | 357,096 | 294,152 |
| secp256k1, sponsored | 3,100 | 10,200 | 50,440 | 37,320 |
| LMS H10/W2, exact limit, sponsored | 88,318 | 95,418 | 345,304 | 332,376 |
| LMS H10/W4, exact limit, sponsored | 146,237 | 153,337 | 210,136 | 197,208 |

The floor is what the transaction is charged when it binds, before 293,760 state gas for the rotation's three new
slots. The base chainspec was `frame/results/nethermind-c1f411a6/proof-floor/chainspec.json`, so only `plan.json` and
`reference.json` are kept.
