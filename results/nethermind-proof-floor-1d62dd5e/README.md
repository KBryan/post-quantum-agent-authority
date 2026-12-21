# leanSPHINCS and LMS transfers at #12845 @ 1d62dd5e: the plan, not a run

`PQAA_RULES=1d62dd5e python3 frame/nethermind_proof_floor.py prepare --spaceneth ... --run-dir DIR` on 2026-12-21.
leanSPHINCS is lean-sphincs 27c690a: a 40-byte key and claim msg, the wide signature hash unpadded, a 6,772-byte
signature and a 23,600 limit (23,500 for the verifier and 100 for the warm access). No client implements these rules,
so nothing here has run. Every expected gas figure is ARITH, and the LMS rows were not checked against EELS (those
gas figures were measured under other rules).

Checked offline with #12845's own decoder and hashes (`treehash_builder.verify_tx`): every row has the reference's
transaction hash, every included leanSPHINCS proof verifies with the upstream 27c690a code, and the corrupt
signature does not. That checker does not evaluate proofs to contract verifiers (LMS, ACCEPT_ALL).

| leanSPHINCS case | expect | floor = expected gas |
|---|---|---|
| transfer | included | 352,744 |
| call, 68 B | included | 357,096 |
| transfer + same-length proof to a contract verifier | included | 795,880 |
| limit 23,599, 23,500; call at 23,599; corrupt signature | refused | — |

The base chainspec was `frame/results/nethermind-c1f411a6/proof-floor/chainspec.json`, so only `plan.json` is kept.
