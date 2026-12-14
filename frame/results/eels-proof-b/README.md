# Strategy B on proof frames: cases (EELS `forks/bogota` @ `ab54779a2`)

Recorded 2026-12-14 with `frame/eels_proof_b.py` (ticket 2 of `specs/proof-frame-strategy-b.md`), from
`PqaaProofAccountB`, `PqaaProofAccount` and `LmsProofVerifier` in `frame/out` on this branch.
EELS `ethereum/execution-specs` `forks/bogota` @ `ab54779a2` (includes the `4ac9c0fd` floor,
`8e378e1ca`), implementing EIP-8141 `2a8d5a46` for everything used here. On the same checkout,
`frame/eels_proof.py` reproduces `../eels-proof-4ac9c0fd/` byte for byte.

```sh
<eels>/.venv/bin/python frame/eels_proof_b.py --results frame/results/eels-proof-b
```

**47 of 47 cases behave as expected** (`eels-proof-b-cases.csv`) [TEST]. Every signature is made over
the Python digest (`frame/strategy_b_proof.py`) before the transaction exists, so each inclusion
also shows the Yul `D` equals it.

## Same bytes, several fees and proof limits

One signature per account (leaf `q = 8`, nonce 2), the same LMS bytes in every row; each row is its
own block from the same pre-state. `needed` is the smallest proof limit that admits the signature,
from a tracer.

| LMS | Case | Result | Tx gas |
|---|---|---|---|
| H5/W2 | probe limit 600,000; `max_fee` = cap, = cap / 2; priority fee 7 | included ×3 | 702,395 |
| H5/W2 | proof limit = `needed` (87,838); = `needed` + 1,000 | included ×2 | 313,312 (floor) |
| H5/W2 | proof limit = `needed` − 1 | rejected: "proof frame claim does not hold" | — |
| H5/W2 | proof limit = `needed` again | included | 313,312 |
| H10/W4 | probe limit; `max_fee` = cap, = cap / 2; priority fee 7 | included ×3 | 671,139 |
| H10/W4 | proof limit = `needed` (172,578); = `needed` + 1,000 | included ×2 | 243,717; 244,717 |
| H10/W4 | proof limit = `needed` − 1 | rejected: "proof frame claim does not hold" | — |
| H10/W4 | proof limit = `needed` again | included | 243,717 |

A limit that is too low makes the transaction invalid and consumes nothing, and the same bytes are
included once the limit is raised: no leaf is spent. Under strategy A the limit is signed, so the
same mistake costs the leaf.

## Refusals (H5/W2), each with a control where one can exist

| Case | Result |
|---|---|
| `max_fee` = cap + 1 | rejected: VERIFY frame failed |
| Changed after signing: SENDER execution limit, state limit, target, value, data; VERIFY cap; VERIFY limit; a frame added; a blob hash added | each rejected: VERIFY frame failed; each control (the same change, re-signed) included |
| Proof padded by 32 bytes after signing | rejected: proof frame claim does not hold |
| Proof padded by 32 bytes and signed so | rejected by `LmsProofVerifier` itself (it takes exactly the signature's length), so no included control exists; the verifier refuses padding before `D`'s length word is reached |
| An extra proof frame to another contract verifier (one that accepts anything) | rejected: VERIFY frame failed (proof-frame rule) |
| A second proof frame to the stored verifier (a valid claim of another LMS key) | rejected: VERIFY frame failed (proof-frame rule) |
| An extra secp256k1 proof frame (a sponsor's claim over the canonical hash) | included (protocol verifiers are allowed) |
| A leaf from another window; a corrupted signature | rejected: proof frame claim does not hold |
| A valid claim for another nonce | rejected: VERIFY frame failed |
| Signed for one account, sent from another holding the same key | rejected: VERIFY frame failed (`D` commits the sender) |
| Sent on chain id 2 | rejected by the protocol: `INVALID_CHAINID` |
| A strategy-A claim on `PqaaProofAccountB`; a v3 claim on `PqaaProofAccount` | each rejected: VERIFY frame failed; the strategy-A claim on `PqaaProofAccount` (control) included |

`mode` and `flags` changes are covered by the self-test of `strategy_b_proof.py` only: no other value
keeps this test transaction valid on EELS (as for v2, `../../STRATEGY_B.md`).

## Cost seen here

The B account's VERIFY frame uses **6,298 gas** with three frames (4,529 for `PqaaProofAccount`):
+1,769 for the cap check, the proof-frame rule and `D`. It adds 439 with a fourth frame (an extra
SENDER frame), 467 with a sponsor's proof frame, 83 with one blob hash, and 9 with one byte of SENDER
data. The declared VERIFY limit here is a generous 12,000; ticket 3 measures every parameter set and
declares it tightly, since the mempool counts the declared limit.

Not done here (ticket 3): the per-signature prefixes for every parameter set, against strategy A's
p99.99 prefixes. The two rows above are single signatures, not a distribution.
