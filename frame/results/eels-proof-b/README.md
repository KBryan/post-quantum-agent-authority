# Strategy B on proof frames: cases and prefixes (EELS `forks/bogota` @ `ab54779a2`)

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

## Prefixes: exact declared limits under B against p99.99 under A (ticket 3)

```sh
<eels>/.venv/bin/python frame/eels_proof_b.py --measure --results frame/results/eels-proof-b
```

`eels-proof-b-prefix.csv`, recorded 2026-12-14 on the same EELS checkout. The samples are those of
`eels_proof.py` (nonces 1–7 at H5, 1–8 at H10; leaf `q = K·n + n mod K`). Each transaction is signed
once, run at a probe proof limit to find `needed`, then included **with the same bytes at exactly
`needed`**. The VERIFY limit is in `D`, so it is fixed before signing: one calibration transaction
gives 6,298, and a transaction declaring exactly 6,298 is included (VERIFY gas does not depend on the
signature). Prefix = `needed` + 6,298, as the mempool counts it. Strategy A's p99.99 rows are from
`../eels-proof-4ac9c0fd/` (prefix = p99.99 proof limit + 6,000).

| LMS | Sig bytes | `needed` (B samples) | B prefix | Samples ≤ 100k [TEST] | Share ≤ 100k, estimated [ARITH] | B tx gas, exact limit [TEST] | A p99.99 prefix | A p99.99 tx gas |
|---|---|---|---|---|---|---|---|---|
| H5/W1 | 8,688 | 93,587–99,758 | 99,885–106,056 | 1 / 7 | 1.93% | 583,648 | 112,400 | 581,600 |
| H5/W2 | 4,464 | 83,863–92,674 | 90,161–98,972 | 7 / 7 | **89.06%** | 313,312 | 106,715 | 311,264 |
| H5/W4 | 2,352 | 150,315–170,340 | 156,613–176,638 | 0 / 7 | 0% | **218,918–238,943** | 200,318 | 260,568 |
| H10/W1 | 8,848 | 97,152–102,759 | 103,450–109,057 | 0 / 8 | 0.018% | 593,888 | 114,721 | 591,840 |
| H10/W2 | 4,624 | 84,501–93,297 | 90,799–99,595 | 8 / 8 | **72.39%** | 323,552 | 108,979 | 321,504 |
| H10/W4 | 2,512 | 152,553–164,598 | 158,851–170,896 | 0 / 8 | 0% | **223,716–235,761** | 202,645 | 265,443–265,455 |

The estimate fits `needed = a + b × chain hashes` per set on the B samples (265.9–267.4 gas per hash,
largest residual 25–38 gas) and applies it to the seeded distribution of chain hashes that
`eels_proof.py` uses for its p99.99 bound (200,000 digests). A signature fits when
`a + b × hashes (+ residual) ≤ 100,000 − 6,298`; with and without the residual the shares agree to
four decimals. With 7–8 samples per set, the measured counts are consistent with the estimates but do
not pin them down.

**What this shows:**
- **The hypothesis holds only for W2, and only partly.** With the p99.99 margin gone, most W2
  signatures fit 100,000 (an estimated 89% at H5, 72% at H10); W1 almost never does, and W4 never
  does (its smallest prefix is 156,613).
- **The share is the same as strategy A's with a 94,000 proof limit** (89% and 72%,
  `frame/README.md`): B's budget for the proof, 100,000 − 6,298 = 93,702, is almost the same. So B
  does not get more signatures under 100k. What changes is what happens to the others:
  - under A, a signature that needs more than its declared limit is invalid, and its leaf is spent;
  - under B, the wallet learns after signing whether the signature fits. One that does not is still
    valid at any higher limit, so it can go to a node with a larger budget (Nethermind's default is
    300,000) or directly to a builder, and the leaf is not wasted. Getting a transaction into a 100k
    public mempool still takes another leaf when the first signature does not fit, as under A.
- **B is cheaper where execution sets the price.** At W4, declaring exactly `needed` costs 218,918–
  238,943 per transaction, against 260,568–265,455 for A at p99.99 (8–16% less). At W1 and W2
  the calldata floor sets the price, and B costs exactly 2,048 gas more than A: the 32-byte cap at
  64 gas per byte.
- **Fee bumps cost no leaf under B** (ticket 2's cases), at either budget.

Not measured: W8 (no cap discussed fits it); a node's admission of these prefixes (ticket 5, geth);
signer-side behaviour (the Rust signer has no v3 encoder).
