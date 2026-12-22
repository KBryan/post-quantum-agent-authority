# A hidden rotation under commit-reveal frames, on EELS

Recorded 2026-12-20 with `frame/commit_reveal.py`. Analysis: [`docs/hidden-rotation-study.md`](../../../docs/hidden-rotation-study.md).

- **Client:** EELS PR #4209 @ `23830a199` with the five patches of `frame/eels-patches/`. The fifth, `eip8209`, is our prototype of
  EIP-8209 as merged on 2026-10-20. It is not an upstream implementation.
- **Since 2026-12-22 the EIP's text is the `bound` rule** (EIPs #13000). `eip8209` and "the merged text", here and in the patch,
  mean the text of 2026-10-20. The rule names, the patch and the results are unchanged.
- **Result:** 26 of 26 scenarios, 104 of 104 steps as expected [TEST]. The four with two `REVEAL` frames were added on
  2026-12-21; the first 22 are unchanged.
- **Frame modes** are 5 (`COMMIT`) and 6 (`REVEAL`), as merged. EIPs #12869 (open) would make them 6 and 7.
- **The patch does not disturb other transactions:** with it, `lean_account_run.py eels` gives a file identical to
  `results/lean-account/eels.json` (111/111), and `eels_identity_vectors.py` passes 38/38.
- **The commitment hash is computed twice,** by the harness with `frame/txid.py` and by EELS. They must agree for a reveal to land.

| Rule | Scenarios | What they show |
|---|---|---|
| `eip8209`, the text of 2026-10-20 | 3 | a call without a proof works; the rotation does not, with or without its proof |
| `proofs`, reveals may carry proofs | 3 | the rotation works, but an observer can use up its commitment in two ways |
| `bound`, the commitment also covers the claims (the current text) | 16 | both attacks fail; timing, replay, copied commitments, escrow, guessing |
| `frames` and `bound`, two `REVEAL` frames | 4 | one commitment per frame lets an observer land the second frame alone; one per transaction refuses it |

One scenario under `bound` is a control with a public rotation, where the thief goes first.

"Refused" means the transaction is invalid. EELS's transition tool skips it. A real block that held it would be invalid.

## Reproduce

```sh
# EELS as in frame/README.md, patches in the order eips12958, eips12966, eips12919, c1f411a6, eip8209
<eels>/.venv/bin/python frame/commit_reveal.py --results DIR
```
