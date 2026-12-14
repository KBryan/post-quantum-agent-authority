# One leanSPHINCS transaction under proof frames, EIP-8141 `2a8d5a46` (EELS PR #4175)

Recorded 2026-12-13 with `frame/eels_leansphincs.py`, for comparison with the LMS rows of
`../eels-proof-4ac9c0fd/`.

- EELS: `ethereum/execution-specs` PR #4175 @ `58842f9be` ("EIP-8141 - update leanSPHINCS
  parameters", by gurukamath). The PR is **open, not merged**, and is a draft until EIPs PR #12912
  merges (it merged on 2026-12-11 as `2a8d5a46`). Its base includes the `4ac9c0fd` floor
  (execution-specs PR #4167, `8e378e1ca` on `forks/bogota`). leanSPHINCS comes from
  `py-lean-pq==0.23.0b3`, which the PR cross-checks against ethereum/lean-sphincs `e03316d`.
- `forks/bogota` itself (`c6b189512`, 2026-12-12) still has the `1f9cc159` verifier (32-byte key,
  7,740-byte signature, 13,200 gas), so this could not be run on a merged branch.

Transaction: one account, nonce 1, frames as in `eels_proof.py` with the LMS verifier swapped for
`LEANSPHINCS_VERIFIER` (`0x81a3`):

| Frame | Mode | Declared limit | Data |
|---|---|---|---|
| 0 | PROOF | 21,200 / 21,299 / 21,300 | `keccak256(pk)` ‖ 0 ‖ pk (36 B) ‖ signature (5,646 B): 5,746 B |
| 1 | VERIFY | 6,000 | none: `HASCLAIM(0x81a3, stored key, TXPARAM(0x08))`, then `APPROVE` |
| 2 | SENDER | 30,000 | an ETH transfer of 1 wei, or a call with 68 bytes of data |

Results [TEST, EELS PR #4175] (`eels-leansphincs.csv`):

| Proof limit | SENDER | Frame RLP bytes (proof / VERIFY / SENDER) | Result | Tx gas | `12,000 + 64 × bytes` |
|---|---|---|---|---|---|
| 21,200 | transfer | 5,781 / 14 / 34 | rejected: "proof frame claim does not hold" | — | 385,056 |
| 21,299 | either | as above | rejected, same error | — | — |
| 21,300 | transfer | 5,781 / 14 / 34 = 5,829 | included | **385,056** | 385,056 |
| 21,300 | call, 68 B | 5,781 / 14 / 104 = 5,899 | included | **389,536** | 389,536 |

- **The floor sets the price**, exactly: tx gas equals `12,000 + 64 × sum(len(rlp(frame)))` in both
  included cases. The standard side (proof frame 21,300 + VERIFY 2,242 + SENDER 3,000 plus intrinsic
  and per-frame costs) is far below it.
- **The proof frame needs 21,300, not 21,200** [TEST]: 21,299 fails. The frame's own limit pays
  the warm access to the verifier (`GasCosts.WARM_ACCESS`, 100) before the verifier's 21,200
  (`vm/frame_interpreter.py`, the proof-frame function, at `58842f9be`) [INSP]. ethereum-magicians
  #204 declared 21,300 too.
- **A leanSPHINCS prefix is 27,300 here** (proof 21,300 + VERIFY 6,000), far below 100,000. #204's
  prefix of 71,300 (proof 21,300, expiry 10,000, validate 40,000) is its own account's choice.
- The account's VERIFY frame uses 2,242 gas. The proof frame is charged its declared limit (21,300),
  as LMS proof frames are.

Against the earlier arithmetic (`docs/feedback-brief.md` §3, at `1f9cc159` with the `4ac9c0fd`
floor): the proof frame's data was `key || msg || signature` = 64 + 7,740 = 7,804 B and is now
64 + 5,682 = 5,746 B, 2,058 B less. 64 × 2,058 = 131,712, and 516,768–521,248 [ARITH] minus that
gives 385,056–389,536, which is what EELS charges. The proof grows by the 36-byte public key, which
the claim no longer carries; the claim keeps 32 bytes (`keccak256(pk)`), so subtracting
7,772 − 5,682 = 2,090 B would overstate the saving by 32 bytes (2,048 gas).

Reproduce:

```sh
git clone https://github.com/ethereum/execution-specs eels-4175
(cd eels-4175 && git fetch origin pull/4175/head:pr4175 && git checkout 58842f9be && uvx uv@latest sync)
eels-4175/.venv/bin/python frame/eels_leansphincs.py --results frame/results/eels-leansphincs-4175
```

Not verified here: the signature itself against the EIP's reference (the PR does that); any client
other than EELS (#204 reports the same verifier gas and inclusion on geth `hegota-devnet-0`).
