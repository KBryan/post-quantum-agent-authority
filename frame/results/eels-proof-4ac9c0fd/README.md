# LMS under proof frames, EIP-8141 `4ac9c0fd` floor (EELS PR #4167)

Recorded 2026-12-10 with `frame/eels_proof.py`, unchanged, from the `PqaaProofAccount` and
`LmsProofVerifier` bytecode in `frame/out` on `main`.

- EELS: `ethereum/execution-specs` PR #4167 @ `bc50ba3c0` ("EIP-8141 - price every encoded
  frame byte at the floor"). Its base is `forks/bogota` @ `ff8319abe`. The PR was **open, not
  merged**, when this was recorded.
- It implements the `4ac9c0fd` floor: `FRAME_TX_INTRINSIC_COST + 64 × sum(len(rlp(frame)))`,
  with the per-frame and value costs on the standard side only.

The same script on `forks/bogota` @ `ff8319abe` (without the PR) reproduced
`frame/results/eels-proof-frames.csv` and `eels-proof-negative.csv` byte for byte.

Against that run, only `tx_gas` changes, and only in the floor-bound rows: every W1 and W2 row
at a declared limit is 2,049 gas lower. Probe rows (execution-bound at the probe limit), W4 and
W8 are unchanged. The negative cases are unchanged.
