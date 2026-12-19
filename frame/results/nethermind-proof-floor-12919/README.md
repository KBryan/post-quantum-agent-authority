# leanSPHINCS and LMS transfers at 48 gas per proof byte (EIPs #12919), on Nethermind

Recorded 2026-12-19 with `frame/nethermind_proof_floor.py`. **37/37 as expected** [TEST].

- **Client:** a local merge, not a published build: NethermindEth/nethermind master `888e47a1` with open PR
  #17051 @ `d0304560` (clean merge, git tree `1c02c1dd62069fc67591a7474ec446fc8e97cef2`; image `sha256:f008dc4f95dcd2abcb27771272d1416132b884e5aafc355eaede6b535b2e2ef8`).
- **Rules:** intrinsic 9,000, floor 64 gas per frame byte, 48 for a protocol verifier's proof, as EIP-8141
  `cb3cde07`. The pool's verify budget is 300,000; the EIP's `MAX_VERIFY_GAS` is 100,000.
- `plan.json` holds the signed transactions and expected gas [ARITH], written before the node started.
  `nethermind-proof-floor.json` holds what the node returned [TEST].

| Transaction | Execution side | Floor | Charged [TEST] |
|---|---|---|---|
| leanSPHINCS transfer | 131,973 | 289,800 | **289,800** |
| leanSPHINCS call, 68 B | 126,341 | 294,280 | **294,280** |
| The transfer plus a 5,646-byte proof to a contract verifier | 233,520 | 657,864 | **657,864** |
| LMS H5/W2 (D, key in code) | 179,778-235,047 | 306,344 | **306,344** |
| LMS H10/W2 (D, key in code) | 183,793-239,863 | 316,584 | **316,584** |
| LMS H5/W4, exact limit (A and D, 4 samples) | 205,044-209,248 | 171,176-173,224 | **205,044-209,248** |
| LMS H10/W4, exact limit (A and D, 4 samples) | 200,245-207,119 | 181,416-183,464 | **200,245-207,119** |
| LMS H10/W4, worst-case limit (A and D) | 354,236-359,110 | 181,416-183,464 | **354,236-359,110** |

Execution side = intrinsic + the frames' gas from the receipt. Design A with W2 is in the JSON (+2,048).

- The extra contract-verifier frame adds 368,064 = 64 x 5,751 bytes: its proof is not discounted.
- All 16 worst-case LMS rows equal the EELS rows of `eels-claim-z-4209-12958-12966`, which has no 48 rate.
- leanSPHINCS is refused at a proof limit of 21,299 and with one signature bit flipped.
- "Exact limit" is a wallet that counts chain hashes and raises the limit until it covers the signature. Each
  step changes the message, so the search favours cheap signatures. Two nonces per set: not a distribution.
- Not run: sponsored recovery, admission at 100,000, the p99.99 limit, any other client.

Reproduce (an EELS venv with `py_lean_pq`): `prepare`, the `docker run` line it prints, then `run`.
