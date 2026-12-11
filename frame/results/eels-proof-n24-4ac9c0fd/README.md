# SHA-256/192 LMS under proof frames, EIP-8141 `4ac9c0fd` floor (test-only)

Ticket 3 of `specs/lms-sha256-192-measurement.md`. Recorded 2026-12-10 with
`frame/eels_proof.py --n24`, using `yul/LmsProofVerifierN24.yul` (`frame/out`, built by
`frame/build.py`) and the unchanged `PqaaProofAccount`.

- EELS: `ethereum/execution-specs` PR #4167 @ `bc50ba3c0`, the same checkout as
  `../eels-proof-4ac9c0fd/`. On it, `frame/eels_proof.py` without `--n24` reproduced
  `../eels-proof-4ac9c0fd/eels-proof-frames.csv` and `eels-proof-negative.csv` byte for byte,
  before and after the `--n24` change.
- Parameter sets: RFC 9858 `LMS_SHA256_M24_H5/H10` × `LMOTS_SHA256_N24_W2/W4/W8`. W1 is left out,
  because no independent implementation was available to check it.
- Verifier correctness: `contracts/test/LmsMemN24Differential.t.sol` fuzzes the Yul LMS code
  against `LmsVerifierN24.sol`, which is checked against RFC 9858 Appendix A, `frame/lms.py`
  and hbs-lms (`LmsN24.t.sol`, `rust/tests/lms_n24.rs`).
- All four negative cases behave as for N32: the control is included, and the other three are
  rejected (`eels-proof-negative.csv`).

Transaction gas, N32 (`../eels-proof-4ac9c0fd/`) against N24 (this directory) [EELS]:

| LMS | Sig bytes N32 → N24 | p99.99 limit, tx gas N32 → N24 | Worst-case limit, tx gas N32 → N24 | What binds |
|---|---|---|---|---|
| H5/W2 | 4,464 → 2,584 | 311,264 → 190,944 | 311,264 → 190,944 | calldata floor |
| H10/W2 | 4,624 → 2,704 | 321,504 → 198,624 | 321,504 → 198,624 | calldata floor |
| H5/W4 | 2,352 → 1,384 | 260,568 → 205,627–205,651 | 356,434 → 273,740–273,764 | execution |
| H10/W4 | 2,512 → 1,504 | 265,443–265,455 → 209,764–209,776 | 361,513–361,525 → 277,800–277,812 | execution |
| H5/W8 | 1,296 → 784 | n/a | 2,379,722–2,379,734 → 1,824,918 | execution |
| H10/W8 | 1,456 → 904 | n/a | 2,384,474 → 1,829,229–1,829,241 | execution |

- **The cheapest set changes.** For N32, W4 is cheapest (265k at p99.99). For N24, W2 is
  cheapest: 198,624 at H10, set by the calldata floor. The W2 saving is exactly
  64 × 1,920 fewer bytes = 122,880 gas.
- **H10/W4:** 21% cheaper at p99.99 (−55.7k) and 23% cheaper at the worst case (−83.7k).
- **100k validation cap:** N24/W2's p99.99 prefix (proof limit + 6,000) is 85,977 at H5 and
  88,288 at H10, under 100k. No N32 set fits. The worst-case prefix (115,509 and 117,980) does
  not fit, so a signature above p99.99 costs its leaf, as for N32.
- Cost per chain hash on EELS is unchanged (266.8–267.5 gas, from the fits in the run log), so
  the saving comes from fewer chains and fewer bytes, not cheaper hashes.
