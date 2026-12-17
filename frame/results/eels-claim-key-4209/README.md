# LMS claim designs A and D on the EIP-8141 17e50434 claim format (EELS PR #4209)

Recorded 2026-12-17 with `frame/eels_claim_key.py`, from `LmsClaimVerifierA`, `LmsClaimVerifierD`
and `PqaaClaimAccount` in `frame/out` on branch `research/lms-direct-key`. Study and results:
`specs/lms-direct-key-claim.md`.

- EELS: `spencer-tb/execution-specs` `feat/frames-40-byte-sig-hash` @ `23830a199`, which is
  `ethereum/execution-specs` PR #4209, **open, not merged**. It implements EIPs #12931
  (length-prefixed claims, `HASCLAIM` over memory, `TXPARAM(0x10)`, the 40-byte signature hash)
  with the SHAKE256/320 hash of EIPs #12954, also open.
- Files:
  - `claim-key-frames.csv`: 720 rows. The probe pass covers 4 (design, m) × 16 sets × 7–8
    samples. The declared-worst-case pass covers all 8 variants.
  - `claim-key-negative.csv`: the 17 soundness cases.
  - `summary.txt`: output of `frame/claim_key_summary.py`.

```sh
git clone -b feat/frames-40-byte-sig-hash https://github.com/spencer-tb/execution-specs eels-4209   # @ 23830a199
(cd eels-4209 && uvx uv@latest sync)
python3 frame/build.py
eels-4209/.venv/bin/python frame/eels_claim_key.py --results frame/results/eels-claim-key-4209   # about 2 minutes
python3 -I frame/claim_key_summary.py frame/results/eels-claim-key-4209 > frame/results/eels-claim-key-4209/summary.txt
```
