# The replacement matrix under EIP-8141 `c1f411a6`

Recorded 2026-12-20 with `frame/proof_replacement.py`. **25 of 26 cases matched the written expectation** [TEST]. The
exception is case 17, as in the run of 2026-12-18: the expectation for strategy B's digest is wrong there, not the digest.

- **The 24 earlier cases give the same table as before,** in every column, with the same client outcomes.
- **Two new columns:** `M2`, the transaction hash, and `PH`, the payload hash that peers use. In every proof-only change
  (2, 2c, 2d, 3, 6) `M2` stays and `PH` changes. This includes the invalid proofs (2d, 3).
- **Two new cases:** `ELIDED_FLAG` on a complete frame (19) and a stripped proof (20). EELS refuses both when decoding. The
  stripped form has the transaction hash of the real transaction, so that hash alone does not show that a proof was seen.
- **`ots-reuse.json`:** the same result, no forgery in 20,000,000 tries.
- Client: the EELS build of [`../eels-claim-z-c1f411a6/README.md`](../eels-claim-z-c1f411a6/README.md).
- The RLP-M, RLP-74 and SSZ columns show what those rules would give for the same fields. They are not current master.

`PQAA_RULES=d2bd6d42` on the older EELS still writes `../phase9-identity/` byte for byte.
