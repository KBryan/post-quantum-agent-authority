# LMS claim accounts on EELS, under EIP-8141 `c1f411a6`

Recorded 2026-12-20 with `frame/eels_claim_z.py`. Controls 8/8, negative cases 17/17 and 24/24 as expected, 720 rows
measured [TEST].

- **Client:** EELS PR #4209 @ `23830a199` with the four patches of `frame/eels-patches/`, applied in this order:
  `eips12958`, `eips12966`, `eips12919`, `c1f411a6`. The patches are ours; no published EELS follows these rules.
- **The patched EELS is checked against the upstream vectors:** `frame/eels_identity_vectors.py` passes 38/38, and refuses
  both vectors marked invalid when it decodes them. With only the first patch it passes 6/38.
- **Against `eels-claim-z-4209-12958-12966/`:** every declared limit and transaction gas is identical. Only the chain-hash
  counts differ, because the signed message does. The negative cases and controls are the same files.
- **EELS's own frame tests:** with the new vector file in place, 120 pass and 3 fail. The three assert the older rules: the
  list form of the elided data, and a transaction hash that covers proofs (two cases).
