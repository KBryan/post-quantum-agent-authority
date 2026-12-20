# Transaction identities of EIP-8141 master @ `c1f411a6`, checked independently

Recorded 2026-12-20. **90/90 fields agree** [TEST] over the 13 upstream vectors, pinned in
`frame/upstream/eip-8141-c1f411a6-transaction-hash-vectors.json`.

- Each raw transaction is decoded and every hash recomputed with `frame/txid.py` (hashlib only), profile RLP-M2.
- `mixed-stripped` (first proof already elided) gives the same signing preimage as the complete `mixed`.
- `validTransaction` is compared only against the rule these vectors exercise: a transaction that sets `ELIDED_FLAG` is
  invalid. This script validates nothing else. EELS refuses both invalid vectors (`frame/eels_identity_vectors.py`).
- The vectors' proofs are placeholders, so valid and invalid proofs are tested with our own transactions, on EELS
  (`../phase9-identity-c1f411a6/`) and Nethermind (`../nethermind-c1f411a6/`).
- Controls (`--controls`), each breaking one rule: no `ELIDED_FLAG` in the preimage (46 mismatches), eliding an already
  elided frame again (5), the transaction hash of `d2bd6d42` (12), a payload hash without proofs (11).

Reproduce: `<eels venv>/bin/python frame/identity_vectors.py --results DIR --profile RLP-M2`. It needs hashlib's Keccak-256
(OpenSSL 3.2 or newer).
