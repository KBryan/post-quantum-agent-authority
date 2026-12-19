# Transaction identities of EIPs #12845 @ `0bbcebe8`, checked independently

Recorded 2026-12-19. **97/97 fields agree** [TEST] over the 11 upstream vectors, pinned in
`frame/upstream/eip-8141-pr12845-0bbcebe8-transaction-hash-vectors.json`.

- Each raw RLP transaction is decoded and its SSZ tree rebuilt with `frame/txid.py` (hashlib only).
- The one `partial` vector rebuilds every hash from the signing preimage, a stripped proof's root and the other proof.
- Not run: the PR's own `tests.py` (it needs a remerkleable build we do not have), and its receipt root.

Reproduce: `<eels venv>/bin/python frame/identity_vectors.py --results DIR --profile SSZ-45R`. Without `--profile`, the
script runs the three Phase 9 profiles, whose output is unchanged.
