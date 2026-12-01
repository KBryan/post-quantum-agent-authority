# Post-Quantum Agent Authority (PQAA)

Research prototype: explicit, bounded, revocable, single-use **post-quantum authority** for
autonomous agents on Ethereum, built on top of ERC-8001 (coordination) and ERC-8107 (trust)
without modifying either.

| Path | Contents |
|---|---|
| `docs/protocol-spec.md` | Normative protocol (start here) |
| `docs/` | Standards analysis, threat model, scheme evaluation, assurance ledger, ERC recommendation |
| `contracts/` | Foundry project: RFC 8554 LMS verifier, `PQAuthorityAccount`, ERC-8001 integration, gas benchmarks |
| `rust/` | `pqaa-signer`: LMS keygen/sign, crash-safe rollback-detecting key store, CLI |
| `tla/` | TLA+ models and TLC results |

## Conventions
- Evidence classes used everywhere: **[PROOF]** mathematical argument, **[MC]** model-checked
  (TLC, bounded), **[TEST]** executed tests/fuzzing, **[ASSUMPTION]** unverified.
- Do not invent cryptography: LMS is RFC 8554 / NIST SP 800-208 and is checked against the RFC test vectors.
