# Post-Quantum Signature Scheme Evaluation for On-Chain Agent Authority

Evidence tags: **[MEASURED]** is this repo (`bench/`), **[REPORTED]** is third-party and not
reproduced here, **[DERIVED]** is computed from the standard's parameters.

## 1. Requirements that matter for agent authority

1. **Standardised and conservative.** Prefer NIST-approved schemes whose security rests on
   hash functions alone. Do not invent primitives.
2. **Verifiable on today's EVM** (≤ the 16.7 Mgas EIP-7825 per-transaction cap, ideally < 0.5 Mgas)
   without new precompiles.
3. **Small trusted computing base**: few lines of verifier code and no big-integer or NTT arithmetic.
4. **Explicit single use**, or a clear stateless alternative.
5. **Agility**: a later move to a cheaper or stateless scheme without changing authority semantics.

## 2. Candidates

| Scheme | Standard | State | Public key | Signature | EVM verify cost | Notes |
|---|---|---|---|---|---|---|
| Lamport (SHA-256) | none (textbook) | one-time | 16 KiB (or 32 B hash) | 8 KiB | ~256 hashes [DERIVED] | Huge signatures, one message per key, no tree. Rejected. |
| WOTS+ (n=32, w=16) | inside XMSS / SLH-DSA, not standalone | one-time | 32 B (hashed) | 2,144 B | ≤ 1,005 chain hashes [DERIVED] | Good primitive, but a bare one-time key is operationally unusable. Use it inside a Merkle scheme. |
| XMSS (RFC 8391) | RFC 8391, SP 800-208 | stateful, many-time | 64 B | 2,500 B (h=10) | ≈ 2–3 × LMS [DERIVED] | Bitmasks and L-trees roughly triple the hash calls per chain step compared with LMS. |
| **LMS / HSS (RFC 8554)** | RFC 8554, **SP 800-208**, CNSA 2.0 (firmware) | stateful, many-time | **60 B** | **2,512 B** (H10/W4) | **93–102k gas** (W2) / **164–175k gas** (W4), H5–H25 [MEASURED] | Uses only SHA-256 (precompile 0x02). Official RFC test vectors. Simplest verifier. **Selected.** |
| SLH-DSA (FIPS 205) | FIPS 205 | stateless | 32 B | 7,856 B (128s) / 17,088 B (128f) | multi-Mgas compute [DERIVED]; calldata 126k–273k gas [DERIVED] | Hash-only and stateless, the ideal security story, but calldata and compute are several times LMS. Best as a **cold recovery key**. |
| ML-DSA-44 (FIPS 204) | FIPS 204 | stateless | 1,312 B | 2,420 B | 1.23 Mgas (Fireblocks), 6.6–8.1 Mgas (ZKNox ETHDILITHIUM) [REPORTED] | Lattice assumption. Large NTT/polynomial verifier (big TCB). Cheap once EIP-8051/8355 precompiles ship. |
| Falcon-512 | FIPS 206 (draft) | stateless | 897 B | ~666 B | ~1.8 Mgas EVM-friendly variant (ETHFALCON) [REPORTED] | Smallest signatures. Floating-point signing is fragile. The EVM variant swaps SHAKE for Keccak and is non-standard. |

## 3. Measured LMS costs (this repo)

Verification only, L = 1, 32-byte message, measured inside the call. Mean of 32 signatures per
cell, Osaka EVM. Source: `bench/verify-matrix.csv`, which also gives the maximum, the hash count
and a per-hash cost fit. (Corrected 2026-12-04: earlier figures were measured from the calling
test contract and predate the assembly verifier; see `bench/README.md`.)

| H \ W | W1 | W2 | W4 | W8 |
|---|---|---|---|---|
| H5  | 101k / 8,688 B | 93k / 4,464 B | 164k / 2,352 B | 1,271k / 1,296 B |
| H10 | 104k / 8,848 B | 95k / 4,624 B | 167k / 2,512 B | 1,284k / 1,456 B |
| H15 | 105k / 9,008 B | 97k / 4,784 B | 168k / 2,672 B | 1,291k / 1,616 B |
| H20 | 107k / 9,168 B | 100k / 4,944 B | 175k / 2,832 B | 1,314k / 1,776 B |
| H25 | 110k / 9,328 B | 102k / 5,104 B | 174k / 2,992 B | 1,263k / 1,936 B |

Full `execute` transactions on a mainnet fork (block 26,535,569, Fusaka/BPO2), recorded before the
assembly verifier,
including intrinsic gas, calldata, the EIP-7623 floor check, a first-time bitmap `SSTORE`, and a 1-wei
transfer. Source: `bench/fork-execute-receipts.csv`.

| Config | Calldata | Tx gas used | EIP-7623 floor |
|---|---|---|---|
| H10/W2 | 5,220 B | 345,017 | 212,850 |
| **H10/W4** | **3,108 B** | **328,664** | 128,730 |
| H10/W8 | 2,052 B | 1,308,406 | 86,430 |
| H15/W4 | 3,268 B | 336,335 | 134,950 |
| H20/W4 | 3,428 B | 322,578 | 141,410 |

Variance between rows of the same W comes from the message-dependent chain lengths:
W4 signatures vary by about ±15% (see min/max in the CSV).

**Choice: `LMS_SHA256_M32_H{10..20}` with `LMOTS_SHA256_N32_W4`.** W4 minimises total gas.
W2 costs the same compute with double the calldata. W8 has the smallest calldata but about 5×
the compute. Height is chosen by expected signing volume. Each +5 levels adds about 25–40k gas
and 160 B per signature, and multiplies the leaf count by 32.

## 4. Why stateful is acceptable here, and where it is not

Statefulness is the main operational risk of LMS/XMSS (NIST SP 800-208 §8 requires the
signer's state to be managed so that no OTS key is ever reused). PQAA confines this risk in
three ways:

1. **On-chain single use (P2).** The account's bitmap binds each leaf to at most one accepted
   operation, so a signer that reuses a leaf cannot get both signatures accepted, and the
   forger's window closes as soon as the first one lands.
2. **Signer-side discipline (P1).** Reserve-then-sign with durable writes to independent
   replicas (spec §7). This is model-checked (bounded, TLC) under assumption A-MONO, and TLC
   finds a counterexample without it.
3. **Blast-radius limits.** Agent keys hold *grants*, not full authority. A compromised or
   mismanaged agent key can at worst spend its own remaining budget within its own scope
   until revoked.

Stateful keys are **not** appropriate for the cold **recovery** role, where a backup may be
restored years later with unknown state. That role is better served by SLH-DSA (stateless,
hash-only) once it is affordable, or by a fresh LMS key whose tree has never been used.
Recovery keys are listed as future work.

## 5. Agility path

`keyId = keccak(alg ‖ publicKey)` commits to the algorithm, and operations are verified
only under that algorithm (P7). Changing algorithm is just `Rotate` (master) or `Grant`
(delegate) to a key with a different `alg`. Authority semantics stay unchanged.
Planned slots: `ALG_ML_DSA_44 = 2` (when EIP-8051/8355 ship), `ALG_SLH_DSA = 3`,
`ALG_FALCON_512 = 4`. Stateless algorithms do not bind `nonce` to a leaf. They still use the
same bitmap for replay protection, with the nonce chosen freely by the signer.

## 6. Optimisation headroom

The chain loop, checksum and Merkle climb are in assembly, differentially fuzzed against the
earlier Solidity verifier (`test/utils/LmsVerifierReference.sol`) and checked against the RFC
vectors. Measured cost is ≈ 287 gas per hash against a ≈ 184 gas floor (100 for a warm
`STATICCALL` + 84 for SHA-256 of 55 bytes), plus ≈ 150–190 gas of bookkeeping per chain, so little
headroom remains in the verifier itself. Remaining options:
- SHA-256/192 parameter sets (SP 800-208 `N24/M24`): 25% less calldata. **Rejected:** it
  lowers second-preimage resistance to ≈2^96 under Grover, while Ethereum is debating moving
  *above* 128 bits ([threat-model.md](threat-model.md) §3.1). The calldata saving does not
  justify the smaller margin.
- A Keccak-based LMS variant would be about 4× cheaper, but it is non-standard and not recommended.
  SP 800-208 does standardise LMS over SHAKE256 (`LMS_SHAKE_M32_H*`, `LMOTS_SHAKE_N32_W*`), but
  the EVM cannot compute SHAKE256: the `KECCAK256` opcode uses the original Keccak padding, not
  the SHA-3/SHAKE padding. If the proposed 2027–28 move to SHA3-384 for blocks and state adds a
  SHA-3/SHAKE primitive to the EVM, the SHAKE256 parameter sets would be both standard and
  cheap, and this choice should be measured again ([threat-model.md](threat-model.md) §3.1).
  Untested.
