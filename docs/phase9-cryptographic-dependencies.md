# Phase 9: cryptographic dependencies of proof replacement and transaction identity

Workstream G. For each property this phase relies on: the primitive, the assumption, the security level,
and whether the property fails if the assumption fails. This phase introduces no primitive and changes no
LMS parameter. Classical and quantum levels are generic-attack bounds [ARITH], not proofs. Related:
[`quantum-dependencies.md`](quantum-dependencies.md) (identity and settlement layers);
[`authority-properties.md`](authority-properties.md) §3 (AP2).

## 1. Primitives in play

| Primitive | Where | Output | Standard |
|---|---|---|---|
| SHA-256 (n = 32) | LMS / LM-OTS: `Q`, chains, tree, `C` and `x_q` derivation | 32 bytes | RFC 8554, SP 800-208 |
| SHAKE256 | signature hash (`shake256(…, 40)`; 32-byte form = prefix); SSZ-45 tree nodes (SHAKE256/320) | 40 bytes | FIPS 202; EIP-8141 #12954, EIP-8526 |
| Keccak-256 | RLP-M transaction hash and witness hash; RLP-74 / SSZ-45B full hash; SSZ-45 transaction hash; design A's claim key | 32 bytes | Ethereum Keccak |
| EVM `SHA256` precompile | the verifiers' LMS hashing | 32 bytes | — |

## 2. Dependencies, property by property

| Property | Rests on | Level, classical / quantum (generic) | If the assumption fails | Evidence |
|---|---|---|---|---|
| **One-time use** (AP2: one signature value per leaf) | the signer's state (P1, P2), not cryptography; for a random-`C` signer, also on never re-signing the same `D` (stage 4 case 2c) | — | — | [MC] `PR_Safe_*`; [TEST] case 2c (reuse is real for random `C`) |
| LM-OTS unforgeability for one signature | SHA-256 one-wayness and second preimage on chains; `C` unpredictable when `D` is chosen (A-PRF for PQAA's deterministic `C`) | about 2²⁵⁶ / 2¹²⁸ (n = 32, as SP 800-208 states) | forgery for that leaf | [SPEC] RFC 8554 §7, [PAPER] `authority-properties.md` §12.3 |
| **Authorisation binding**: a proof for payload P authorises only P | second-preimage resistance of the signature hash, at the width `m` that is signed | m = 32: 2²⁵⁶ / 2¹²⁸ (Grover); m = 40: 2³²⁰ / 2¹⁶⁰ | an attacker finds P′ ≠ P with the same `D` and reuses the proof | [SPEC]; [TEST] stage 4: every payload change changes `D` |
| Binding against a malicious payload builder (one who shapes P and P′ before the user signs) | **collision** resistance of the signature hash | m = 32: 2¹²⁸ / about 2⁸⁵·³ (BHT, with 2⁸⁵ quantum memory), 2¹²⁸ without; m = 40: 2¹⁶⁰ / 2¹⁰⁶·⁷ | the signer signs P, and P′ is valid too | [ARITH]; the repository's width answer to EIPs #12845 (160-bit collision at 40 bytes) |
| Same, inside LMS | the signature hash collision is the binding one: `Q = H(I ‖ q ‖ D_MESG ‖ C ‖ D)` cannot separate P and P′ if `D` is equal. PQAA's secret `C` protects `Q` itself from offline collision search | — | — | [INSP] |
| **Proof malleability limited to the key holder** (the EIP's "Proof Malleability" assumes strong unforgeability) | for LMS, a third party who changes a valid signature's bytes must find another valid OTS value or path for the same `(q, C)`; another `C` needs new chain values, which is forgery | as LM-OTS unforgeability | a relayer could make proofs, and the RLP-M / SSZ-45 ID would become relayer-malleable | [ASSUMED] SUF for LMS against parties without the key; no proof in this repository. [TEST] bit flips and padding are rejected (cases 3, 5, 5b) |
| Proof malleability **by the key holder** | not cryptographic: `K` leaves per window, and any `C` | — | — | [TEST] cases 2, 2c: two valid proofs of one claim |
| Claim key binding, design A (`key = keccak(pkHash ‖ window)`) | Keccak-256 second preimage | 2²⁵⁶ / 2¹²⁸ | the verifier accepts another public key for the account's claim | [SPEC] / [INSP] |
| Claim key binding, design D (`k0[:24] ‖ T1 ‖ window`) | none: the key bytes are the claim | — | — | [INSP] |
| RPC and gossip identity (all profiles) | Keccak-256 / SHAKE256 collision resistance | about 2¹²⁸ / 2⁸⁵ (32-byte IDs) | an ID names two transactions; liveness and UX only | [INSP] |
| **Signer safety** | **nothing in this table:** the signer never reads an identifier (P3) | — | — | [MC] `PR_Safe_*_M` = `_74` state for state |

## 3. Findings

1. **No identity scheme in any profile is a cryptographic dependency of one-time use.** Identifiers
   affect what an application can infer (`phase9-specification-matrix.md` §3), not the signer's safety.
2. **The exploitable dependency is AP2, not P1.** RFC 8554 §4.5 has `C` chosen at random. Under
   that rule, re-signing an unchanged message on the same leaf is OTS reuse:
   - both signatures verify, and both were included in a block [TEST];
   - between them they reveal lower chain positions on 100 of 133 chains (W2) and 34 of 34 (W8).

   The repository already defines AP2 over signature values for this reason
   (`authority-properties.md` §3). Case 2c is the first executed instance in this repository. PQAA's
   deterministic `C` (`protocol-spec.md` §3.3) closes it, under A-PRF and A-NOFAULT. A signer that
   follows the RFC's random `C` must retransmit stored bytes, never re-sign.
3. **No forgery was demonstrated from that reuse.** 2 × 10⁷ randomiser trials for W8 found no `Q′`
   covered by the revealed positions. The checksum moves against the message digits. Security does
   not rest on this negative result.
4. **Strong unforgeability against third parties is assumed, not proved here.** The EIP's
   "Proof Malleability" section needs it for RLP-M and SSZ-45 IDs to be stable against relayers. For
   LMS the argument is the one in row 6. No reduction is written in this repository.
5. **Width.** At `m = 32` the binding against a malicious payload builder is about 2⁸⁵ under BHT,
   which needs large quantum memory, and about 2¹²⁸ without it. `m = 40` gives 2¹⁰⁶·⁷ / 2¹⁶⁰ for 38 gas
   more (stage 3). The current Rust key store cannot sign a 40-byte `D` (`Digest32`).
