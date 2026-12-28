# Post-Quantum Signature Scheme Evaluation for On-Chain Agent Authority

Evidence tags: **[MEASURED]** is this repo (`bench/`), **[REPORTED]** is third-party and not
reproduced here, **[DERIVED]** is computed from the standard's parameters. **[SIM]** is this repo,
read from Algorand's `simulate` endpoint on go-algorand v5.1.2-stable, consensus v43
([algorand/README.md](../algorand/README.md)). **[INSP]** is read in source or documents.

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
| Falcon-512 | FIPS 206 (draft) | stateless | 897 B | ~666 B | ~1.8 Mgas EVM-friendly variant (ETHFALCON) [REPORTED]. Not EVM: Falcon-DET1024 as a native AVM opcode costs 1,703–1,704 opcode units [SIM] (§7) | Smallest signatures. Floating-point signing is fragile. The EVM variant swaps SHAKE for Keccak and is non-standard. |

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

Full `execute` transactions on a mainnet fork (block 26,535,569), re-measured on 2026-12-27 under Osaka and
under Amsterdam, which reaches mainnet on 2027-01-26. They include intrinsic gas, calldata, the calldata
floor and a 1-wei transfer. "First" is the first signature in a bitmap word (one in 256), which writes a new
storage slot; "later" is the other 255. Source: `bench/fork-receipts-*.csv`, method in `bench/README.md` §2.

| Config | Calldata | Osaka, first / later | Amsterdam, first / later | Amsterdam floor |
|---|---|---|---|---|
| H10/W2 | 5,220 B | 238,001 / 220,901 | 349,080 / 349,080 | 349,080 |
| **H10/W4** | **3,108 B** | **272,482 / 255,382** | **357,202 / 259,282** | 213,912 |
| H10/W8 | 2,052 B | 1,277,568 / 1,260,468 | 1,362,288 / 1,264,368 | 146,328 |
| H15/W4 | 3,268 B | 277,100 / 260,000 | 361,820 / 263,900 | 224,152 |
| H20/W4 | 3,428 B | 260,289 / 243,189 | 345,009 / 247,089 | 234,392 |

Variance between rows of the same W comes from the message-dependent chain lengths:
W4 signatures vary by about ±15% (see min/max in the CSV).

**Choice: `LMS_SHA256_M32_H{10..20}` with `LMOTS_SHA256_N32_W4`.** Under Amsterdam, W4
minimises total gas: W2 needs less compute but has nearly double the calldata, so every W2 `execute` pays the
calldata floor. (Under Osaka W2 is about 18–35k cheaper in these samples.) W8 has the smallest calldata but
about 5× the total gas. Height is chosen by expected signing volume. Each +5 levels adds about 2k gas of
verification and 160 B per signature, and multiplies the leaf count by 32.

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
- SHA-256/192 parameter sets (RFC 9858 `LMS_SHA256_M24_*`/`LMOTS_SHA256_N24_*`, also in
  SP 800-208). **Rejected on 2026-12-10, measured the same day; the decision is open again for
  the owner** (§6.1). Measured with test-only code
  ([specs/lms-sha256-192-measurement.md](../specs/lms-sha256-192-measurement.md)):
  verification gas is 19–24% lower and signatures are 37–42% smaller [TEST], and an EIP-8141
  transaction costs 21–39% less [EELS]. Against that, second-preimage resistance falls from
  ≈2^128 to ≈2^96 under Grover, and to 96 bits *classically* against a signer that wants one
  signature to verify for two messages (RFC 9858 §8).
- A Keccak-based LMS variant would be about 4× cheaper, but it is non-standard and not recommended.
  SP 800-208 does standardise LMS over SHAKE256 (`LMS_SHAKE_M32_H*`, `LMOTS_SHAKE_N32_W*`), but
  the EVM cannot compute SHAKE256: the `KECCAK256` opcode uses the original Keccak padding, not
  the SHA-3/SHAKE padding. The proposed 2027–28 move to wider hashes now targets SHAKE256/320
  for SSZ (EIPs PR #12937, draft), which adds no EVM instruction. If a later change adds a
  SHA-3/SHAKE primitive to the EVM, the SHAKE256 parameter sets would be both standard and
  cheap, and this choice should be measured again ([threat-model.md](threat-model.md) §3.1).
  Untested.

### 6.1 SHA-256/192: measured trade-off (decision pending)

**Cost** (test-only verifier `contracts/test/utils/LmsVerifierN24.sol`, checked against
RFC 9858 Appendix A, `frame/lms.py` and hbs-lms):

| | N32 (today) | N24 | Evidence |
|---|---|---|---|
| H10/W4 verification gas, average | 166,659 | 135,283 (−18.8%) | [TEST] `bench/verify-matrix*.csv` |
| H10/W4 signature | 2,512 B | 1,504 B | [TEST] |
| H10/W2, tx gas under proof frames | 321,504 | 198,624 (−38%, calldata floor) | [EELS] `frame/results/eels-proof-n24-4ac9c0fd/` |
| H10/W4, tx gas declared at p99.99 | 265,443–265,455 | 209,764–209,776 (−21%) | [EELS] |
| H10/W4, tx gas declared at worst case | 361,513–361,525 | 277,800–277,812 (−23%) | [EELS] |
| Cheapest set per transaction | W4 | W2 | [EELS] |
| p99.99 validation prefix under 100k | none | W2 (85,977 at H5, 88,288 at H10) | [EELS] |

The per-hash cost does not change (≈ 287 gas in Foundry, ≈ 267 on EELS). A chain step still fits
one SHA-256 block, so the saving comes from fewer chains (p = 51 instead of 67 at W4) and fewer
bytes, not cheaper hashes. The outside analysis that prompted the measurement had projected
≈ 31% from precompile and calldata arithmetic alone. The measured figure is lower, and it holds
only for the floor-bound W2 rows.

**Security** (RFC 9858 §8 [INSP]):
- Forgery by anyone but the signer: ≈2^192 classical work, ≈2^96 with Grover. The RFC argues
  that Grover's serial depth makes the 2^96 figure optimistic for the attacker: limiting it to
  2^t steps costs 2^(192−t) hashes in total.
- **Signer collision: 96 bits classically.** The signer chooses `C`, so it can search for two
  messages that give the same `Q`, and then one signature verifies for both. It cannot do better
  than the signer can already do with two leaves, and the on-chain single-use rule (P2) still
  admits at most one of the two messages. It matters where an honest party relies on a delegate's
  signature binding it to exactly one message, as evidence against a hostile delegate (ADV-A),
  for example off chain or through ERC-1271. [INSP; not modelled]
- Multi-target: with 2^K public keys, up to K bits may be lost. PQAA uses many keys (masters,
  delegates and rotations).

**What argues against N24:** [threat-model.md](threat-model.md) §3.1. Ethereum is debating a
move *above* 128-bit collision resistance, and N24 moves LMS the other way. RFC 9858 does not
address that direction.

**What argues for N24:** NSA recommends it under CNSA 2.0 **[INSP]**, checked word for word
against both NSA PDFs on 2026-12-11:

- *Announcing the Commercial National Security Algorithm Suite 2.0* (Cybersecurity Advisory
  PP-22-1338, Sep 2022, Ver. 1.0), Table I, p. 3, LMS row: "All parameters approved for all
  classification levels. SHA-256/192 recommended." Page 2 says: "NSA recommends Leighton-Micali
  with SHA-256/192, but all NIST SP 800-208 algorithms are approved for this use case."
- *CNSA 2.0 and Quantum Computing FAQ* (Cybersecurity Information Sheet U/OO/6072712-26,
  PP-26-3194, Oct 2026, Ver. 2.2), p. 11: "NSA prefers the parameter set in Section 4.2, LMS
  with SHA-256/192, but any choice of XMSS or LMS satisfies CNSA 2.0 requirements."

That is strong evidence that NSA considers ≈2^96 Grover second-preimage work enough at every
classification level. The same documents limit how far it carries here:

- **Use case.** The approval covers digitally signing firmware and software (Table I's heading
  and the FAQ's table, pp. 7–8). That is narrower than an account authorising transactions,
  where a forgery takes effect immediately and needs no distribution channel.
- **HSS is excluded.** FAQ p. 11: "From NIST SP 800-208, NSA has only approved LMS and XMSS for
  use in NSS. The multi-tree algorithms HSS and XMSSMT are not allowed." PQAA uses the HSS
  encoding with L=1, which wraps a single LMS tree. Whether that counts as LMS for CNSA purposes
  is NSA's call, and the documents do not say.
- **Hardware state.** The advisory (p. 3) requires meeting all of SP 800-208, "including the need
  to manage state and implement signing in hardware". The FAQ (p. 12) asks for signing in
  hardware such as an HSM, with backups that cannot reuse state.
- **Not binding here.** FAQ p. 27: "Cryptocurrencies are typically not considered NSS", so their
  operators may choose whether to follow the guidance. CNSA 2.0 is evidence for this decision,
  not a requirement on it.

**Owner decision needed.** Keep the rejection, or adopt N24 (for example H10/W2) as an option
next to N32. Adopting it would be a separate R3 change to `contracts/src/LmsVerifier.sol`, the
Rust key store and the frame accounts, with its own review.

## 7. Cross-chain baseline: native Falcon on the AVM

Algorand has a native post-quantum primitive, the `falcon_verify` opcode, and Ethereum does not. Measuring both
Falcon and our own LMS there separates two things the EVM numbers mix: the cost of the scheme, and the cost of
verifying it in contract code. Method, checks and limits: [algorand/README.md](../algorand/README.md).

**What it shows:** a native primitive reverses the order. On the EVM, in contract code, LMS is the cheap scheme
(167k gas at H10/W4 [MEASURED], against about 1.8 Mgas for a Falcon-512 variant [REPORTED]). On the AVM, native
Falcon-1024 costs about 1/15 of LMS in contract code [SIM]. LMS's cost advantage therefore belongs to a chain
without post-quantum precompiles, not to LMS.

### 7.1 Each chain against its own ceiling

Gas and opcode units are different units, and nothing here converts one to the other. Each share is of that
chain's own limit, and the limits differ in kind: EIP-7825 caps a whole transaction, calldata and execution
included, while the AVM figure is a budget for logic signatures alone, over a full group of 16 transactions. The shares show
how much room is left on each chain. They do not rank the chains.

| Verification only | EVM gas, average | Of 16,777,216 | AVM units, average (worst case) | Of 320,000 | AVM group, worst case |
|---|---|---|---|---|---|
| LMS H10/W2, N32 | 94,931 | 0.57% | cannot be verified | — | — |
| **LMS H10/W4, N32** (selected) | **166,659** | **0.99%** | **25,285** (44,156) | **7.9%** (13.8%) | 3 |
| LMS H10/W8, N32 | 1,284,174 | 7.7% | 204,598 (415,769) | 64% (over 100%) | does not fit |
| LMS H10/W2, N24 | 73,923 | 0.44% | 13,795 (19,824) | 4.3% (6.2%) | 3 |
| LMS H10/W4, N24 | 135,283 | 0.81% | 19,771 (34,476) | 6.2% (10.8%) | 2 |
| LMS H10/W8, N24 | 1,013,427 | 6.0% | 156,506 (321,624) | 49% (over 100%) | does not fit |
| Falcon-DET1024, native | no such opcode | — | 1,703–1,704 | 0.53% | 2 |

EVM: [MEASURED], `bench/verify-matrix.csv` and `bench/verify-matrix-n24.csv` (N24 is test-only, §6.1). AVM: [SIM],
`algorand/results/v5.1.2-stable/`; worst cases and shares are computed from the measurements. H5 is in the same files.

- **The gap is the scheme's hashing, not our code.** At H10/W4 N32, 72% of the AVM units are the `sha256` opcode.
  Those alone are more than 10 times Falcon's cost.
- **The cheapest parameter set does not carry over.** W2 has the cheapest verification on the EVM. On the AVM, W2/N32
  cannot be computed with the `sha256` opcode, because its last input is 4,278 bytes and AVM values stop at 4,096. W8
  fits typical messages but not the worst case, which is unsafe for a signer that must not waste leaves.
- **On the AVM, bytes decide the group for Falcon and W2.** A logic signature argument pool holds 1,000 bytes per
  transaction. Falcon needs two transactions for its 1,229–1,234 byte signature although its units fit in one.

**These are AVM v13 costs.** Under v14, which is not live, the same LMS H10/W4 N32 averages 13,765 units and Falcon-1024
takes 1,418–1,419 [SIM], so Falcon's lead is about 10 times instead of 15, and W8's worst case fits a group
([algorand/README.md](../algorand/README.md) §6). The order does not change.

### 7.2 What state costs, and what a stateless scheme would remove

Verification cost is the smaller difference. LMS's one-time keys need machinery that a stateless scheme does not: the
reserve-then-sign store, witness replicas, nonce windows, retires and tombstones. The independent reviews of that
machinery found R1 to R18 (and R19, a scope question), and fixing them found R20. Sorted by what would
be left without leaf state [INSP, our classification]:

| Without leaf state | Findings | What they were |
|---|---|---|
| **Gone** (10) | R2, R3, R8, R10, R11, R13, R14, R15, R17, R18 | Replica forks through a retire (R2, R13, R18), a wrong or conflicting leaf window `n0` (R3, R11, R14, R17), evidence and wording in the replica store (R8, R10, R15) |
| **Less harmful** (6) | R1, R5, R6, R7, R16, R20 | The signer signs transactions the account always rejects. Each one burnt a leaf; a stateless signer would only sign again |
| **Unchanged** (3) | R4, R9, R12 | A gas margin under EIP-7702 delegation, a relayer re-encoding a target, and signing output that did not say what it authorised |

So most of the recorded findings come from state, and three do not. Every one that could lead to one-time-key reuse
(R2, R13, R18) is in the first row; the earlier reuse findings G2 and G3 would go too. A stateless scheme would also drop assumptions
A-MONO and A-ONESTORE as conditions for key safety.

**What it would not remove:**
- replay protection: the account would still need its nonce or bitmap (§5);
- grants, budgets, revocation and rotation;
- the risk of a stolen key, and the need for a recovery path.

**What it would add, with Falcon:**
- a lattice assumption, where LMS rests on hash functions alone (§1, requirement 1);
- a verifier trusted as part of the protocol, instead of one in our contract;
- **a signing hazard of its own.** Falcon signing uses floating-point arithmetic, and the deterministic variant fixes the
  salt. The library's `config.h` (v0.2.0) warns that any non-determinism "can lead to a CATASTROPHIC SECURITY FAILURE,
  potentially enabling an attacker to create forgeries for arbitrary messages after obtaining two or more different
  signatures for the same message". It therefore enables integer emulation and strongly recommends keeping it on [INSP].

That last point is specific to deterministic Falcon, but it corrects a simple reading of "stateless". For LMS, the fatal
mistake is two messages on one leaf, which a restored backup can cause. Here it is two signatures on one message, which
a different build or platform could cause. The second needs no replicas or witnesses, but it still has to be prevented.

leanSPHINCS is the stateless option that keeps the hash-only assumption, and EIP-8141 specifies a native verifier for
it ([feedback-brief.md](feedback-brief.md) §3). It was not part of this measurement.

### 7.3 What this means for the choice

- **On Ethereum today, the selection of LMS in §3 stands.** There is no native stateless verifier to switch to, and contract-code
  Falcon is reported at about ten times LMS's gas.
- **The reason is conditional, and §5 is the plan for when it ends.** If a Falcon or ML-DSA precompile ships (EIP-8052,
  EIP-8051/8355) or EIP-8141's leanSPHINCS verifier goes live, the cost argument for LMS should be measured again. It
  may well reverse, as it does here, and the signer state would then be a cost without a matching benefit.
- **This is no evidence for or against N24** (§6.1). On the AVM, N24/W4 needs a group of two where N32/W4 needs three,
  but PQAA does not run there, and the open question about N24 is its security margin.

### 7.4 Limits

- **Falcon-DET1024 is not FIPS 206.** It is Algorand's deterministic variant in compressed format; FN-DSA is still a
  draft. It is also not the Falcon-512 of §2, so the two Falcon figures are not the same scheme.
- The EVM Falcon figure is third-party and was not reproduced. The order on the EVM rests on it; the order on the AVM does not.
- One native signature algorithm, one node implementation, one localnet version.
- The TEAL LMS verifier checks a signature and consumes no leaf. A PQAA account on Algorand would cost more.
- The EVM averages are over 32 signatures per set, the AVM averages over 20.
