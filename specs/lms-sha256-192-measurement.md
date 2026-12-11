# Feature: Measure SHA-256/192 LMS (N24/M24) against the N32 baseline

## Feature Description

An outside analysis (received 2026-12-10) argues that `LMOTS_SHA256_N24_W4` with
`LMS_SHA256_M24_H10` is "the clear sweet spot on Ethereum": about 31% cheaper than N32/W4 in
calldata plus SHA-256 precompile gas, while N24/W8 costs about 3× more. This repository rejected
the SP 800-208 SHA-256/192 sets on the same day (`docs/pq-scheme-evaluation.md:101`, commit
`a8a0c0a`). The rejection was on security margin (≈2^96 second-preimage work under Grover, while
Ethereum is debating a move above 128-bit collision resistance, `docs/threat-model.md` §3.1). Its
cost side rests on one unmeasured line: "25% less calldata. We have not built it"
(`docs/pq-el-breakout-1-notes.md:49`).

This feature turns that line into measurements. It adds a **test-only** N24 verifier and signer,
checks them differentially against two independent implementations, and measures N24/W2, N24/W4
and N24/W8 at H5 and H10 with the same harnesses that produced the N32 numbers: Foundry
`GasBench` and EELS proof-frame transactions. The cost table in `docs/pq-scheme-evaluation.md`
then records measured numbers next to the security argument. Whether to reverse the rejection
stays the owner's decision. This feature supplies the evidence for that decision and does not
make it.

### Audit of the submitted analysis (done while planning)

Recomputed with `python3 -I` from the RFC 8554 / SP 800-208 formulas
(`p = u + v`, `u = ⌈8n/w⌉`, `v = ⌈(⌊log2(u(2^w−1))⌋+1)/w⌉`). Evidence class: **[ARITH]**.

| Claim | Submitted | Recomputed | Verdict |
|---|---|---|---|
| `p` for N32/W4, N24/W4, N24/W8 | 67 / 51 / 26 | 67 / 51 / 26 | correct |
| LMS signature bytes, N24/W4 H10 | 1,884 in the table, corrected to 1,500 in the text | 1,500 (1,504 in HSS form, as PQAA signs) | table wrong, text right |
| LMS signature bytes, N24/W8 H10 | 1,284 in the table, corrected to 900 in the text | 900 (904 HSS) | table wrong, text right |
| Chain step = 1 SHA-256 block, 84 gas, for N=24 too | yes | yes: 47 B → 2 words, `60 + 12·2` | correct, so **N24 saves no gas per hash** |
| Fixed hashes per signature | 12 (1 message, 10 interior, 1 public-key compression) | 13: it omits the leaf hash `H(I‖r‖D_LEAF‖Kc)` | minor omission (84 gas) |
| Avg precompile gas N32/W4 | 44,088 | 44,226 | close |
| Cost model | calldata at 16 gas/byte + precompile gas | measured ≈ 287 gas per chain hash, of which 184 is the warm `STATICCALL` (100) plus the precompile (84) (`bench/README.md` §1) | **wrong model**: it leaves out the `STATICCALL` access cost and the loop, about 70% of real verification gas |
| Pricing regime | EIP-7623 (16/40 gas per byte) | PQAA's current target is EIP-8141 proof frames under EIP-7976: 64 gas per frame byte (floor 12,000 + 64 × RLP bytes at `4ac9c0fd`) and **the declared limit is charged** (`frame/README.md`) | **wrong regime** for this repository's question |
| Security | not mentioned | ≈2^96 Grover second-preimage at N=24 against ≈2^128 at N=32 | **leaves out the reason the sets were rejected** |
| N24/W8 is a bad trade | yes | yes. N32/W8 already costs 1.1–1.4 Mgas per verification here | correct in direction |

What survives: the chain count drops 67 → 51 (−24%), and so does the verification work that
scales with it. The signature drops 2,512 → 1,504 bytes (−1,008 B, ≈ 64.5k gas at the 64/byte
floor). Projection, **[ARITH] and not measured**: at about 287 gas per hash, average chain-hash
gas for H10/W4 falls from about 144k to about 110k. A second option the analysis did not
consider also deserves a measurement: N24/W2 is 2,704 B (floor ≈ 173k + 12k), against
4,624 B and 315k measured for N32/W2.

## User Story

As the PQAA researcher deciding which LMS parameter set to recommend for EIP-8141 accounts,
I want measured gas for the SP 800-208 SHA-256/192 sets under the same harnesses as the N32 sets,
So that the recommendation, and the rejection already recorded, rest on measurements and a
stated security trade-off rather than on outside arithmetic or on our own unmeasured line.

## Problem Statement

The repository's cost comparison for N24/M24 is a single unmeasured estimate ("about 25% less
calldata"). Outside analysis now claims a 31% saving using a cost model that this repository's
own measurements contradict. Under proof frames, the size of the saving decides whether the
security trade-off is even worth putting to the owner. It could be about 24% of verification
work plus 64 gas per saved byte, or something else. Neither number exists yet.

## Solution Statement

Build N24 support **only under `contracts/test/` and `frame/`**, never in `contracts/src/`:

1. Generalise the Python reference signer `frame/lms.py` over `n ∈ {24, 32}`, with the
   SP 800-208 type codes and truncation (`SHA-256/192` = the first 24 bytes of SHA-256).
2. Add `contracts/test/utils/LmsVerifierN24.sol`, a copy of `LmsVerifier.sol` changed for
   24-byte nodes: 47-byte chain buffer, 24-byte truncation after each precompile call,
   `u = 8n/w` digits from a 24-byte `Q`, and the SP 800-208 `ls` values.
3. Establish correctness by differential testing against the Python signer **and** the pinned
   Rust `hbs-lms = 0.1.1` crate, if it implements SHA-256/192 (step 1 checks this). The
   N32 path must stay bit-identical.
4. Measure with the existing `GasBench` pattern and EELS frame runs, and write the results to
   `bench/verify-matrix-n24.csv` and `frame/results/`.
5. Update `docs/pq-scheme-evaluation.md` and `docs/pq-el-breakout-1-notes.md:49` with the
   measured numbers. Keep the rejection unless the owner reverses it.

## Relevant Files

- `contracts/src/LmsVerifier.sol`: the N32 verifier. N24 is a copy and adaptation of it. This
  file **must not change**.
- `contracts/test/GasBench.t.sol`, `contracts/test/utils/LmsHarness.sol`,
  `contracts/test/utils/LmsTestSigner.sol`: the measurement method (gas measured inside the call,
  32 signatures per cell, a linear fit on hash count). Mirror them.
- `contracts/test/LmsDifferential.t.sol`, `contracts/test/LmsRfcVectors.t.sol`: the differential
  and vector test patterns to reuse.
- `frame/lms.py`: the Python reference signer (N32 only today, `OTS` table on line 16).
- `frame/eels_measure.py`, `frame/eels_proof.py`, `frame/README.md`: EELS proof-frame
  measurement at `4ac9c0fd`, and where the frame results tables live.
- `rust/Cargo.toml`: pins `hbs-lms = "=0.1.1"`, the candidate independent implementation.
- `bench/README.md`, `bench/verify-matrix.csv`: the N32 baseline (H10/W4: 160,051 average,
  496 average hashes, 287 gas per hash).
- `docs/pq-scheme-evaluation.md` (lines 95–110), `docs/threat-model.md` §3.1,
  `docs/pq-el-breakout-1-notes.md:49`: where the rejection and the estimate are recorded.

### New Files

- `contracts/test/utils/LmsVerifierN24.sol`: test-only SHA-256/192 verifier.
- `contracts/test/LmsN24.t.sol`: differential tests, negative tests and the gas matrix for N24.
- `contracts/test/vectors/lms-n24-*.json`: cross-implementation vectors (Python and `hbs-lms`).
- `bench/verify-matrix-n24.csv`: measured results.

## Contract

**Risk**: R3. The change is cryptographic verification code, and its numbers feed a published
security and parameter recommendation. A wrong verifier that accepts invalid signatures, or
measures the wrong amount of work, would mislead that decision. The repository has no path risk
map (`AGENTS.md` holds only the no-attribution rule), so cryptography sets the tier. Mitigation
of scope: nothing under `contracts/src/` or `rust/src/` changes, and no deployed or deployable
contract uses the N24 code.

**Invariants**:
- I1: `contracts/src/**` and `rust/src/**` are byte-identical to `main` at merge
  (`git diff --stat main -- contracts/src rust/src` is empty).
- I2: N32 behaviour is unchanged. Every existing test passes, and `bench/verify-matrix.csv`
  re-run reproduces its rows exactly (gas is deterministic for a fixed seed).
- I3: the N24 verifier accepts a signature **iff** both independent implementations accept it,
  for every generated vector and every fuzzed mutation.
- I4: the N24 verifier never reads or hashes beyond 24 bytes of a node: the 8 truncated bytes
  of each precompile output never reach a later hash input or the root comparison.
- I5: an N24 key never verifies an N32 signature and an N32 key never verifies an N24 one
  (type-code separation, RFC 8554 §3.3).
- I6: every published number carries its evidence class ([TEST], [EELS], [ARITH]), and the
  submitted analysis's numbers are never copied in as measurements.

**Refusals** (return `ok = false`, never revert, as `LmsVerifier` does):
- an OTS type in the signature that differs from the key's (N24 key, N32 OTS type, or another W);
- an LMS type in the signature that differs from the key's;
- signature length ≠ `4 + 4 + 24(p+1) + 4 + 24h` (one byte short or one byte long);
- `q ≥ 2^h`;
- an N32 type code (1–4, 5–9) given to the N24 verifier, or an N24 code (5–8 OTS, 10–14 LMS,
  to be confirmed against SP 800-208 Table 2 in step 1) given to `LmsVerifier`;
- a single flipped bit anywhere in `C`, `y[i]`, the path, `I` or `T1`.

**Failure behaviour**: measurement scripts write results only after a full cell completes,
so an interrupted run leaves the previous CSV intact. EELS runs pin the commit (`4ac9c0fd`) and
record it in the output. If `hbs-lms 0.1.1` lacks SHA-256/192, the second implementation
becomes another pinned, reviewed source chosen in step 1 and recorded, and the work does
**not** fall back to one implementation.

**Simpler alternative rejected**:
- *No change: accept the submitted arithmetic.* Rejected: its cost model leaves out about 70% of
  measured verification gas and it targets the wrong pricing regime (see the audit above).
- *Arithmetic only: scale the N32 measurements by 51/67 and the byte count.* Considered and kept
  as the projection above. Rejected as the deliverable, because N24 changes the verifier's
  memory layout (47-byte buffers, truncation masking) and the per-chain bookkeeping, which the
  projection cannot price. The rejection already rests on one unmeasured estimate.
- *Parameterise `LmsVerifier.sol` over n.* Rejected: it changes the production verifier, adds
  branches to the measured hot loop (which would move the N32 baseline) and widens the audit
  surface, all for a parameter set that is currently rejected.

## Implementation Plan

### Phase 1: Foundation

Confirm the standard and the independent implementation before writing code: SP 800-208 type
codes, the truncation rule, `ls` values, and the security-category text for the N24 sets. Read
the primary sources. Check whether `hbs-lms 0.1.1` implements SHA-256/192. Extend `frame/lms.py`
to `n ∈ {24, 32}` and generate cross-implementation vectors.

### Phase 2: Core Implementation

Write `LmsVerifierN24.sol` as an adapted copy of `LmsVerifier.sol`. Then write `LmsN24.t.sol`:
the vectors, a differential fuzz against the vectors' signer, the negative cases in the Contract,
and the gas matrix.

### Phase 3: Integration

Run the EELS proof-frame measurement for N24 at `4ac9c0fd`, using the same frame account with
the N24 verifier substituted in the test build only. Update the docs with measured numbers next
to the existing security argument, and put the decision to the owner.

## Step by Step Tasks

IMPORTANT: Execute every step in order, top to bottom.

### 1. Confirm the standard and the second implementation

- From NIST SP 800-208, record: the `LMOTS_SHA256_N24_W{1,2,4,8}` and `LMS_SHA256_M24_H{5..25}`
  type codes, the truncation definition, `p` and `ls` for each W, and the stated security
  category of the 192-bit sets. Cite the section and table.
- CNSA 2.0 on SHA-256/192 for LMS: done 2026-12-11. Both quotes match the NSA PDFs word for
  word **[INSP]**. Notes record the documents, pages, dates and scope limits.
- Inspect `hbs-lms 0.1.1` (in `~/.cargo/registry`) for a SHA-256/192 hasher. Record yes or no
  with a file and line.
- Write this into the plan's Notes before step 2.

### 2. Generalise the Python reference signer

- `frame/lms.py`: add the N24 type codes and parameters to `OTS`, and an LMS height table for
  M24. `H()` truncates to `n`. `coef`, `checksum` and `digits` take `n`
  (`range(8n // w)`, not `256 // w`).
- The N32 output must stay byte-identical: regenerate the existing frame vectors and diff them.
- Write `contracts/test/vectors/lms-n24-*.json` (H5 and H10 × W2, W4 and W8, several messages
  and leaves) from Python, and the same cases from `hbs-lms` through a small test binary under
  `rust/tests/` or `rust/examples/`. Assert the two agree byte for byte.

### 3. Write the test-only N24 verifier

- Copy `contracts/src/LmsVerifier.sol` to `contracts/test/utils/LmsVerifierN24.sol` and change:
  type codes and the `otsParams`/`lmsHeight` tables, the signature-length formula (`24` for `32`),
  the public key length (`8 + 16 + 24 = 48`, HSS 52), chain buffer
  `I‖q‖i‖j‖tmp24` = 47 bytes, `n = 8·24 / w` digits from the top 192 bits of `Q`, the
  path stride of 24 bytes, and the leaf/interior buffers (46 and 70 bytes).
- After **every** precompile call, keep only the top 24 bytes before reuse (`and` with a 192-bit
  high mask, or write the result to a scratch slot and copy 24 bytes). This is invariant I4.
  Review each call site by hand.
- The root comparison checks 24 bytes.
- `contracts/src/LmsVerifier.sol` is not edited (I1).

### 4. Correctness tests

- `contracts/test/LmsN24.t.sol`: every vector from step 2 verifies, and its `q` matches.
- Negative tests, one per refusal in the Contract (see Testing Strategy).
- A fuzz test that flips random bits in valid signatures and keys. The verifier must refuse unless
  the flip is a no-op.
- A cross-type test: N32 vectors through `LmsVerifierN24`, and N24 vectors through `LmsVerifier`,
  are all refused (I5).

### 5. Gas matrix

- Add an N24 test signer, or reuse Python-signed vectors if a Solidity signer is too slow, and an
  N24 harness method that mirrors `LmsHarness.verifySingleLevelGas`.
- Measure H5 and H10 × W2, W4 and W8 with 32 signatures per cell (W8 with fewer, if it is too slow,
  and say so). Record the same columns as `verify-matrix.csv`, including `fit_gas_per_hash`.
- Write `bench/verify-matrix-n24.csv`. Re-run `GasBench` and confirm `verify-matrix.csv` is
  reproduced unchanged (I2).

### 6. EELS proof-frame measurement

- With `frame/eels_measure.py` at `4ac9c0fd`, run H10/W2 and H10/W4 N24 VERIFY frames with the
  N24 verifier compiled into the test frame account. Record per-transaction gas at the declared
  average and worst-case limits, in the same table shape as `frame/README.md` lines 126–132.
- Store the raw receipts under `frame/results/` (date and commit in the name, as existing runs do).

### 7. Document and decide

- `docs/pq-scheme-evaluation.md`: replace "25% less calldata" with the measured rows, keep the
  security reasoning next to them, and add any primary-source finding from step 1.
- `docs/pq-el-breakout-1-notes.md:49`: replace "We have not built it" with the measured result.
- `bench/README.md`: add a section for the N24 matrix.
- Leave the rejection in place, and write up the trade-off (gas saved per transaction against
  2^128 → 2^96 Grover second-preimage) for the owner to decide.

### 8. Run the validation commands

- Run every command under Validation Commands and paste the outcomes into the PR description,
  with no attribution lines (`CLAUDE.md`).

## Testing Strategy

### Unit Tests

- Python: N32 vectors unchanged. The N24 `p` and `ls` values match SP 800-208 for W1–W8.
- Solidity: every cross-implementation N24 vector verifies, and its returned `q` is correct.

### Integration Tests

- Python ↔ `hbs-lms` byte agreement for keys and signatures (step 2).
- The N24 verifier inside the EELS frame account verifies Python-signed frames (step 6).

### Negative Cases

| Invariant / refusal | Input or sequence | Observable proof it held |
|---|---|---|
| I1 | `git diff --stat main -- contracts/src rust/src` | empty output |
| I2 | re-run `GasBench` | `verify-matrix.csv` has no diff |
| I3 | fuzz: flip one random bit of `C`, `y`, path, `I`, `T1` | `ok == false` for every non-no-op flip |
| I4 | sign with nodes whose truncated tail would differ; corrupt bytes 24–31 of the precompile scratch before the next hash in a test variant | result unchanged; the root comparison uses 24 bytes |
| I5 | N32 vector through the N24 verifier, and N24 through `LmsVerifier` | both `ok == false`, no revert |
| OTS type mismatch | N24/W4 key, signature with the N24/W2 OTS type | `ok == false` |
| LMS type mismatch | H10 key, H5 type in the signature | `ok == false` |
| Length | valid signature ± 1 byte | `ok == false`, no revert |
| `q ≥ 2^h` | H5 signature with `q = 32` | `ok == false` |
| I6 | review of the doc diff | every number tagged [TEST], [EELS] or [ARITH]; no number from the submitted analysis appears as measured |

### Edge Cases

- `q = 0` and `q = 2^h − 1` (left and right edges of the Merkle climb).
- Digests where every message digit is 0 (maximum chain work) and every digit is `2^w − 1`
  (minimum), to bound worst-case gas for proof-frame limits.
- W8 cells that exceed the 290k EELS execution limit: record them as not fitting, as for N32/W8.
- Empty message, and a message longer than 32 bytes (the verifier takes any length).

## Acceptance Criteria

1. **AC1**: The SP 800-208 type codes, truncation rule and N24 security category are recorded
   with section citations, and `hbs-lms 0.1.1` SHA-256/192 support is recorded as yes or no with
   a file and line. *Fails if* any parameter used in code lacks a cited source.
2. **AC2**: `frame/lms.py` reproduces RFC 9858 A.1 byte for byte (public key and signature)
   and verifies A.4. Each implementation verifies the other's signatures for H5 and H10 × W2,
   W4 and W8 (Python → hbs-lms: all six sets; hbs-lms → Python: H5 × W2, W4, W8 and H10/W4), and
   refuses one-bit mutations. N32 Python output is unchanged. (Corrected during ticket 1: the
   keys of two implementations cannot agree byte for byte, because hbs-lms derives keys from its
   seed differently. The RFC 9858 test vectors are the byte-level anchor.) *Fails if* any vector
   is refused or any mutation accepted.
3. **AC3**: `LmsVerifierN24` accepts every cross-implementation vector and refuses every
   negative case in the table, without reverting. *Fails if* any valid vector is refused, or any
   mutated one accepted.
4. **AC4**: `contracts/src/` and `rust/src/` are unchanged, and `verify-matrix.csv` reproduces
   exactly. *Fails if* either diff is non-empty.
5. **AC5**: `bench/verify-matrix-n24.csv` holds measured rows for all six cells, with a
   per-hash fit. *Fails if* a cell is missing without a stated reason.
6. **AC6**: EELS proof-frame transaction gas for N24 H10/W2 and H10/W4 at `4ac9c0fd` is
   recorded with receipts. *Fails if* the docs quote a per-transaction N24 figure without a
   receipt behind it.
7. **AC7**: `docs/pq-scheme-evaluation.md` and `docs/pq-el-breakout-1-notes.md` show measured N24
   numbers next to the security argument, the rejection remains unless the owner has reversed it
   in writing, and the [ARITH] projection in this spec is compared with the measurement (stating
   how far off it was). *Fails if* an unmeasured number is presented as measured.

## Validation Commands

Execute every command to validate the feature works correctly with zero regressions.

- `cd contracts && forge build`
- `cd contracts && forge test` (full suite, zero failures)
- `cd contracts && forge test --match-contract LmsN24 -vv --gas-limit 9223372036854775807`
- `cd contracts && forge test --match-contract GasBench -vv --gas-limit 9223372036854775807 && git diff --exit-code ../bench/verify-matrix.csv`
- `cd rust && cargo test` (including the new `hbs-lms` vector test)
- `python3 -I frame/lms.py` self-checks, if any, and the N32 frame-vector regeneration diff
  (`git diff --exit-code` on the regenerated N32 vectors)
- `git diff --stat main -- contracts/src rust/src` → empty
- The EELS run from step 6, at `4ac9c0fd`, with the commit recorded in the output

## Work Breakdown

**Complexity**: M. 8 steps, 4 new files, 3 subsystems (Solidity test verifier and bench, Python
frame tooling with EELS, docs), plus an external pinned dependency (EELS `4ac9c0fd`, `hbs-lms`)
and no migration.

**Recommended tickets**: 4
**Project**: LMS SHA-256/192 measurement

| # | Title | Type | Scope | Domain | Priority | Depends On | AC |
|---|---|---|---|---|---|---|---|
| 1 | Pin SP 800-208 N24 parameters and cross-implementation vectors | chore | Steps 1–2: cited parameters, N24 Python signer, Python ↔ `hbs-lms` vectors | python | 2 | — | AC1, AC2 |
| 2 | Add a test-only SHA-256/192 LMS verifier with differential and negative tests | feature | Steps 3–4: `LmsVerifierN24.sol`, `LmsN24.t.sol` correctness half | solidity | 2 | 1 | AC3, AC4 |
| 3 | Measure N24 verification gas in Foundry and EELS proof frames | feature | Steps 5–6: `verify-matrix-n24.csv`, EELS receipts | solidity | 2 | 2 | AC4, AC5, AC6 |
| 4 | Record measured N24 costs next to the security trade-off | chore | Steps 7–8: docs updated, owner decision brief | docs | 3 | 3 | AC7 |

## Notes

- **Step 1 findings (ticket 1, 2026-12-10).**
  - *Source.* The N24/M24 sets are defined in **RFC 9858** ("Additional Parameter Sets for
    HSS/LMS Hash-Based Signatures", IRTF CFRG, October 2025). The IANA registry (updated
    2025-10-14) cites RFC 9858 for them, and RFC 9858 §9 says the same assignments are included
    in SP 800-208. The SP 800-208 PDF was fetched but its text could not be extracted here, so
    the cross-check against SP 800-208's own tables is **not done**. [INSP of RFC 9858 and IANA]
  - *Parameters* (RFC 9858 Table 1 and Table 2): LMOTS_SHA256_N24_W1/W2/W4/W8 = 0x05–0x08, with
    p = 200/101/51/26 and ls = 8/6/4/0; LMS_SHA256_M24_H5..H25 = 0x0A–0x0E. SHA-256/192 is
    SHA-256 with the final 64 bits omitted (§2.1, FIPS 180-4 §7). `I` stays 16 bytes and `C`
    becomes 24 bytes (§3, §5). [TEST: `frame/lms.py` reproduces A.1, and mutants with a wrong
    `ls` or the wrong truncated end are caught]
  - *Security* (RFC 9858 §8): ≥ 8N−1 = 191 bits in the random-oracle model (Katz16), ≈2^96 with
    Grover. The RFC argues that limiting Grover's depth raises total work (2^t steps cost
    2^(192−t) hashes in total). Two caveats bear directly on PQAA and go into ticket 4:
    (i) if the application must assume that **the signer** cannot make one signature valid for
    two messages, strength drops to **96 bits**, because the signer picks `C` and can search for
    collisions. That matters for PQAA's equivocation evidence (G1), which relies on seeing two
    signatures for one leaf. (ii) A multi-target loss of up to K bits across 2^K public keys.
  - *hbs-lms 0.1.1.* It implements SHA-256/192 (`src/hasher/sha256.rs:78`), with three
    divergences. (a) It encodes N24 with the N32 type codes, so `rust/tests/lms_n24.rs` translates
    them at the boundary [INSP `src/lm_ots/definitions.rs:90-98`; TEST]. (b) For N24/W1 it uses
    ls = 7 where RFC 9858 gives 8 (`definitions.rs:96`) [INSP only; W1 is out of scope and not
    tested]. (c) It accepts an HSS signature with a trailing byte, for N32 as well as N24 [TEST
    `hbs_lms_accepts_a_trailing_byte`]. So hbs-lms is not the reference for length checks;
    `frame/lms.py` and the PQAA verifiers require the exact length.
- **Decision boundary.** This plan does not reverse the 2026-12-10 rejection. A reversal would
  be a separate R3 plan touching `contracts/src/`, the Rust key store and the frame accounts,
  and it needs the owner's written approval of the 2^96 margin.
- **CNSA 2.0 (new input to the rejection, [INSP] 2026-12-11).** The user supplied these quotes on
  2026-12-10. An automated fetch from `media.defense.gov` returned HTTP 403, so the user
  downloaded both PDFs and each quote was checked word for word against them:
  - *Announcing the Commercial National Security Algorithm Suite 2.0* (Cybersecurity Advisory
    PP-22-1338, Sep 2022, Ver. 1.0), Table I "CNSA 2.0 algorithms for software and firmware
    updates", p. 3, LMS row: "All parameters approved for all classification levels. SHA-256/192
    recommended." Table IV (p. 9) repeats it, spelling it "SHA256/192".
  - *CNSA 2.0 and Quantum Computing FAQ* (Cybersecurity Information Sheet U/OO/6072712-26,
    PP-26-3194, Oct 2026, Ver. 2.2), p. 11: "NSA prefers the parameter set in Section 4.2, LMS
    with SHA-256/192, but any choice of XMSS or LMS satisfies CNSA 2.0 requirements."

  This is the strongest argument against the rejection: NSA recommends the 192-bit sets at every
  classification level, so it considers ≈2^96 Grover second-preimage work enough. Limits that
  apply when the docs cite it:
  - (a) CNSA 2.0 lists LMS for signing firmware and software. That is a narrower use than an account
    authorising transactions, where a forgery is immediate and needs no distribution channel.
  - (b) The rejection's other reason, Ethereum's debate about moving above 128 bits, is a
    statement about where this ecosystem is heading. NSA's guidance does not answer it.
  - (c) FAQ p. 11 excludes HSS: "The multi-tree algorithms HSS and XMSSMT are not allowed."
    PQAA uses the HSS encoding with L=1 (one LMS tree). The documents do not say whether that
    counts as LMS.
  - (d) Both documents require stateful signing in hardware (advisory p. 3; FAQ p. 12, HSM, and
    backups that cannot reuse state).
  - (e) FAQ p. 27: "Cryptocurrencies are typically not considered NSS". CNSA 2.0 is evidence for
    this decision, not a requirement on it.

  Step 7 sets both sides out for the owner.
- **Interaction with §3.1.** The rejection argued from a possible move *above* 128 bits. N24
  moves LMS the other way, but LMS needs only second-preimage resistance (RFC 8554's `C`
  randomisation), so the relevant comparison is 2^96 against 2^128 Grover second-preimage work,
  not collision bounds. State it that way in step 7.
- **Projection to check against the measurement ([ARITH]):** H10/W4 average chain hashes
  ≈ 382.5 (N24) against ≈ 502.5 (N32; 496 measured). At 287 gas per hash, ≈ 110k against
  ≈ 144k. Signature 1,504 B against 2,512 B (−1,008 B ≈ −64.5k gas at 64 gas per byte).
  N24/W2 H10: 2,704 B. N24/W8 H10: 904 B but ≈ 3,315 average chain hashes (≈ 0.95 Mgas):
  not viable, as the analysis said.
- **Worst case.** The submitted analysis's worst case (every chain at maximum) cannot occur,
  because the checksum digits fall as the message digits rise. Step 5's edge cases measure the
  real maximum.
- No new library. `hbs-lms` is already pinned. If step 1 finds it lacks SHA-256/192, choosing a
  replacement is a dependency decision to raise with the owner.
- The scratch script used for the audit is
  `/private/tmp/claude-501/s/012608088913/scratchpad/lms_n24.py` (not committed).

## Outcome (2026-12-10)

Tickets 1–4: PRs #108 (vectors), #109 (verifier), #110 (gas), and the docs PR.

**Projection against measurement (AC7).**

| Quantity | [ARITH] projection | Measured | Off by |
|---|---|---|---|
| H10/W4 average chain hashes, N24 | 382.5 | 404 (32 samples) [TEST] | +5.6%. Checksum digits are not uniform, so the projection's mean is low; N32 measured 496 against 502.5 |
| H10/W4 chain-hash gas, N24 | ≈ 110k | 404 × 286 ≈ 115.5k [TEST] | +5% |
| H10/W4 verification gas, N32 → N24 | ≈ −24% (chain work only) | −18.8% [TEST] | the fixed part shrinks less than the chains |
| Floor-bound saving, 64 gas per byte | −64.5k (W4, 1,008 B) | W4 is not floor-bound. At W2: −122,880 = 64 × 1,920 B exactly [EELS] | the projection used the wrong W |
| N24/W8 | ≈ 0.95 Mgas, not viable | 0.99–1.02M average [TEST]; 1.82M per transaction declared at worst case [EELS] | confirmed not viable |
| The submitted analysis's headline (−31%) | — | −21% (W4, p99.99) to −39% (W2) per transaction [EELS] | its model was wrong, but its direction was right |

**Not done:**
- the SP 800-208 table cross-check (its PDF text was not extracted);
- N24/W1 (no independent implementation);
- differential fuzzing against `frame/lms.py` (fixed vectors only).

**Decision:** for the owner (`docs/pq-scheme-evaluation.md` §6.1). The rejection stands until
then.
