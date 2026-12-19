# Phase 9 report: post-quantum authority, proof replacement and transaction identity

Branch `research/phase9-proof-replacement` from `main` @ `33d3bd4`, 2026-12-18. EIP-8141 master
`d2bd6d42`. The owner's brief asked for "Phase 8". Phase 8 already exists in this repository, so this
is Phase 9 ([`phase9-progress.md`](phase9-progress.md)). No claim here is [PROOF]. Labels:
[SPEC] [PAPER] [MC] [TEST] [INSP] [ASSUMED] [ARITH].

**Question.** EIP-8141 lets several proofs stand behind one signed payload. How does a stateful
post-quantum signer (LMS) keep each one-time key single-use, when the identifier a wallet sees may or
may not cover the proof?

**Answer.** By keying every decision on `(key, leaf, signed message)` and never on a transaction
identifier:
- bind each leaf durably to one message before its signature leaves the signer;
- serve repeats from the record;
- never return a leaf.

PQAA's key store already does this. Within the model's bounds it keeps one-time use under every
identifier examined, both merged and proposed [MC]. The identifier choice matters to applications,
not to the signer's safety. A signer that infers consumption from any identifier loses one-time use
under all of them [MC].

## 1. Findings, by importance

1. **Inferring consumption from transaction IDs breaks one-time use, under every identifier.**
   - A signer that releases a leaf when a lookup of its transaction misses signs two messages with
     one leaf under master's RLP IDs, #12974's IDs, and strategies A and B [MC `PR_Rpc_*`].
   - No relayer or reorg is needed: two payloads competing for one nonce are enough.
   - #12974 does not repair this. The flaw is releasing a leaf whose signature has left the signer.
   - The repository's signer never does this [INSP], and its rule holds in all profiles [MC
     `PR_Safe_*`, identical state counts under M and 74].
2. **The two identifier designs fail in opposite directions.**
   - Under master and #12845, a lookup **miss** does not mean "my payload is not on chain": the same
     payload can be included with another proof [MC `PR_Infer_Payload_M`]. On a real client the miss
     itself was seen: Nethermind returned `null` for a transaction replaced by a re-signed fee bump,
     its nonce consumed by the replacement [TEST, R2]. That case is a different payload. The
     same-payload case was not executed on a pool, because Nethermind refuses a same-fee swap.
   - Under #12974 and SSZ-45B, a **hit** does not say which proof is on chain, and an invalid variant
     shares the valid one's ID [MC `PR_Infer_Proof_74`; TEST stage 4 case 3].
   - Neither is a safety problem for a signer that follows (1). Both are API facts that wallets,
     agents and sponsors must design for.
3. **Re-signing an unchanged message with a fresh randomiser is OTS reuse.**
   - With RFC 8554's random `C`, re-signing the same `D` on the same leaf gave two valid proofs.
     Both were included, and between them they revealed lower positions on 100 of 133 chains (W2)
     [TEST].
   - PQAA's deterministic `C` (spec §3.3) prevents this. It is AP2's value-level property
     (`authority-properties.md` §3) in its first executed instance.
   - No forgery was found in 2 × 10⁷ trials [TEST]. Safety does not rest on that.
4. **Master's mempool admits LMS proof frames only from a wallet that counts before signing.**
   - At `MAX_VERIFY_GAS = 100,000`, no parameter set fits at a fixed declared limit.
   - Counting chain hashes before binding a leaf gets 61–99.9% of W2 signatures in, under 48% of
     W1, and no W4 or W8 [ARITH on TEST costs].
   - Counting costs about one hash per candidate and no leaf.
   - At W4 (300k cap) the exact limit also saves 54,065 gas per transaction [ARITH, formula checked
     on 253 executed transactions].
5. **Designs A and D survive #12958 unchanged in cost, apart from the removed `TXPARAM`.**
   - The account writes a zero `msg` and `HASCLAIM` resolves it [TEST: EELS 4209 + #12958 patch, controls
     8/8, DH6 17/17, extra cases 24/24; Nethermind #17051 36/36].
   - Verifier gas is unchanged.
   - `m = 40` costs +38 where execution binds (was +67).
   - Master's intrinsic 9,000 moves every transaction by exactly −3,000 [TEST, 720/720].
6. **Second client.** Nethermind PR #17051, which implements #12931, #12954 and #12958, agrees with EELS:
   - on every case;
   - on gas, frame by frame (8/8);
   - on transaction hashes against an independent implementation (14/14) [TEST].

   On its pool, a third party cannot swap a pending transaction's proof: the swap carries the same
   fees and is refused as an underpriced replacement [TEST]. Geth's frame branch predates the claim
   format and was not compared.
7. **Strategy B's `D_B` does not commit the claim's key or message** (stage 4, cases 8 and 9). It
   commits only the proof frame's data length, which grows with `m` (case 17; my expectation was
   wrong). B accounts rebuild their own claim, so this is not an attack. But B's proof-frame rule is
   not yet ported to the #12931 claim format.
8. **Gaps in the Rust signer.**
   - `pqaa frame-sign` computes the old (`dc5d5fa6`) Keccak signature hash.
   - `Digest32` cannot hold a 40-byte `D`.
   - The signer does not count chain hashes, so it cannot target master's admission limit.

## 1a. The mandate's questions

| Question | Answer |
|---|---|
| What changed? | Upstream, master's claim format, the SHAKE256 signature hash, the removal of `TXPARAM`, intrinsic 9,000, and data cost outside `MAX_VERIFY_GAS`. Proposals would change the identity (#12974) and the encoding (#12845). Here, the claim accounts no longer read `TXPARAM` (stage 3). |
| What remains compatible? | Designs A and D, unchanged in verifier cost (finding 5). The key store's rule, under every identifier (finding 1). Every earlier result that does not depend on the identity or on `TXPARAM`. |
| Which assumptions were invalidated? | That an account can read the signature hash by `TXPARAM`, which is now removed. That an RPC-ID miss means "not included", which fails under master and #12845. That an RPC-ID hit names the proof, which fails under #12974. Neither identifier assumption was used by PQAA's signer. |
| Which existing results remain valid? | The key-store models and tests, A/D gas (moved by exactly −3,000), and strategy B's digest. B's proof-frame rule still has to be restated for claims. |
| What new evidence was produced? | Identities 198/198, the 25-case matrix, 24 TLA+ configurations, EELS runs at #12958 and #12966, a Nethermind run, admission and counting arithmetic (§5). |
| What remains unresolved? | Large TLA+ bounds. RLP-74 and SSZ identities on a client. Admission at 100k on a node. Geth. Strategy B on claims. The claim layout, if variable lengths are removed (§6). |
| Does Ethereum require a specification clarification? | No normative change is needed for signer safety. Two non-normative clarifications would help, and are drafted as questions, not proposals: what a lookup miss means once the nonce is used, and a stateful-signer note in Proof Malleability ([`phase9-upstream-feedback.md`](phase9-upstream-feedback.md)). |
| Does PQAA require an architectural change? | No. Three implementation gaps in the Rust signer, if the frame path is adopted (finding 8). |

## 2. Assurance

What is established, and how far each result reaches, is in
[`assurance-ledger.md`](assurance-ledger.md) §8a. The threats are in [`threat-model.md`](threat-model.md) T17.

- **Model-checked within bounds, not proved:** the safety of the signer rule.
- **Assumed:** LMS strong unforgeability against parties without the key. The EIP's "Proof
  Malleability" section rests on it, for RLP-M and SSZ-45 IDs to be stable.
- **Not executed:** RLP-74, SSZ-45 and SSZ-45B on any client (identities only, from vectors). Admission
  at 100k on a node.

## 3. Documents and files

| Document | Content |
|---|---|
| [`phase9-progress.md`](phase9-progress.md) | stage record: pins, commands, what ran |
| [`phase9-specification-matrix.md`](phase9-specification-matrix.md) | rules per revision, and what each identifier lets a signer conclude |
| [`phase9-proof-replacement.md`](phase9-proof-replacement.md) | identities, the 25-case matrix, OTS reuse, signer invariants P1–P9, TLA+ results |
| [`phase9-measurements.md`](phase9-measurements.md) | gas at master, admission, counting, Nethermind, Geth status |
| [`phase9-cryptographic-dependencies.md`](phase9-cryptographic-dependencies.md) | which primitive each property rests on |
| [`phase9-agent-authority.md`](phase9-agent-authority.md) | ERC-8001 / ERC-8107 and agent runtimes (both read, not modified) |
| [`phase9-upstream-feedback.md`](phase9-upstream-feedback.md) | brief and local draft comments for #12845 and #12974 (not posted) |
| `threat-model.md` T17, `assurance-ledger.md` §8a | updates |

Code and data:
- `frame/`:
  - `PqaaClaimAccountZ.yul` and its `.hex`;
  - `eels_claim_z.py`, `txid.py`, `identity_vectors.py`, `proof_replacement.py`,
    `phase9_verify_budget.py`, `phase9_limit_search.py`, `phase9_limit_gas.py`, `nethermind_claim_z.py`;
  - `eels-patches/eels-4209-eips12958.patch`, `eels-4209-eips12966.patch`;
  - `upstream/` (3 pinned vector files);
  - `results/` (6 new directories);
  - `build.py` (one object added; every existing hex rebuilt byte for byte).
- `tla/`: `ProofReplacement.tla`, `gen_proof_replacement.py`, 24 configurations, `PR_expected.json`,
  `summarize_pr.py`, raw output and `results/PR_SUMMARY.md`.

No contract in `contracts/`, no Rust code and no existing Yul object was changed. ERC-8001 and
ERC-8107 were not touched.

## 4. Commands

```
# EELS: execution-specs PR #4209 @ 23830a199 (uv venv); patched tree = 4209 + eels-4209-eips12958.patch
<4209>/.venv/bin/python frame/eels_claim_key.py --results DIR                 # stage 2 baseline, byte-identical
<4209+12958>/.venv/bin/python frame/eels_claim_z.py --results DIR             # stage 3
<4209+12958>/.venv/bin/python frame/identity_vectors.py                      # 198/198
<4209+12958>/.venv/bin/python frame/proof_replacement.py                     # stage 4
cd tla && python3 gen_proof_replacement.py && ./run.sh ProofReplacement <cfg>; python3 summarize_pr.py
<4209+12958+12966>/.venv/bin/python frame/eels_claim_z.py --results DIR       # stage 6
python3 -I frame/phase9_verify_budget.py DIR; python3 -I frame/phase9_limit_search.py DIR
<venv>/bin/python -I frame/phase9_limit_gas.py
docker build -t pqaa-nethermind:pr17051-a24e8a9 <nethermind @ a24e8a9956>
<venv>/bin/python -I frame/nethermind_claim_z.py chainspec … ; docker run … ; … run
```

Machine: Apple M5 Pro, 24 GiB, macOS 26.6. TLC: `tla2tools.jar` sha256 `2889a657…c77c`, OpenJDK
17.0.21.1, 2 workers.

## 5. Measurements (headline)

| Measurement | Value | Label |
|---|---|---|
| VERIFY gas, key in storage / code | A 4,852 / 714; D 6,977 / 771 | [TEST] |
| `m = 40` − `m = 32`, execution-bound | +38 (verifier +6, 8 claim bytes +32) | [TEST], [ARITH] split |
| D − A | −2,048 (floor-bound); +1,332 storage, −736 code (execution-bound) | [TEST], unchanged |
| Intrinsic 9,000 | −3,000 on 720/720 rows | [TEST] |
| H5/W2 transaction gas at master | 306,344 (floor-bound at every admissible limit) | [TEST] + [ARITH] |
| Admission at 100k, counting wallet | H5/W2: 99.9% (code), 89–94% (storage); H10/W2 D storage: 61% | [ARITH] |
| Count-before-sign | 1.0 attempts (cap, fee bump on miss); 184 / 444 attempts for the exact limit, 13 / 20 ms in Python | [TEST] |
| TLA+ | 24 configurations: 19 as expected, 3 expectations wrong (kept), 2 incomplete | [MC] |
| Nethermind #17051 | 36/36 cases; gas 8/8; hashes 14/14 | [TEST] |

## 6. Risks

- **The claim format may change.** The EELS #4209 author plans to remove variable-length claims.
  Design D relies on a 64-byte key, so it would need rework. Design A and every identity result
  would not.
- **#12974 is in draft; #12845 is being re-based.** The analysis covers either outcome. The upstream
  drafts (stage 8) are written to stay valid whichever way they go.
- **The second client is an open PR.** Its agreement holds for that commit only.
- **Assumptions:** strong unforgeability of LMS against third parties [ASSUMED]; A-PRF and A-NOFAULT
  for deterministic `C`; A-ONESTORE for agents sharing a key.
- **Bounds:** the large TLA+ configurations did not finish in 30 minutes.

## 7. Next steps (the owner decides)

1. **Upstream:**
   - the #12845 comment is posted
     ([`phase9-upstream-feedback.md`](phase9-upstream-feedback.md) §2a), so follow its three
     questions;
   - hold the #12974 draft while that PR is a draft.
2. **Signer, if adopted:**
   - compute master's signature hash in `pqaa frame-sign`;
   - widen `Digest32` to bind a 40-byte `D`;
   - count chain hashes before binding (declare the cap less VERIFY, and bump the fee by 1 wei on a
     miss).
3. **Strategy B on the #12931 claim format**, with its proof-frame rule restated for claims.
4. **When upstream settles:**
   - re-run `txid.py` against #12845 re-based on merged EIP-8526;
   - re-run the Nethermind harness on the merged client;
   - test Geth once it implements #12931.
5. **TLA+:** complete the `_Large` runs, if a longer budget is approved.
