# Phase 9: proof replacement, transaction identity and the stateful signer

Workstreams C (identity), D (signer invariants) and E (TLA+). Progress record and pins:
[`phase9-progress.md`](phase9-progress.md). Profiles: [`phase9-specification-matrix.md`](phase9-specification-matrix.md).

**Question.** EIP-8141 leaves proof bytes unsigned. One signed payload can therefore travel with
several proofs. How does a stateful post-quantum signer (LMS, one-time leaves) keep each leaf
single-use, when the identifier a wallet tracks may or may not cover the proof?

## 1. Vocabulary

Each symbol is defined per profile. The profiles are pinned in the matrix document:

| Profile | Status | Definition |
|---|---|---|
| RLP-M | EIP-8141 master `d2bd6d42`, merged | RLP payload, SHAKE256 signature hash, witness-bound transaction hash |
| RLP-74 | EIPs #12974 @ `8fa14ad8`, open | RLP-M with transaction hash = 32-byte signature hash, plus a full hash for gossip |
| SSZ-45 | EIPs #12845 @ `63e36f07`, open | SSZ with SHAKE256/320 tree hashes; transaction hash over the transaction root |
| SSZ-45B | review 6409573710 (Ben Adams), not in any PR | SSZ-45 with transaction hash = 32-byte signature hash and a full hash over the serialization |

| Symbol | RLP-M | RLP-74 | SSZ-45 | SSZ-45B |
|---|---|---|---|---|
| `P` (signed payload) | the RLP payload with each proof elided to `[claim, len(proof)]` | same | `tx.payload` (claims and 4-byte proof lengths in `data`) | same |
| `π` (ordered proofs) | the proof bytes of the proof frames, in frame order | same | `tx.proofs` | same |
| `R_P` | none (no tree); the signing preimage plays its part | none | `hash_tree_root(tx.payload)`, 40 bytes | same |
| `R_π` | `witness_hash = keccak(‖ keccak(π_i))` | not defined | `hash_tree_root(tx.proofs)`, 40 bytes | same |
| `R_TX` | none; the trie value is `0x06 ‖ rlp(full payload)` | same | `H(R_P, R_π)`, 40 bytes; trie value `0x06 ‖ R_TX` | same |
| `H_sig` | `shake256(0x06 ‖ rlp(elided), 40)`; the 32-byte one is its prefix | same | `shake256(0x81 ‖ R_P ‖ domain, 40)` | same |
| `H_rpc` | `keccak(0x06 ‖ rlp([H_sig[:32], R_π]))` | `H_sig[:32]` | `keccak(0x06 ‖ R_TX)` | `H_sig[:32]` |
| `H_full` (gossip) | = `H_rpc` | `keccak(0x06 ‖ rlp(full payload))` | = `H_rpc` | `keccak(0x06 ‖ serialize(tx))` |
| `D` (what the LMS key signs) | the resolved claim `msg`: `H_sig[:m]` for a zero `msg` (canonical), a literal `msg` otherwise, `D_B` under strategy B | same | same | same |
| `K` (LMS key identity) | the stored public key; in the claim as `keccak(pkHash ‖ window)` (design A) or `k0[:24] ‖ T1 ‖ window` (design D) | same | same | same |
| `q`, `n`, `W(n)` | leaf; account nonce; `W(n) = {q : floor(q / K) = n − n₀}` | same | same | same |
| `S_t` | signer state: `next`, bound map `q ↦ D`, burnt set, replicas (`rust/src/keystore.rs`) | | | |
| `C_t` | canonical chain at `t`: nonce, included transactions, finalized prefix | | | |

**Four kinds of equality, kept apart:**

- **Byte equality**: two encodings are the same bytes. `H_full` tests it.
- **Hash equality**: two objects have the same value of a named hash. This depends on the profile: two
  transactions with equal `H_rpc` under RLP-74 can differ in bytes.
- **Semantic equivalence**: same payload, so the same execution (EIP-8141 "Unsigned proof bytes":
  "Replacing a valid proof with another valid proof of the same claim and length … changes neither
  what other frames execute nor what the transaction costs").
- **Authorisation equivalence**: same `(K, D)` under the account's policy. This is what the signer must track.

## 2. Identities: independent implementation and upstream cross-check [TEST]

`frame/txid.py` computes every identity of every profile from the field definitions, using hashlib
only. It uses no EELS and no remerkleable; no remerkleable release has the 40-byte SHAKE256/320 hasher.
`frame/identity_vectors.py` checks it against the upstream vectors, pinned in `frame/upstream/`:

| Profile | Vectors | Fields | Agree |
|---|---|---|---|
| RLP-M | `assets/eip-8141/transaction-hash-vectors.json` @ `d2bd6d42` | 60 | **60** |
| RLP-74 | the same file @ #12974 `8fa14ad8` | 48 | **48** |
| SSZ-45 | the same file @ #12845 `63e36f07` (incl. raw serialization, partial reconstruction) | 90 | **90** |

A later head of #12845, `0bbcebe8` (2026-12-19), was checked the same way: 97 of 97 fields
(`--profile SSZ-45R`, `frame/results/phase9-identity-12845-0bbcebe8/`). It hashes only the payload into the transaction
hash. The matrix in §3 was not re-run for it.

Master moved to `c1f411a6` on 2026-12-19, and was checked the same way: 90 of 90 fields (`--profile RLP-M2`,
`frame/results/identity-c1f411a6/`). Its transaction hash is the 32-byte signature hash, so replacing a proof with one of
the same length does not change it. Peers use a separate payload hash that covers the proofs. RLP-M in this document
remains `d2bd6d42`. The matrix in §3 was re-run for `c1f411a6` on 2026-12-20
(`frame/results/phase9-identity-c1f411a6/`): the 24 cases give the same table, and the transaction hash behaves as the
**74** column, the payload hash as **F**. So point 2 of §3 now applies to master: an invalid variant shares the transaction
hash of the valid one. Nethermind's pool keeps them apart [TEST] (`frame/results/nethermind-c1f411a6/`).

Output: `frame/results/phase9-identity/upstream-crosscheck.csv`. In addition, every RLP transaction
built in §3 has txid's signature hash asserted equal to EELS's.

SSZ-45B has no upstream vectors. Its two hashes are `H_sig[:32]`, checked as above, and the Keccak of
the serialization, which is checked byte for byte (`rawTransaction`).

## 3. The replacement matrix [TEST]

`frame/proof_replacement.py` on EELS 4209+12958 (`frame/eels-patches/`), account `PqaaClaimAccountZ`,
design D, `m = 32`, H5/W2, `K = 4`, nonce 2 (window `[8, 12)`), leaf 8. Each case changes one thing
against a reference. All identities are computed in all four profiles. The variant is executed in
its own block. Expected outcomes are written in `CASES` and were fixed before the first run.
Output: `frame/results/phase9-identity/replacement-matrix.{csv,json}`.

Columns: **S** signature hash, **M** `H_rpc` in RLP-M, **74** `H_rpc` in RLP-74 (= SSZ-45B `H_rpc`),
**F** `H_full` in RLP-74 and SSZ-45B, **45** `H_rpc` in SSZ-45, **T** SSZ `R_TX`, **D** the LMS
message, **B** strategy B's `D_B`. ● changes, · does not. "claim" = the verifier accepted the proof
frame; "auth" = `VERIFY` approved.

| # | Variant | S | M | 74 | F | 45 | T | D | B | claim | auth | New leaf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | identical | · | · | · | · | · | · | · | · | yes | yes | no |
| 2 | other valid proof, leaf 9 (same window) | · | ● | · | ● | ● | ● | · | · | yes | yes | **yes: second leaf, same `D`** |
| 2b | same leaf re-signed, deterministic `C` | · | · | · | · | · | · | · | · | yes | yes | no: identical bytes |
| 2c | same leaf, second randomiser `C` | · | ● | · | ● | ● | ● | · | · | yes | yes | **leaf 8 signs a second `Q`** |
| 2d | leaf 12 (next window) | · | ● | · | ● | ● | ● | · | · | **no** | no | — |
| 3 | bit-flipped proof | · | ● | · | ● | ● | ● | · | · | no | no | no |
| 4 | declared length +1 (SSZ only) | ● | n/a | n/a | ● | ● | ● | ● | n/a | — | — | refused by the SSZ form check; not executed |
| 5 | proof +1 byte, re-signed over the new length | ● | ● | ● | ● | ● | ● | ● | ● | no (verifier rejects padding) | no | yes |
| 5b | proof +1 byte, old signature hash (relayer pads) | ● | ● | ● | ● | ● | ● | · | ● | no | no | no |
| 6 | two proofs of one claim, swapped | · | ● | · | ● | ● | ● | · | · | yes | yes | no |
| 7 | verifier → accept-all contract, re-signed | ● | ● | ● | ● | ● | ● | ● | ● | yes | **no** | yes |
| 8 | claim key → window 3 (leaf 12), nonce 2 | ● | ● | ● | ● | ● | ● | ● | **·** | yes | no | yes |
| 9 | claim `msg` → literal | ● | ● | ● | ● | ● | ● | ● | **·** | yes | no | yes |
| 10 | nonce 3, leaf 12 | ● | ● | ● | ● | ● | ● | ● | ● | yes | yes | yes (new window) |
| 11 | `nonce_keys = [1]` | ● | ● | ● | ● | ● | ● | ● | ● | not reached | no (static) | — |
| 12 | `max_fee` +10%, re-signed (leaf 9) | ● | ● | ● | ● | ● | ● | ● | **·** | yes | yes | yes under A; **no under B** |
| 12b | `max_fee` +10%, old proof | ● | ● | ● | ● | ● | ● | · | · | no | no | — |
| 13 | SENDER limit, re-signed | ● | ● | ● | ● | ● | ● | ● | ● | yes | yes | yes |
| 13b | proof-frame limit, re-signed | ● | ● | ● | ● | ● | ● | ● | **·** | yes | yes | yes under A; no under B |
| 14 | chain ID 2 | ● | ● | ● | ● | ● | ● | ● | ● | not reached | no | — |
| 15 | SENDER target, re-signed | ● | ● | ● | ● | ● | ● | ● | ● | yes | yes | yes |
| 16 | two SENDER frames swapped, re-signed | ● | ● | ● | ● | ● | ● | ● | ● | yes | yes | yes |
| 17 | `m` 32 → 40 | ● | ● | ● | ● | ● | ● | ● | ● | yes | yes | yes |
| 18 | RLP → SSZ, same fields | ● (RLP vs SSZ) | | ● (RLP-74 vs SSZ-45B) | | | | ● | | not executed | | yes |

**23 of 24 matched the written expectation.** The mismatch: case 17. I expected `D_B` to stay; it
changes, because `D_B` commits each proof frame's data length, and `m` is in the claim. The
expectation was wrong; the digest behaves as specified (`frame/STRATEGY_B.md` v3).

### What the matrix establishes

1. **Two distinct valid LMS proofs of one claim exist for this account configuration.** This was
   established, not assumed, in case 2: leaves 8 and 9 both lie in window 2, and both proofs were
   included in separate blocks. The source is the key holder signing the same `D` twice. A third
   party cannot produce one, assuming LMS strong unforgeability. The protocol verifiers' rationale
   says the same for leanSPHINCS. In designs A and D, there are `K` leaves per nonce, so up to
   `K` valid proofs of a claim can exist. They have the same length, so the signature hash is the
   same.
2. **Every proof-only change keeps `H_sig`, `D` and `D_B`, and changes `H_full`, `R_TX` and RLP-M's
   `H_rpc`.** RLP-74 / SSZ-45B `H_rpc` stays. This holds for valid replacements (2, 2c, 6) and invalid
   ones (2d, 3) alike. **Under RLP-74, an invalid variant shares the RPC identifier of the valid
   one** (case 3). A wallet that looks a transaction up by RPC ID cannot tell from the ID which
   variant it holds.
3. **Every payload change changes everything.** That includes the declared proof length, which the
   signature hash commits (cases 4, 5, 5b). A relayer cannot pad a proof, and the verifier also
   refuses a padded signature that is signed over the padded length (case 5).
4. **Verification and authorisation are distinct.** In cases 7, 8 and 9, the claim holds and the account
   refuses: an accept-all verifier, a window of another nonce, a literal message. Under the
   canonical strategy, a fee bump without a new signature is refused by the verifier, not the
   account (12b).
5. **Strategy B's `D_B` does not commit the claim's key or message** (8, 9), nor fees or proof limits
   (12, 13b, by design). It commits only the proof frame's length. A B account rebuilds its own claim
   from state, so this does not let a relayer change B's claim. But under the new claim format,
   `D_B` does not bind any other proof frame's claim, beyond its length. B still needs its
   proof-frame rule (only its own verifier, or a protocol verifier). The rule is not yet ported to
   the #12931 format (§7).
6. **Same-leaf re-signing (2b, 2c).** PQAA derives `C` from `(SEED, q)` (spec §3.3), so re-signing
   gives the same bytes. A signer that draws `C` at random, as RFC 8554 §4.5 does, produces two
   different valid signatures from one leaf for one `D` (2c: both included). The leaf has then signed two
   LM-OTS digests `Q`, an OTS reuse. This holds even though `D` is the same.

### OTS reuse: what was and was not shown (`ots-reuse.json`)

- **Executed:** for H5/W2 and H5/W8, two signatures of leaf 8 over one `D` with different `C` both
  verify. They reveal different chain positions: 100 of 133 chains (W2) and 34 of 34 (W8) at a
  lower position than one of the signatures alone.
- **Not shown: a forgery.** For W8 I ground 20,000,000 values of `C'` for a different transaction at
  the same nonce, needing every digit of `Q'`, the checksum included, at or above the revealed
  minimum. None was found. A 200,000-sample Monte Carlo estimate of the per-trial probability gave
  0 hits for both W2 and W8. My pre-run estimate of about 10⁻⁶ for W8 ignored the checksum digits.
  The checksum moves against the message digits, which is its purpose. The RFC 8554 security
  argument does not depend on a forgery being cheap, so this negative result does not make reuse
  safe. It only means this experiment did not exhibit one.

## 4. Signer invariants (Workstream D)

Where each property is enforced, in the repository at `33d3bd4` plus this phase:

| Property | Enforced by | Evidence | Status |
|---|---|---|---|
| **P1** one message per `(K, q)` | key store: `Bound(D)` never changes; merge refuses or burns two digests for one leaf (`rust/src/keystore.rs` §7.3) | [MC] `KeyStore*.tla` `NoDoubleSign`, `PR_Safe_*` `OneTimeUse`; [TEST] Rust suite, kill test | **holds for PQAA**, which uses a deterministic `C`. **Qualification:** for a signer with a random `C`, P1 must be over the LM-OTS digest `Q` (or over `(D, C)`), not `D`. Re-signing the same `D` at the same leaf is then a reuse (§3 case 2c). This is the gap between P1 and AP2 that `authority-properties.md` §3 states; AP2, over signature values, is the right property, and case 2c is its first executed instance |
| **P2** durable allocation | bind written to all replicas before signing; `next` never decreases; nothing returns to `Free` | [MC] `FS_Bug_ReleaseFirst`, `PR_Bug_ReleaseFirst` (negative controls fail as they should); [TEST] `kill_boundaries` | holds; rests on A-MONO and A-ONESTORE (`PR_Bug_NaiveRestore` fails without A-MONO) |
| **P3** RPC ID is never evidence of safety | the store is keyed by `D`; it reads no transaction identifier | [INSP] `frame_sign(nonce, digest)`; [MC] `PR_Safe_*_M` and `_74` give identical state counts (the signer never reads the ID) | holds |
| **P4** authorisation binding | account (`HASCLAIM` over its own claim: key, window, `msg`) + verifier (signature under the key in the claim, window check) | [TEST] Stage 3 DH6 17/17, extra 24/24; matrix 7, 8, 9 | holds on EELS 4209+12958 |
| **P5** replacement safety | as P1: a changed `D` needs a leaf not bound to another digest | [MC] `PR_Safe_*` with fee replacement and `RetryFreshLeaf` | holds |
| **P6** safe retransmission | `frame_sign` re-signs a leaf already `Bound(D)` in the window: same bytes, no new leaf | [INSP] `keystore.rs` `frame_sign`; [TEST] existing Rust tests; [MC] `SafeSign` record path | holds (deterministic `C`); **random-`C` signers must retransmit stored bytes, not re-sign** |
| **P7** finality independence | the store never unconsumes on reorg; `frame_sync` only burns | [MC] `FS_Bug_UnconsumeOnReorg` (control), `PR_Safe_*` with reorgs | holds |
| **P8** agent concurrency | in-process mutex + inter-process lock on every replica; one transition at a time | [INSP]; [TEST] `processes_frame_sign_under_kills`; [MC] `PR_*` two agents, atomic allocation | holds under A-ONESTORE. Two **separate** stores for one key (agents with their own copies) break it: `FS_Bug_TwoChains_SeparateStores` |
| **P9** no inference of the included proof from a receipt | the signer makes no such inference | [MC] `PR_Infer_Proof_74` (a signer that does is wrong under RLP-74) | holds for PQAA; **an application that does is wrong under RLP-74 and SSZ-45B** |

**Gaps found [INSP]:**

- `rust/src/frame.rs` still computes the `dc5d5fa6` Keccak signature hash, with its signature list. A caller
  that uses the store directly with a `d2bd6d42` digest (`frame_sign(nonce, sighash[:32])`) is
  correct. The CLI path `pqaa frame-sign` is not.
- `Digest32` is 32 bytes. **The store cannot bind a 40-byte `D`**, so it cannot sign `m = 40`
  claims. Binding `sighash[:32]` and signing 40 bytes would break P1's record: the bound map would
  no longer name the message signed.
- With `K > 1`, the store *can* sign the same `D` on a second leaf, if a caller asks for a different
  nonce. Same `D` with a different nonce is impossible for a canonical `D`, which commits the nonce.
  For strategy B's `D_B`, which also commits the nonce, it is likewise impossible. No path today
  produces a second proof of one claim. It would take a caller that sidesteps `frame_sign`.

## 5. TLA+: `ProofReplacement.tla` (Workstream E)

`tla/ProofReplacement.tla`, configurations from `tla/gen_proof_replacement.py` (expected verdicts in
`tla/PR_expected.json`, written before each run), summary `tla/results/PR_SUMMARY.md` (from
`summarize_pr.py`), raw output `tla/results/PR_*.out`. TLC: `tla/tla2tools.jar` (sha256
`2889a657…c77c`, source build 5073dc5), OpenJDK 17.0.21.1, 2 workers. Command:
`./run.sh ProofReplacement <config>`.

**Model.** Payload `[n, c, f]`, where `c` stands for frames, targets and values. A proof is `(q, D)`, and
its bytes are a function of `(q, D)` because `C` is deterministic. `D` is the whole payload under A,
and `[n, c]` under B. A proof is valid iff `D = Msg(p)` and `q ∈ W(n)`. RPC ID: `<<p, proof>>` (RLP-M; SSZ-45
behaves the same) or `p` (RLP-74; SSZ-45B the same). Two agents share one key. The model also has:

- a relayer that may substitute any published proof valid for the same payload;
- a builder that includes any valid pending transaction;
- bounded reorgs and finality;
- crash (loses unpersisted state), backup and restore (naive, or refused by A-MONO);
- window exhaustion.

The two signers:

- **Safe**: the repository's rule. Keyed by `D`; durable before release; never releases a leaf.
- **Rpc**: the weakened one. It dedups by RPC ID, which is only possible before signing under RLP-74.
  When the nonce of a submission is used but a lookup of the submission's RPC ID misses, it returns
  the leaf to the pool. On a hit, it records which proof it believes was included.

**Fairness.** None: only safety invariants are checked. **Unchecked:** liveness (whether a request is
eventually included), byte-level encodings, more than two agents, more than one reorg in the small
configurations.

| Config | Invariants | Expected (before run) | Result [MC] | Distinct states | Depth / trace |
|---|---|---|---|---|---|
| `PR_Safe_A_M` | TypeOK OneTimeUse AuthBinding | holds | holds | 231774 | 12 |
| `PR_Safe_A_74` | TypeOK OneTimeUse AuthBinding | holds | holds | 231774 | 12 |
| `PR_Safe_B_M` | TypeOK OneTimeUse AuthBinding | holds | holds | 223652 | 12 |
| `PR_Safe_B_74` | TypeOK OneTimeUse AuthBinding | holds | holds | 223652 | 12 |
| `PR_Safe_A_74_FreshRetry` | TypeOK OneTimeUse AuthBinding | holds | holds | 1109878 | 18 |
| `PR_Safe_A_M_FreshRetry` | TypeOK OneTimeUse AuthBinding | holds | holds | 1109878 | 18 |
| `PR_Canary_SwapIncluded_FreshRetry` | NoSwapIncluded | VIOLATED: NoSwapIncluded | VIOLATED: NoSwapIncluded | 78 | trace 5 |
| `PR_Safe_A_74_Large` | TypeOK OneTimeUse AuthBinding | holds | **incomplete**: no violation in 30 min | 54,319,537 | 12 (partial) |
| `PR_Safe_B_M_Large` | TypeOK OneTimeUse AuthBinding | holds | **incomplete**: no violation in 30 min | 58,564,428 | 11 (partial) |
| `PR_Bug_ReleaseFirst` | OneTimeUse | VIOLATED: OneTimeUse | VIOLATED: OneTimeUse | 15 | trace 3 |
| `PR_Bug_NaiveRestore` | OneTimeUse | VIOLATED: OneTimeUse | VIOLATED: OneTimeUse | 979 | trace 5 |
| `PR_Rpc_A_M` | OneTimeUse | VIOLATED: OneTimeUse | VIOLATED: OneTimeUse | 965 | trace 6 |
| `PR_Rpc_A_74` | OneTimeUse | VIOLATED: OneTimeUse | VIOLATED: OneTimeUse | 3843 | trace 7 |
| `PR_Rpc_B_74` | OneTimeUse | VIOLATED: OneTimeUse | VIOLATED: OneTimeUse | 3876 | trace 7 |
| `PR_Infer_Payload_M` | PayloadInference | VIOLATED: PayloadInference | VIOLATED: PayloadInference | 136 | trace 5 |
| `PR_Infer_Payload_74` | PayloadInference | holds | holds | 33985 | 19 |
| `PR_Infer_Proof_M` | ProofInference | holds | holds | 97289 | 19 |
| `PR_Infer_Proof_74` | ProofInference | VIOLATED: ProofInference | VIOLATED: ProofInference | 360 | trace 6 |
| `PR_Infer_Payload_M_NoReplace` | PayloadInference | holds | VIOLATED: PayloadInference **(differs)** | 90 | trace 5 |
| `PR_Infer_Proof_74_NoReplace` | ProofInference | holds | VIOLATED: ProofInference **(differs)** | 344 | trace 6 |
| `PR_Canary_SwapIncluded` | NoSwapIncluded | VIOLATED: NoSwapIncluded | holds **(differs)** | 1361 | 9 |
| `PR_Canary_SwapIncluded_Rpc` | NoSwapIncluded | VIOLATED: NoSwapIncluded | VIOLATED: NoSwapIncluded | 116 | trace 5 |
| `PR_Canary_Exhaust_A` | NoExhaustion | VIOLATED: NoExhaustion | VIOLATED: NoExhaustion | 17 | trace 3 |
| `PR_Exhaust_B` | NoExhaustion | holds | holds | 5133 | 9 |

Notes on the table:
- **Three expectations were wrong** (marked "differs"); §5 items 2 and 5 explain each. The three
  configurations added after the first run (`_FreshRetry`, `_Canary_SwapIncluded_Rpc`) had their
  expectations written before they ran.
- **`_Large`** (3 nonces, 6 requests, 2 reorgs, fresh-leaf retry) did not finish within the
  30-minute budget. TLC found no violation in the states it reached (54.3 M and 58.6 M distinct, BFS
  depth 12 and 11). That is partial exploration, not a result that the invariants hold.
- State counts of violating runs vary slightly between runs: with 2 workers, the point where TLC
  stops depends on scheduling.

**What the model shows, within these bounds:**

1. **The repository's signer rule is independent of the identifier.** `OneTimeUse` and
   `AuthBinding` hold under RLP-M and RLP-74, strategies A and B. The configurations include fee
   replacement, one reorg, A-MONO-guarded restore and, with `RetryFreshLeaf`, actual proof
   replacement. Profiles M and 74 give identical state counts, because the Safe signer never reads
   the RPC ID.
2. **With the Safe signer alone, a relayer has nothing to replace.** `PR_Canary_SwapIncluded` holds,
   contrary to my expectation. The signer serves a repeated `D` from its record, so only one proof
   per claim ever exists. Replacement needs a second proof from the key holder: the fresh-leaf retry
   policy, or another signer instance. `PR_Canary_SwapIncluded_FreshRetry` reaches it.
3. **A signer that decides consumption from RPC lookups loses one-time use under every
   identifier.** `PR_Rpc_A_M`, `PR_Rpc_A_74` and `PR_Rpc_B_74` all reach a leaf that signs two
   messages. None needs a relayer, a fee bump or a reorg. Two agents sign different payloads for one nonce, one
   is included, and the other's lookup misses, so the leaf is released and re-signed. **The flaw is
   releasing a leaf whose signature has left the signer, not the identifier.** Changing the
   identifier (#12974) does not repair it.
4. **The identifiers fail in opposite directions.**
   - Under RLP-M (and SSZ-45), an RPC-ID miss does not mean "my payload was not included":
     `PR_Infer_Payload_M` is violated. An RPC-ID hit does mean "my proof was included":
     `PR_Infer_Proof_M` holds.
   - Under RLP-74 (and SSZ-45B), the reverse: payload inference holds (`PR_Infer_Payload_74`), and
     proof inference fails (`PR_Infer_Proof_74`).
   - The same split, read as an API: #12974 gives the wallet a stable handle for the payload, and
     takes away a handle for the exact bytes. An auditor who needs the included proof must read
     the block, or use `H_full` / `R_TX`.
5. **A signer's own retries play the relayer's part.** The two "no replacement" controls were
   expected to hold, and both fail (`PR_Infer_Payload_M_NoReplace`, `PR_Infer_Proof_74_NoReplace`).
   - Under RLP-M, a weakened signer cannot dedup before signing, so a retry signs a second leaf.
   - Under RLP-74, it dedups by RPC ID, but forgets after inclusion, and a later retry signs again.
6. **Exhaustion.** Under strategy A, three fee variants of one nonce exhaust a `K = 2` window while the
   nonce is open (`PR_Canary_Exhaust_A`). Under B they share one leaf (`PR_Exhaust_B` holds). This
   is the known A/B trade-off (`frame/STRATEGY_B.md`), here with the new claim semantics.

This is bounded model checking: every statement above is about the configured constants. Nothing
here is a proof.

## 6. Answers to the central question

> How can a stateful post-quantum signer preserve single-use cryptographic authority when the
> transaction protocol permits multiple proofs to represent the same user-facing transaction
> identity?

- **By keying every decision on `(K, q, D)`, and never on any transaction identifier.** Each leaf is
  bound durably to one message before its signature leaves the signer. A request for a bound
  message is served from the record. A leaf is never returned, whatever a lookup, receipt, reorg or
  replacement suggests. PQAA's key store already does this [TEST][MC]. It is correct under every
  profile examined, including #12974 and SSZ-45B [MC, bounded].
- **The identifier choice matters to applications, not to the signer's safety.**
  - Under #12974, a wallet's "is my transaction in?" query works across proof replacement, but a
    receipt no longer says which proof was included.
  - Under master and #12845 as written, the receipt pins the proof, but a replaced proof makes the
    wallet's ID disappear while its payload is included.
  - Neither is unsafe for a signer that follows §4. Either is unsafe for a signer that infers
    consumption from it.
- **What the protocol, account, verifier and signer each enforce:**

| Layer | Enforces | Does not |
|---|---|---|
| Protocol (EIP-8141) | every proof frame's claim holds; the signature hash covers each claim and proof length; one transaction per `(sender, nonce)` on a chain | which proof is carried; anything about leaves |
| Account (`PqaaClaimAccountZ`) | the claim it tests: its stored key, its nonce's window, `msg` = signature hash; the stored verifier | which leaf in the window was used; how many leaves a transaction spends (two proof frames of one claim are accepted: Stage 3) |
| Verifier (`LmsClaimVerifierA/D`) | signature valid under the key in the claim; `floor(q / K)` = window; exact length | anything about the account |
| Signer (`pqaa` key store) | one message per leaf, durably, before release; retransmission without signing | anything on chain (it never needs to) |

**Unresolved.** Whether the variable-length claim format survives (EELS #4209's author plans to
remove it). Whether #12974 or the SSZ-45B variant is adopted. A forgery construction from random-`C`
reuse. The Rust signer's 40-byte digest. Strategy B on the #12931 claim format.
