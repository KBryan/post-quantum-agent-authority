# Phase 9: specification matrix

Workstream A. Every rule that decides what a stateful signer can infer from a frame transaction, for
each revision this phase uses. Merged rules and proposals are kept apart, and no result of this phase
depends on an open PR being merged. Pins and dates: [`phase9-progress.md`](phase9-progress.md) Stage 0.
Re-checked 2026-12-18 at about 20:00 UTC (§4).

## 1. Revisions

| Profile | Source | Status (2026-12-18) | Role here |
|---|---|---|---|
| **RLP-M** | EIP-8141 master `d2bd6d42` | merged (Draft EIP) | the rules in force |
| **RLP-74** | EIPs #12974 @ `8fa14ad8` | open, **draft** since 12-17 | alternative identity |
| **SSZ-45** | EIPs #12845 @ `63e36f07`, with EIP-8526 (#12937 @ `db1371b0`, merged 12-18 as `d80f23fc`) and EIP-6493 (#12977 @ `994ca245`, draft) | open | alternative encoding and identity |
| **SSZ-45B** | review 6409573710 on #12845 (Ben Adams, 12-18 11:21) | a review, not in any PR | analytical only |
| EELS | execution-specs #4209 @ `23830a199` | open, **draft** ("I need to remove variable lengths claims") | executor; with `frame/eels-patches/` for #12958 and #12966 |
| Nethermind | PR #17051 @ `a24e8a9956` (on #17037 @ `4f5016077b`) | open | second client (stage 6) |
| Geth | `hegota-devnet-0` @ `189a6185d5` | devnet branch | not usable: pre-#12931 |

## 2. Rules

✓ = as master. Differences are spelled out. [SPEC] unless marked.

| Rule | RLP-M (master) | RLP-74 | SSZ-45 | SSZ-45B | EELS 4209 (+ patches) | Nethermind #17051 |
|---|---|---|---|---|---|---|
| Proof frame data | claim `k ‖ m ‖ key ‖ msg` (`k`, `m` ∈ [32, 64], key ≠ 0) then proof | ✓ | claim `‖ u32be(len)` in the payload frame; proof bytes in `tx.proofs` | ✓ SSZ-45 | ✓ [TEST] | ✓ [TEST] |
| Zero `msg` of 32 / 40 bytes | resolved to `sigHash[:32]` / `sigHash40` | ✓ | ✓ | ✓ | ✓ | ✓ [TEST] |
| What the signature hash covers | payload with each proof elided to `[claim, len(proof)]` | ✓ | the payload root (claims and proof lengths, no proof bytes) | ✓ SSZ-45 | ✓ | ✓ |
| Signature hash | `shake256(0x06 ‖ rlp(elided), 40)`; 32-byte form = prefix | ✓ | `shake256(0x81 ‖ payloadRoot ‖ domain 0x06000008 ‖ 0³⁶, 40)` | ✓ SSZ-45 | ✓ [TEST] | ✓ [TEST: tx hashes agree] |
| `TXPARAM` 0x08 / 0x10 | removed (halt) | ✓ | ✓ | ✓ | present in 4209; removed by the #12958 patch | removed [TEST] |
| `HASCLAIM` | memory slice, resolved like a proof frame's claim | ✓ | ✓ | ✓ | literal in 4209; resolved by the patch | resolved [TEST] |
| **Transaction hash (RPC ID)** | `keccak(0x06 ‖ rlp([sigHash32, witnessHash]))`, `witnessHash = keccak(‖ keccak(proofᵢ))` | **`sigHash32`** | `keccak(0x06 ‖ txRoot)`, `txRoot = H(payloadRoot, proofsRoot)` | **`sigHash32`** | n/a (no RPC) | master's [TEST 14/14] |
| Gossip announce / request | transaction hash | **full hash** `keccak(0x06 ‖ rlp(full))` | transaction hash | full hash `keccak(0x06 ‖ serialize)` | n/a | master's |
| Block inclusion | trie of `0x06 ‖ rlp(full)` | ✓ | `txRoot` in the block's list | typed root | ✓ | ✓ |
| A receipt names the proof included | **yes** (the hash covers each proof's digest) | **no** | **yes** (proofs root) | **no** (only through `H_full` or the root) | — | yes |
| Two variants that differ only in a proof | different IDs | **same ID** | different IDs | same ID | — | different IDs [TEST] |
| ID kept when a proof is stripped for aggregation | yes (digest kept) | yes | yes (root kept) | yes | — | — |
| Mempool replacement | by `(sender, nonce)`; needs ≥ 10% more on both fees (conventional default) | ✓; a same-ID variant "is not a replacement" | ✓ | ✓ | n/a | same-fee proof swap refused, "underpriced" [TEST] |
| Proof frame charge | its full `limits.execution` | ✓ | ✓ | ✓ | ✓ [TEST] | ✓ [TEST] |
| `FRAME_TX_INTRINSIC_COST` | 9,000 (#12966) | 12,000 at its base | 12,000 at its base | — | 12,000; 9,000 with the patch [TEST] | 12,000 |
| `MAX_VERIFY_GAS` (mempool) | 100,000; data cost outside it (#12617) | 100,000 | 100,000 | — | n/a | 300,000 (config floor) |
| Proof malleability | "Anyone relaying the transaction can replace a proof with another valid proof" of the same claim and length; relies on strong unforgeability of the verifier | ✓ | ✓ | ✓ | — | — |

Notes:

- RLP-74 and SSZ-45 branch from master before #12966 and #12617. Their gas constants are their base's;
  only their identity rules matter here.
- SSZ-45's identities are reproduced from its vectors, 90 of 90 fields (`frame/txid.py`). #12937 merged
  after those vectors were made. The merged text changes one rule: a zero root is the root type's zero
  value only for a `Union`'s `None`. Every root this phase computes is hashed with right-padding to 40
  bytes, so a 32- or 40-byte zero gives the same value [INSP]. The vectors were not re-run against
  merged EIP-8526, because #12845 has not been re-based onto it.

## 3. What each profile lets a signer or wallet conclude

| Observation | RLP-M / SSZ-45 | RLP-74 / SSZ-45B | Evidence |
|---|---|---|---|
| Lookup of my submitted ID hits | my exact proof was included | the payload I signed was included, with *some* proof of the same lengths | [SPEC], [MC] `PR_Infer_*` |
| Lookup of my submitted ID misses, and the nonce is consumed | another transaction, **possibly my payload with another proof**, took the nonce | another payload took the nonce | [MC] `PR_Infer_Payload_M`; [TEST] Nethermind R2 (a miss with the nonce consumed, by another payload) |
| Two pending variants with equal ID | impossible | same payload, different proofs; possibly one invalid (case 3) | [TEST] stage 4 matrix |
| A leaf is reusable | **never, from any of these** | **never** | [MC] `PR_Rpc_*` |

The last row is the result that matters for a stateful signer. No identifier, in any profile, is
evidence that a one-time key is unused. Stage 5 shows a signer that acts as if it were loses one-time
use under every identifier.

## 4. Changes during the phase

Rechecked about 20:00 UTC, 2026-12-18:

- master is still `d2bd6d42`;
- #12845 is still `63e36f07`;
- #12974 is now draft, head unchanged;
- #12937 merged (`d80f23fc`), with the editorial and zero-value changes above;
- #12977 is draft;
- EELS #4209 is draft, head unchanged;
- Nethermind #17037 and #17051 are still open at the heads used.

**Expected to change:** EELS #4209's author plans to remove variable-length claims. If master follows,
the claim layout in row 1 changes. Designs A (32-byte key) and D (64-byte key) would then need
revisiting, and D depends on the variable length. The identity results (§3) do not depend on the claim
layout.
