# Threat Model

Scope: one PQAA account `A` (spec §4–§6), its master key, its delegate (agent) keys, the
signer key stores (spec §7), the relayers that submit transactions, and the ERC-8001 / ERC-8107
contracts that consume `A`'s ERC-1271 approvals.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Master key secret (LMS seed) | Full authority over `A`: rotate, grant, revoke, execute anything |
| Delegate key secrets | Authority bounded by their grant chain |
| Key-store state (`next`, bound digests) | Losing monotonicity enables one-time-key reuse, and reuse enables forgery |
| Account funds and positions | Target of misuse |
| Standing ERC-1271 approvals | Let third-party contracts treat `A` as having signed a message |
| ENS name controlled by `A` | Identity in ERC-8107; whoever controls it controls `A`'s trust edges |

## 2. Adversaries and capabilities

| ID | Adversary | Capabilities | Not assumed |
|---|---|---|---|
| ADV-Q | Quantum adversary | Breaks ECDSA/secp256k1, P-256, BLS, and RSA. Grover speed-up on hashing. | Cannot invert SHA-256 or Keccak or find their second preimages faster than generic quantum bounds (≥ 2^128 work for 256-bit outputs). |
| ADV-R | Compromised relayer / bundler / builder | Sees every submitted signature, withholds, reorders, replays, re-submits with any gas limit, front-runs, and builds arbitrary calldata around signed requests | Cannot forge LMS signatures |
| ADV-A | Adversarial agent (a legitimate delegate turned hostile) | Holds a delegate key. Tries to exceed scope, budget, uses, or time; tries to sub-delegate wider authority, revoke ancestors, or reuse leaves to equivocate | Has no master key |
| ADV-C | Chain-level | Reorgs of bounded depth that drop included transactions back to the mempool, and transaction failures | No finality reversion beyond the reorg bound |
| ADV-S | Key-store faults and attacks | Crashes at any instruction, concurrent signing requests, restore from backup or snapshot (rollback) | Under A-MONO: at least one replica is never rolled back |
| ADV-X | Hostile counterparty contract | A target or verifying contract that behaves maliciously (reentrancy, return bombs, lying about domains) | — |

## 3. Assumptions (unverified unless marked)

| ID | Assumption | Consequence if false |
|---|---|---|
| A-HASH | SHA-256 is second-preimage and multi-target resistant at the RFC 8554 security level (≈128-bit post-quantum for M=N=32) | LMS forgeries |
| A-KECCAK | Keccak-256 is collision resistant (EIP-712 digests, keyId, Merkle scope) | Message substitution |
| A-MONO | At least one key-store replica is never rolled back (spec §7.3) | Local leaf reuse, which enables forgery **until** the first use of that leaf lands on-chain in that account. A key registered in several accounts stays exposed in every account where the leaf is unused (spec §7.4) |
| A-RNG | Seeds come from a CSPRNG | Key recovery |
| A-ADDR | No adversary finds a secp256k1 key for a given contract address (160-bit preimage, ≈2^80 Grover) | ECDSA-first checks (ERC-8107) accept a forged controller signature |
| A-REORG | Reorg depth ≤ the deadline/expiry slack chosen by operators | A revocation could be reorged out after the operator acted on it |
| A-EVM | Precompile 0x02 and the EVM behave per spec | Everything |

## 4. Threats, mitigations, evidence

Evidence classes: **[PROOF]**, **[MC]** TLC model-checked (bounded), **[TEST]** Foundry/cargo,
**[ASSUMPTION]**. Details are in [assurance-ledger.md](assurance-ledger.md).

### T1. Quantum key theft (ADV-Q)
- *Threat*: derive an ECDSA private key from a public key exposed on-chain, then act as `A`.
- *Mitigation*: `A` has **no ECDSA key anywhere in its authority path**. The master and delegates
  are LMS, ERC-1271 approvals are only created by LMS-authenticated operations, and relayers hold
  no authority. EIP-7702 EOAs are explicitly **not** acceptable as PQ accounts, because the EOA
  key can always re-delegate.
- *Residual*: quantum-vulnerable dependencies **outside** `A` (ENS governance, token
  contracts, bridges). See [quantum-dependencies.md](quantum-dependencies.md).

### T2. One-time key reuse (ADV-S, ADV-A)
- *Threat*: the signer emits two signatures from leaf `q` for different digests. The attacker
  combines them to forge a third.
- *Mitigations*: (a) reserve-then-bind-then-sign with durable multi-replica writes [MC P1, TEST];
  (b) on-chain, `nonce = q` with a bitmap, so at most one operation per leaf ever lands
  [PROOF, TEST, MC P2]; (c) deterministic `C`, so retries after a crash are byte-identical.
- *Residual*: if A-MONO fails and both signatures are still unsubmitted, the attacker can race a
  forgery for leaf `q`. Rate is bounded by the leaves reused. Recommended: hardware monotonic
  counter (TPM NV counter) as one replica.

### T3. Replay (ADV-R)
- Same account: bitmap [TEST `test_replay_rejected`]. Other account or other chain:
  EIP-712 domain [TEST `test_cross_account_replay_rejected`, `test_cross_chain_replay_rejected`].
  After a reorg: the bitmap is part of state, so the same operation can be re-included only if
  its first inclusion was reorged out, which means "once on every chain history" [MC P2].

### T4. Relayer griefing (ADV-R)
- *Burning authority with low gas*: `callGas` is signed, and `execute` reverts (nothing consumed)
  unless it forwards all of it. A pre-check rejects plainly low gas early. A second check, after
  `data` is copied to memory and immediately before the call, covers the copy's memory cost, which
  grows with `data`, and the call's own charge (`CALL_OVERHEAD`); without it, a relayer could pick
  a gas limit at which a 100 KB `data` left the target with about 430k of a signed 500k. A
  post-check reverts if the call failed with at most `callGas/63` left (defence in depth)
  [TEST `test_relayer_cannot_burn_leaf_with_low_gas`, `test_relayer_burns_leaf_with_large_calldata`,
  `test_tightest_gas_forwards_full_callGas_*`, `testFuzz_tightest_gas_forwards_full_callGas`].
- *Withholding*: bounded by `deadline`. An operator can re-submit through another relayer
  (signatures are relayer-agnostic). Liveness requires at least one honest relayer [MC P9 fairness].
  The signer can also withdraw a withheld operation before its deadline with `Invalidate`, signed
  with a fresh leaf, which marks the withheld operation's leaf as used [TEST `InvalidateTest`].
  It races the withheld operation: whichever is included first wins, and `LeafInvalidated` shows
  which. A delegate can withdraw only its own operations; the master withdraws a delegate's by
  revoking the grant.
- *Front-running*: anyone may submit a signed operation. The result is identical whoever submits
  it, so it does not matter *who* submits. *When* it lands does: a relayer holding a signed
  operation chooses the moment before `deadline`, and so the state the operation runs against. It
  can land an `Execute` when the inner call will fail, which still consumes the leaf and a use
  (P8; the value is refunded), or when the call's outcome is worst for the account, such as a swap
  whose calldata sets no minimum output. The account checks only target, selector and value, so
  protection against a bad moment belongs in the call itself: a minimum output, a price limit or
  the counterparty's own deadline in the calldata. Short deadlines narrow the window, and a
  withheld operation can be withdrawn by revoking its grant (or, for the master, rotating).

### T5. Authority escalation by agents (ADV-A)
- Scope escape, budget overrun, use overrun, window escape, sub-delegation widening, revoking
  ancestors, operating after rotation: all are checked at use time across the whole chain
  [TEST suite `PQAuthorityAccountTest`, MC P4–P6].
- *1271 escalation*: a delegate may approve only typed messages whose `(domainSeparator, typeHash)`
  is in its scope. It cannot approve raw digests. It can approve a Permit2 permit only if the
  grantor put Permit2's `(domainSeparator, typeHash)` in its scope
  [TEST `test_approval_wrong_type_rejected`, `test_agent_scope_is_bound_to_one_contract`].
- *Approval griefing*: a valid approval can be replaced, with a later or earlier expiry, only
  through its own grant or a grant above it (the master is above every grant). A sibling or a
  sub-delegate with the same scope item gets `AlreadyApproved`, so it cannot shorten someone
  else's approval or tie it to a grant it controls [TEST `ApproveReplaceTest`:
  `test_sibling_cannot_replace`, `test_child_cannot_replace_parent_approval`,
  `test_delegate_cannot_replace_master_approval`]. While such an approval is valid, it blocks
  the honest delegate's own `ApproveTyped` of that digest; this is the exception in P9.

### T6. Revocation races (ADV-C, ADV-R)
- A revoked grant's pending approvals die instantly, because `isValidSignature` rechecks
  liveness [TEST `test_typed_approval_and_1271`, `test_revoked_agent_cannot_accept`].
- An approval replaced from above belongs to the replacing grant (or the master) from then on:
  revoking the grant that first made it no longer withdraws it, but revoking the replacing
  grant does [TEST `test_parent_replaces_child_approval_and_takes_it_over`,
  `test_master_replaces_delegate_approval`].
- A revocation reorged out restores authority until it is re-included [MC P5 on the canonical
  chain]. Operators should pair revocation with short deadlines.
- Already-consumed approvals stay consumed: an ERC-8001 acceptance recorded before revocation
  remains recorded. That is the consumer's state, not `A`'s. Module-level policy (ERC-8107
  gates) must decide whether to re-check at execution.

### T7. Hostile counterparty (ADV-X)
- Reentrancy: every mutating entry point is `nonReentrant` (transient storage guard).
- Return bombs: `execute` copies the target's return data into memory and returns it, so the
  account pays to expand its memory outside `callGas`. A target that returns a large buffer can
  make the whole transaction run out of gas at a limit that would suffice for a quiet target.
  This is a liveness cost, not a loss: the revert consumes nothing (no leaf, use or value budget),
  and the request lands when resubmitted with enough gas before its deadline. A 400,000-byte
  return needed about 1.2M more outer gas at `callGas` = 500,000 [TEST
  `test_return_bomb_reverts_whole_execute_and_consumes_nothing`]. Relayers should simulate
  before submitting. Return data is not emitted.
- Lying domain: approvals bind to the exact `domainSeparator` committed by the master, and are
  only meaningful to the contract whose domain that is.

### T8. Downgrade (ADV-Q, ADV-R)
- `keyId` commits to `alg` and the LMS/LM-OTS types. The verifier requires the signature's types
  to equal the key's. The account requires L = 1 [TEST RFC vectors + tampering fuzz, PROOF P7].

### T9. Key exhaustion (liveness)
- The key store holds back `reserved_tail` leaves of the master for `Rotate`
  [TEST rust, MC]. Agent keys are replaced by issuing a new `Grant`.

## 5. Out of scope (v0.1)
- Social recovery and guardians. HSS multi-level keys (spec §8.8). Privacy of coordination data.
- Side channels in the signer implementation, and seed encryption at rest.
- EIP-8141 and ERC-4337 adapters (designed in standards-analysis §1, not implemented).
