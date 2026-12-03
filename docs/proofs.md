# Proof Sketches for On-Chain Properties

These are paper proofs over the transition system defined by `contracts/src/PQAuthorityAccount.sol`
(spec §4–§6). They are **[PROOF]**-class evidence: rigorous arguments, not machine-checked. Each
one names the code facts it relies on, so a reviewer can check those facts directly, and each is
cross-checked by tests and TLC models (see [assurance-ledger.md](assurance-ledger.md)).

## 0. Model

- State `σ = (epoch, masterKeyId, nextGrantId, U, G, Ap)`, where `U ⊆ KeyId × ℕ` is the set of used
  `(keyId, nonce)` pairs (the bitmap), `G` is the grant map, and `Ap` is the approval map.
- A transaction is a function `σ → σ' | ⊥`. The EVM guarantees **atomicity**: if any statement
  reverts, `σ' = σ`.
- `chain(g) = [g, parent(g), parent²(g), …]` up to the first `0`. `parent` is written once at
  creation and never modified (**C1**: the only writes to `Grant.parent` are in `grant()`).
- **C2**: the only write to `U` is `_used[k][n>>8] |= 1 << (n & 0xff)` in `_authenticate`, and it
  only ever sets bits. No code path clears a bit.
- **C3**: `_authenticate(k, n, …)` reverts unless `(k, n) ∉ U`, then adds `(k, n)` to `U`.
  Every state-changing entry point (`execute`, `approveTyped`, `grant`, `revoke`, `rotate`) calls
  `_authenticate` before any other state write.
- **C4**: `Grant.revoked` is only ever set to `true` (in `revoke()`). `epoch` is only ever incremented.

## P2. On-chain single use

**Claim.** For every chain history `h` and every pair `(k, n)`, at most one transaction in `h` that
calls `_authenticate(k, n, …)` succeeds.

**Proof.** Take two successful transactions `t₁` before `t₂` in `h` that both authenticate `(k, n)`.
By C3, `t₁` leaves `(k, n) ∈ U`. By C2, `(k, n)` stays in `U` in every later state of `h`. So
`t₂`'s `_authenticate` sees `(k, n) ∈ U` and reverts. By atomicity `t₂` fails, which is a
contradiction. ∎

**Corollary (leaf reuse is contained).** The account requires `nonce = q`, the LMS leaf index
(spec §6.1 step 4). Even if the signer reuses leaf `q`, and even if an adversary forges a third
signature on leaf `q`, at most one operation authenticated at leaf `q` of key `k` is ever
accepted in `h`. Forging needs two signatures from the same leaf (A-HASH), so no other leaf is
affected.

## P3. Replay resistance

**Claim.** A signature accepted by account `A` on chain `c` is accepted by no other `(A', c')` and
not again by `(A, c)`.

**Proof.** Same `(A, c)`: P2. Different `(A', c')`: the signed message is
`D = keccak(0x1901 ‖ DS(A, c) ‖ structHash)`, where `DS` commits to `chainId` and
`verifyingContract`. A signature verifies only for its own message (LMS EUF-CMA under A-HASH), so
acceptance at `(A', c')` would need `DS(A', c') ‖ s' = DS(A, c) ‖ s` under Keccak, which is a
collision (A-KECCAK). ∎

## P4. Bounded execution (budgets and uses)

Let `B₀(c)` be grant `c`'s initial `valueBudget`, and `S(c)` the total `value` of *successful*
`Execute` inner calls authorised through any `g` with `c ∈ chain(g)`.

**Claim.** In every reachable state, `valueBudget(c) = B₀(c) − S(c) ≥ 0`, and
`usesLeft(c) = maxUses(c) − #{authorised operations through c}` ≥ 0.

**Proof (induction over transactions).** Base: at creation, `valueBudget = B₀` and `S = 0`.
Step: `_authorise(g, item, v, …)` walks all of `chain(g)` and, for every `c` on it, reverts unless
`v ≤ valueBudget(c)` and `usesLeft(c) > 0`, then sets `valueBudget(c) -= v` and `usesLeft(c) -= 1`.
If the inner call fails, `_refundValue` adds `v` back to the same set `chain(g)` (C1: the chain
cannot have changed in between, and `nonReentrant` blocks any interleaving). So `S(c)` grows by
`v` exactly when `valueBudget(c)` shrinks by `v` for good, which keeps the equation. The pre-checks
keep both counters non-negative, and Solidity 0.8 checked arithmetic would revert anyway. ∎

## P5. Revocation correctness

**Claim.** Once `revoke(·, ·, c, …)` has succeeded in a history `h`, then for every later state in
`h`: (i) no operation authorised through any `g` with `c ∈ chain(g)` succeeds, and
(ii) `isValidSignature(D) ≠ MAGIC` for every approval `a` with `c ∈ chain(a.grantId)`.

**Proof.** By C4, `revoked(c)` stays `true`. (i) `_authorise` calls `_checkLive` on every element of
`chain(g)`, so it reverts at `c`. (ii) `_approvalValid` requires `_live(a.grantId)`, which returns
`false` when it reaches `c` on the chain. C1 guarantees `c` stays on the chain. ∎

(The same argument with `epoch` and C4 shows that `rotate` withdraws every grant and approval from
earlier epochs.)

## P6. Delegation monotonicity

Define `Allowed_σ(g, item, v)` as the condition under which `_authorise(g, item, v, proofs)`
succeeds in state `σ` for some proofs:
`∀ c ∈ chain(g): live_σ(c) ∧ item ∈ Scope(c) ∧ v ≤ perCall(c) ∧ v ≤ budget_σ(c) ∧ uses_σ(c) > 0`.

**Claim.** `Allowed_σ(g, item, v) ⇒ Allowed_σ(parent(g), item, v)` for `parent(g) ≠ 0`.
The effective authority of a child is therefore a subset of its parent's, whatever parameters
the child was created with.

**Proof.** `chain(parent(g))` is a suffix of `chain(g)`, and the condition is a conjunction over the
chain. Scope membership uses a Merkle proof per level against that level's root, so membership at
level `c` cannot be satisfied by a proof for a different level (second-preimage resistance of the
double-hashed leaf encoding, A-KECCAK). ∎

## P7. Downgrade resistance

**Claim.** An operation for key `k` is accepted only if its signature verifies under the exact
algorithm and LMS/LM-OTS parameter set committed to by `k`.

**Proof.** `_authenticate` recomputes `k' = keccak(ALG_LMS_SHA256 ‖ publicKey)` and requires `k' = k`.
So `publicKey` (which contains `lms_type` and `lmots_type`) is the registered one, barring a Keccak
collision. `LmsVerifier` rejects any signature whose embedded types differ from the public key's
(RFC 8554 Algorithm 6a steps 2-c and 2-f), and `verifySingleLevel` rejects `L ≠ 1`. No other
algorithm is dispatched. ∎

## P8. Atomic consumption

**Claim.** `(k, n)` enters `U` in a transaction iff that transaction applies the operation's effect:
the grant counters for every operation, plus the approval write, grant creation, revocation,
rotation, or the inner-call attempt.

**Proof.** (⇒) After `_authenticate` succeeds, the rest of the entry point either completes, so
the effect is applied, or reverts, and atomicity removes `(k, n)` from `U` again. `Execute`
treats a failed inner call as a *completed* attempt by design. It does not revert, and the effect is
"use consumed, value refunded". (⇐) Every effect is written after `_authenticate` in the same
call (C3). ∎

## What these proofs do not cover

- Signer-side single use (P1) depends on the key store and on A-MONO. It is model-checked in
  TLA+ (`tla/KeyStore.tla`) and tested in Rust, not proven here.
- Liveness (P9) depends on fairness of relayers and inclusion. It is model-checked under explicit
  fairness assumptions, not proven.
- Correct implementation of RFC 8554 is supported by the RFC known-answer tests, a signer that
  reproduces the RFC test case byte for byte, bit-flip fuzzing, and the independent Rust
  implementation. It is not formally verified.
