# Threat Model

Scope: one PQAA account `A` (spec §4–§6), its master key, its delegate (agent) keys, the
signer key stores (spec §7), the relayers that submit transactions, and the ERC-8001 / ERC-8107
contracts that consume `A`'s ERC-1271 approvals.

It also covers the EIP-8141 frame-transaction path ([stateful-signer-security.md](stateful-signer-security.md)):

- the frame accounts `frame/yul/PqaaFrameAccount*.yul` (research artifacts, not audited);
- their operational and recovery keys;
- the frame allocator of the Rust key store;
- the builders, mempools and sponsors that handle frame transactions.

The properties the mandate asks for, AP1–AP8, are stated formally in
[authority-properties.md](authority-properties.md). This document gives the adversaries,
failure model and assumptions those statements rest on. Its baseline is B = `314953d`, plus the
witness requirement of `bde372e`. Evidence and residuals are updated through Phase 6 (H = `336241e`).
The current status of each property is in [assurance-ledger.md](assurance-ledger.md) §6.
Statements about EIP-8141 are at ethereum/EIPs `dc5d5fa6`. The later revisions are covered by
A-NONCE (§3) and T16 (2026-12-08).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Master key secret (LMS seed) | Full authority over `A`: rotate, grant, revoke, execute anything |
| Delegate key secrets | Authority bounded by their grant chain |
| Key-store state (`next`, bound digests) | Losing monotonicity enables one-time-key reuse, and reuse enables forgery |
| Account funds and positions | Target of misuse |
| Standing ERC-1271 approvals | Let third-party contracts treat `A` as having signed a message |
| ENS name controlled by `A` | Identity in ERC-8107; whoever controls it controls `A`'s trust edges |
| Frame operational key and recovery key secrets | The operational key authenticates every frame transaction of its account. The recovery key alone can rotate it |
| The key's recorded cryptographic context (`key.json`: algorithm, types, `I`, frame window parameters) | Regenerating a signature under a different context produces a second value for one leaf (AP2 condition 5) |

## 2. Adversaries and capabilities

| ID | Adversary | Capabilities | Not assumed |
|---|---|---|---|
| ADV-Q | Quantum adversary | Breaks ECDSA/secp256k1, P-256, BLS, and RSA. Grover speed-up on hashing. | Cannot invert SHA-256 or Keccak or find their second preimages faster than generic quantum bounds (≥ 2^128 work for 256-bit outputs). |
| ADV-R | Compromised relayer / bundler / builder | Sees every submitted signature, withholds, reorders, replays, re-submits with any gas limit, front-runs, and builds arbitrary calldata around signed requests | Cannot forge LMS signatures |
| ADV-A | Adversarial agent (a legitimate delegate turned hostile) | Holds a delegate key. Tries to exceed scope, budget, uses, or time; tries to sub-delegate wider authority, revoke ancestors, or reuse leaves to equivocate | Has no master key |
| ADV-C | Chain-level | Reorgs of bounded depth that drop included transactions back to the mempool, and transaction failures | No finality reversion beyond the reorg bound |
| ADV-S | Key-store faults and attacks | Crashes at any instruction, concurrent signing requests, restore from backup or snapshot (rollback). §5 lists each fault class and how it is handled | Under A-MONO: no witness is ever rolled back (one may be lost). Under A-ONESTORE: the key is not copied into a second store |
| ADV-B | Frame-transaction builder, mempool or sponsor | Everything ADV-R can do, for frame transactions. Includes any consensus-valid transaction a mempool would refuse, and keeps every signature it ever saw, including those from dropped transactions and orphaned blocks | Cannot forge LMS signatures. Mempool policy is never relied on for safety |
| ADV-OP | Operator error | Edits `key.json` (for example `K` or the witness list), runs a different signer version, or adds and drops replicas between calls | Does not hold the seed outside the store (A-ONESTORE) |
| ADV-X | Hostile counterparty contract | A target or verifying contract that behaves maliciously (reentrancy, return bombs, lying about domains) | — |

## 3. Assumptions (unverified unless marked)

| ID | Assumption | Consequence if false |
|---|---|---|
| A-HASH | SHA-256 is second-preimage and multi-target resistant at the RFC 8554 security level (≈128-bit post-quantum for M=N=32) | LMS forgeries |
| A-KECCAK | Keccak-256 is collision resistant (EIP-712 digests, keyId, Merkle scope). A 32-byte output bounds this at ≈2^128 classical work (§3.1) | Message substitution |
| A-MONO | Every key-store witness is never rolled back; a witness may be lost, which the store detects and refuses (spec §7.3, amended in Phase 8). A directory that was ever configured as a witness of the key (written to or not) stays covered after it is retired: it is never restored from a backup. The primary may be rolled back | Local leaf reuse, which enables forgery **until** the first use of that leaf lands on-chain in that account. A key registered in several accounts stays exposed in every account where the leaf is unused (spec §7.4) |
| A-RNG | Seeds come from a CSPRNG | Key recovery |
| A-ADDR | No adversary finds a secp256k1 key for a given contract address (160-bit preimage, ≈2^80 Grover). This is a preimage assumption; address *collisions* cost ≈2^80 classical work and are a separate matter (§3.1) | ECDSA-first checks (ERC-8107) accept a forged controller signature |
| A-REORG | Reorg depth ≤ the deadline/expiry slack chosen by operators | A revocation could be reorged out after the operator acted on it |
| A-EVM | Precompile 0x02 and the EVM behave per spec | Everything |
| A-INDEP | Each witness is on a failure domain independent of the primary, for the rollback and failure model in §5. Two directories on one disk, or both replicas inside one VM image, are **not** independent. The store does not check this (Phase 0b scope) | A-MONO fails in practice: one restore rolls back every replica (AP1 boundary) |
| A-FSYNC | `fsync` and rename are honest: a write reported durable survives power loss, and a rename is atomic | A durable write may be lost or torn on one replica. With every replica on one platform, possibly on all of them |
| A-ONESTORE | Every signature for a key goes through one store (one recorded replica set). There are no copies of the seed: no VM clone, container replica or restored backup running as a second store (spec §7.4) | Two stores can issue one leaf twice. The store refuses a copied key directory, but cannot detect a clone of the whole machine |
| A-PRF | `H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF) ‖ SEED)` with SHA-256 is a PRF in SEED. Its output is indistinguishable from uniform to anyone without SEED, including after seeing other leaves' signatures. Neither RFC 8554 nor SP 800-208 states this for `C` | The randomiser may be predictable, which weakens the one-time signature's randomised hashing |
| A-DET | The implementation produces byte-identical signatures from identical `(SEED, I, q, D, C, context)`, across processes, restarts and every supported version. AP2 condition 4 is its evidence; condition 5 guards version changes | Regeneration yields a second value for one leaf, and AP2 is violated |
| A-NOFAULT | No fault is injected into, or occurs in, the signing computation. SP 800-208 footnote 9 notes that regenerating a signature is "vulnerable to fault injection attacks" | A faulty regenerated value is a second value for the leaf and can leak hash-chain positions. The Rust `sign()` verifies each signature against the public key before release (`SelfCheckFailed`, [INSP]). That keeps an **invalid** faulty value from being released; the value is still generated. Faults that yield a **valid** second value pass the check:
- a fault in `C` before the message hash;
- a digest corrupted after the `Bound(D)` check (`sign` signs and verifies against the caller's digest);
- a skipped binding comparison;
- in `window_sign`, a fault that points `next` at an already bound leaf. Until Phase 4, `bound.insert` had no "not already bound" guard, so the overwritten binding would have been written to every replica, where Equivocation cannot see it. Phase 4 adds the guard: a used leaf there now fails the call. A fault that skips the guard itself still passes.

A break of A-DET also gives a valid second value |
| A-FFG | Casper FFG finality is not violated: no finalised checkpoint is reverted. Reverting one needs at least one third of stake to be slashable. From the Izar fork, if it ships [EIP-8558](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8558.md) (PQ Orbit, Draft at `92808c50`) as scheduled on 2026-12-22, that is one third of the *core's* stake, less what entered or left the core between the two checkpoints: only the core's votes finalise. The EIP gives about 4.2 million ETH for a full core of 6,144 validators at 2,048 ETH each, and more as stake consolidates. `consensus-specs` `v1.7.3` (2026-12-24) sets the core to 7,168 instead, which by the same calculation gives about 4.9 million ETH; the parameters are not final [SPEC]. **From 2027-01-07 06:27:35 UTC (mainnet epoch 501248) until Izar, [EIP-8560](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8560.md) (Last Call at `ac34b0a5`) pauses attester slashings.** A reversion still needs at least a third of the stake to sign conflicting votes, but the protocol does not penalise it, and Izar does not accept slashings of votes signed before it; a penalty would take an irregular state change. In that period this assumption rests on validators following the rules, not on what breaking them costs [SPEC]. The Ethereum Foundation [expects](https://blog.ethereum.org/2026/12/29/cl-upgrade-jan727) slashing to be re-enabled in Q1 2027; no epoch is set, so the period has no fixed end | AP5 under finality notion F2 fails |
| A-FAIR | An admissible honest or recovery transaction at a fee at or above the base fee is eventually included (weak fairness), and fees eventually fall back. Nothing is censored forever | Liveness claims (AP6, P9) fail. Safety is unaffected |
| A-GAS | The rotation accounts' constants match the fork's gas schedule (EELS `52ca492`): `rotate_exec_min()` = 58,000 execution gas, against 57,926 measured, and 97,920 state gas per new slot. The frame accounts are deployed as contracts, not as an EIP-7702 delegation target: a delegated account's calls cost 100 more gas, and `rotate` then needs 58,026 (review finding R4; out of scope). For the v0.1 account, `CALL_OVERHEAD` = 20,000 is at least what `execute` spends between its last gas check and the call's forwarding: about 17,600 at Amsterdam prices (cold target 3,000, an EIP-7702 delegate's code 3,000, value 11,300, a few opcodes) and 14,500 at Osaka's | The recovery VERIFY accepts a rotation whose `rotate` runs out of gas; the rotation is included without rotating, and anyone can include the same signature again at later nonces (G5-R reopens). Safety of the operational and recovery keys is unaffected. `PqaaClaimAccountR` and `PqaaLeanAccount` hold no gas constant, but `pqaa claim-sign` does: its fit of the LMS proof frame's limit is EELS `c1f411a6`'s. If verification gets dearer, a fitted limit is too low, each attempt wastes a leaf, and four exhaust the nonce's window until a recovery rotation (liveness; a higher limit given by hand avoids it). If a fork raises the call's charge above `CALL_OVERHEAD`, `execute` can forward less than the signed `callGas`, and a relayer can burn a leaf and a use on a target that needs all of it (T4). This already holds, for calls with value, for the Sepolia account of 2026-12-06, which has 14,500 under Amsterdam rules |
| A-REC | The recovery key is uncompromised (C3 in `tla/FrameSigner.tla`) and has leaves left | Recovery (AP6) is not guaranteed. The recovery tree is finite and cannot itself be rotated |
| A-NONCE | For a frame account, each `TXPARAM(0x01)` value is consumed at most once per chain history. This holds while `nonce_keys` must be empty: EIP-8141 at `dc5d5fa6`, which has no such field, and at `d44d2fd4`, which reserves it empty. It fails once a fork allows non-empty `nonce_keys` (EIP-8250), unless the account refuses them (T16). From EIP-8141 `19ca3abf` until `0bdafbfe` (#13016) it also needed the account not to be created and self-destructed in one transaction, which would delete its nonce (T16) | The range check no longer confines a leaf to one included transaction. A strategy B signature over `D`, which commits the nonce but not `nonce_keys`, can be included again under another key set (T16) |

### 3.1 Collision margin

A-HASH and A-KECCAK differ in kind. A-HASH needs second-preimage and multi-target resistance
only: RFC 8554 randomises each message with `C` so that LMS does not depend on collisions. At
`M = N = 32` that is ≈2^256 classical work, ≈2^128 under Grover. A-KECCAK needs collision
resistance, which a 32-byte output bounds at ≈2^128 classical work, whatever the attacker's
hardware. (The quantum collision algorithm of Brassard, Høyer and Tapp needs ≈2^85 queries
but as much quantum memory; costed realistically it does no better than classical parallel
search.)

There is a proposal to move Ethereum's block, receipt and state hashing to a wider hash in one
last round of changes in 2027–28, because those structures are the hardest to change later. It
first named 48-byte SHA3-384 (192-bit collision resistance). The target has since become 160-bit
security ("Why 160 bits should be Ethereum's long-term security level", 2026-12-14), so 40-byte
hashes. Part of this has happened (2026-12-19): EIP-8141's signature hash is a 40-byte SHAKE256
output on master (#12931 `17e50434`, #12954 `c97a3d15`), EIP-8526 defines SHAKE256/320 for SSZ
(#12937, merged as `d80f23fc`), and #12845 uses it (below). A wider hash affects this design in
four places. Only the third, word size, has been tested here:

- **Scope trees.** A grant's `scopeRoot` (spec §5) binds authority through Keccak-256
  collision resistance. Double hashing (`leaf = keccak(keccak(item))`) blocks leaf/node
  confusion, not collisions. Collision resistance matters when an adversary chooses items that
  another key then commits to, for example a delegate (ADV-A) proposing items for a grant the
  master signs. The account sees only `scopeRoot` and the per-level proofs, and the Rust signer
  takes `--scope-root` as a finished value, so who builds the tree is outside the protocol and
  the tooling. Spec §5 therefore says the grantor SHOULD build its scope tree only from items
  it has checked. Two things narrow the exposure:
  - *Sub-delegation is not the risk.* A hostile delegate builds its own child roots, but an
    operation needs a proof against the root at every level up to the master (spec §6.2,
    [proofs.md](proofs.md) P6). A colliding item in a child tree must also be in every
    ancestor's tree, so it gains nothing. The case that matters is a grantor signing a root
    over items it did not choose.
  - *Items leave little free input.* Each item has a fixed tag and layout. An attacker can vary
    ≈192 bits of a call item (target and selector), 160 bits of a transfer item and none of a
    delegate item. An approve item leaves 512 bits (domain separator and type hash), the most
    room for a collision search.

  At 128 bits this is not a practical attack, but it is the part of the design that would not
  inherit a wider hash, and it falls short of a 160-bit target.
- **EIPs PR #12845.** As first read, the frame-transaction commitment rested on SHA-256 collision
  resistance as a Merkle tree, a new 128-bit collision assumption
  ([authority-properties.md](authority-properties.md) §8). EIP-6493 takes its hasher as a
  parameter, but at #12845 head `03f379c3` both hashers returned `Hash32`, and SSZ merkleized
  32-byte chunks. A wider hasher needed a new `Hasher` member, a wider hash type and SSZ
  merkleization over wider nodes, so the commitment changed with it. The #12845 author
  confirmed this direction on 2026-12-17
  ([comment](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7812119178)): #12845 would
  be updated to #12937. At head `28729d6a` it has been: the assumption there is SHAKE256/320
  collision resistance, at 160 bits. #12937's `Hasher.shake256_320` has 40-byte chunks, nodes and `Root`. It
  forbids a composite type from containing a composite type with another hasher; a SHA-256 root
  is carried as a `Bytes32` and binds only at 128 bits. #12845 merged on 2026-12-30 (`b02c5f5f`) with
  SHAKE256/320 throughout, so this is now master's assumption [SPEC].
- **Word size.** The frame accounts in `frame/` treat the signature hash and
  `keccak256(keyId ‖ q)` as 32-byte words. The LMS verifier takes a message of any length and
  is unaffected. Master's 40-byte signature hash does not fit one EVM word, and since #12958
  (`e20631d9`) `VERIFY` cannot read it at all: the account tests a claim whose zero `msg` stands for
  it. The accounts had to be rebuilt for this. The claim accounts in `frame/` accept both the 32-byte
  and the 40-byte form, on EELS and Nethermind PR builds [TEST]
  ([phase9-measurements.md](phase9-measurements.md)); the full frame accounts have not been ported. The `KECCAK256` instruction does not compute SHAKE256/320 (#12937 says so), so an
  account could not recompute such a root itself without a new opcode or precompile.
- **Addresses.** A 160-bit address collision costs ≈2^80 classical work. Its known consequence
  is an attacker who controls both an EOA key and a CREATE2 salt making the two addresses
  equal. PQAA relies on this only if a deployment trusts a counterfactual address before the
  account is deployed, which the v0.1 deployment does not do.

These do not change any result in this repository; they record where its assumptions sit at
the 128-bit collision bound.

## 4. Threats, mitigations, evidence

Evidence classes, per the mandate's §13:

- **[SPEC]** normative specification;
- **[MC]** TLC model-checked (bounded);
- **[TEST]** Foundry, cargo, EELS or Nethermind;
- **[INSP]** inspection;
- **[ASSUMED]**;
- **[PAPER]** rigorous, not machine-checked.

No claim is [PROOF]. Details are in [assurance-ledger.md](assurance-ledger.md).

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
  [PAPER, TEST, MC P2]; (c) deterministic `C`, so retries after a crash are byte-identical.
  Regenerating is allowed only under the AP2 regeneration rule
  ([authority-properties.md](authority-properties.md) §3). The design closes its conditions 1–5; conditions 4
  and 5 since Phase 4, by a real-process SIGKILL test at every persistence boundary and an enforced
  signing context [TEST] (T11). AP2 is still not met in full
  ([assurance-ledger.md](assurance-ledger.md)): the context is in an unauthenticated `key.json`
  (tampering only causes refusal), an unsupported context refuses the key rather than burning its
  bound leaves, and most positive model runs are INCOMPLETE. So (c) rests on those tests and on
  A-DET, A-NOFAULT and A-PRF.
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
  `test_tightest_gas_forwards_full_callGas_*`, `testFuzz_tightest_gas_forwards_full_callGas`,
  `test_relayer_cannot_burn_leaf_with_value_delegated_eoa`, all under Osaka and Amsterdam rules].
  *Fixed 2026-12-27:* `CALL_OVERHEAD` was 14,500, enough at Osaka prices but not at Amsterdam's
  (17,300 plus a few opcodes). A call with value could then receive up to 2,990 gas less than a signed
  500k, and a relayer could burn a leaf on a target that needs all of it. It is now 20,000. The Sepolia
  account of 2026-12-06 was deployed with 14,500 and cannot be changed; a fixed one replaced it on
  2026-12-29 (`results/2026-12-29-sepolia-de21100/`).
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
  to equal the key's. The account requires L = 1 [TEST RFC vectors + tampering fuzz, PAPER P7].

### T9. Key exhaustion and signer cost (liveness)
- The key store holds back `reserved_tail` leaves of the master for `Rotate`
  [TEST rust, MC]. Agent keys are replaced by issuing a new `Grant`.
- *Phase 6* ([phase6-measurements.md](phase6-measurements.md); measurements [TEST], derived figures [INSP]):
  - A frame key with `K` leaves per nonce serves `2^h / K` nonces (H20, K = 4: 262,144) [INSP].
  - Leaves are lost to crashes (at most one per abandoned request, none if retried) and to
    out-of-order signing (`K` per refused nonce, T12).
  - **Cost, not leaves, limits large keys.** The state file keeps every binding and every
    signature rewrites it on every replica, so signing slows linearly with use: an H20 key with a
    full K = 1 history takes about 0.9 s per signature [TEST]. Derived [INSP]: about 0.24 s at
    the end of a K = 4 key, quadratic total writes (about 20 TB per replica over an H20 K = 1
    key's life), and H25 impractical with this format. A signer that falls behind cannot keep up with an account's
    nonce rate near the end of a large key's life. Bounding the file is a design change (it
    touches the immutable-binding argument of AP1/AP2) and is not done.

### T10. Signer rollback, cloning and replication (ADV-S, ADV-OP) [AP1]
- *Threat*: a restore, VM clone or container replica brings back a state from before some leaves
  were consumed, and the signer reuses them.
- *Mitigation*:
  - every durable write goes to every recorded replica before it returns;
  - open takes the maximum `next` and the union of bindings;
  - a missing, dropped or unreachable replica stops the store;
  - from `bde372e`, a store must have a witness unless `--insecure-no-witness` is given on every call.

  Evidence: [MC] `KS_AMONO*` hold; [TEST] crash injection, rollback and `witness_required`.
- *Boundary*: if every replica can be rolled back, no mechanism that reads only replica contents
  can preserve AP1. [MC] `KS_ALL`, `KS_PARTIAL` and `KS_SINGLE` exhibit this; [PAPER] sketch in
  authority-properties §2. A clone of a machine holding every replica is this case, and is also
  a second store (A-ONESTORE).
- *Residual*: A-INDEP is not checked. A witness on the same disk passes.
- *Phase 4* [TEST]: the merge rule burns a leaf the replicas disagree on. A restore to a backup
  that agrees with every other replica on that leaf still ends in Equivocation (fail closed);
  see §5.
- *Phase 5 review* (`docs/phase5-review-findings.md`): operator procedures can defeat the
  replica checks. G2 (fixed in Phase 8, R2): after a rollback, the "Missing state files"
  procedure passed and a leaf of any key kind was signed twice (G2b); a recorded replica is now
  repaired only from a surviving recorded witness (`NoSurvivingWitness` otherwise) [TEST, MC
  `KSR_*`]; a retire needs the same surviving witness (review F1). G3 (fixed by R3a, a retired replica
  that still exists is marked and refused, `ReplicaRetired`, and option A, a replica that cannot be
  reached cannot be retired, `RetireUnreachable`, nor a directory holding nothing of the key, such as an
  empty mount point, `RetireNoEvidence`, review finding R2, nor a directory other than the replica's own,
  such as a stale copy, `RetireWrongDirectory`, R13 and R18): `--retire-replica` accepts replicas that still exist, so a copied key
  and witness become two live stores of one seed (A-ONESTORE broken by the operator).

### T11. Regenerated signatures (ADV-S, ADV-B) [AP2]
- *Threat*: after a crash or an upgrade, the signer regenerates bytes for a bound leaf that
  differ from bytes already generated. Possible causes: a different `C`, a different encoding,
  a different digest, or a fault. Two values for one leaf enable forgery even for the same
  message.
- *Mitigation*: the regeneration rule (AP2 conditions 1–5). Stating AP2 over every generated
  value, not only released ones, removes any dependence on what logs, crash dumps or temporary
  files expose.
- *Residual*:
  - Since Phase 4, condition 4 has a real-process SIGKILL test at every persistence boundary
    (`kill_boundaries.rs`) and condition 5 is enforced (`key.json` v2 context and known answer;
    §5). At B, condition 4 was partial and condition 5 missing.
  - The recorded context is not authenticated with the key; tampering with it can only cause
    refusal.
  - A-NOFAULT and A-PRF are ASSUMED.

### T12. Nonce windows and fee replacement (ADV-B, ADV-OP) [AP3, AP4]
- *Threat*: a leaf admissible at two nonces, a window that wraps, a `(K+1)`-th fee bump spilling
  into the next window, or one key serving two chains, accounts or purposes.
- *Mitigation*:
  - the verifier's range check;
  - the signer's window allocation (`InWindow`);
  - one key per `(chainId, sender)` and per purpose (`one_purpose_per_key`);
  - accounts approve only themselves as sender (M1).

  Evidence: [MC] `FS_Bug_ReuseOld_NoRange` and `FS_Bug_TwoChains_SeparateStores` violate; [TEST].
- *Residual*: an operator who changes `K` loses liveness, not safety (`KSF` `TamperK`). Since
  Phase 4 the window arithmetic is property-tested at its integer boundaries
  (`rust/tests/frame_window.rs`, `frame/eels_window.py`).
- *Phase 5* [TEST]:
  - Fee variants on Nethermind (`frame/results/nethermind-engine/replacement.json`): a block with
    two variants of one nonce is invalid, and either alone is valid. The pool replaces a variant
    only with a sufficient fee bump.
  - Concurrent signing of different nonces by one store burns windows. A later nonce signed first
    moves `next` past the earlier nonces' windows, and those requests are refused (liveness, not
    safety): in `processes_frame_sign_under_kills`, about half of some 160 requests (74 to 88 in
    15 runs, Phase 8). A signer serving
    several pending nonces of one account should sign them in nonce order.
- *Phase 6* [TEST]: with 16 nonces requested in random order, 3.35 are signed on average (the
  expected number of left-to-right maxima, H₁₆ ≈ 3.38). About 80% are refused, and each refused
  nonce burns its window of `K` leaves.

### T13. Retired-tree revival (ADV-C, ADV-B) [AP5]
- *Threat*: a reorg drops a rotation while a retired tree's secret is known.
- *Mitigation*: the verifier accepts only the active tree, a retired tree cannot be installed
  again, and the retired tree is treated as retired only once the rotation is final.
  Evidence: [MC] `FS_Bug_LeakBeforeFinal` and `FS_Bug_RotKeepsOld` violate, and the safe
  configurations hold.
- *Boundary*: nothing is claimed before finality, or under a finality violation (A-FFG).
  N confirmations are not protocol finality.
- *Phase 5* [TEST], direct block validation on Nethermind and EELS (`frame/nethermind_engine.py reorg`, `rust-signer`):
  - A 2-block reorg that orphans a rotation makes the retired tree T0 the operational key again, on EELS and Nethermind.
  - The orphaned rotation's bytes, and the new tree's orphaned signatures, are valid again on any branch where their nonce is open. Nethermind itself puts an orphaned rotation that is still valid back in its pool within about a second; no one has to keep the bytes.
  - The execution client refuses a head that conflicts with the finalized block it was given (`-38002`), but follows a consensus client that moves finality backwards. Finality, and so AP5, rests on the consensus layer (A-FFG), not on the execution client.
  - A reorg that moves a rotation to another nonce leaves the new key's recorded `n0` wrong, and its signatures are rejected (liveness). The operator rotates again, to a key made with the right `n0`.

### T14. Lost recovery (ADV-B, ADV-C) [AP6]
- *Threat*: the operational tree is exhausted or compromised and no rotation is ever included.
- *Mitigation*: an independent recovery key, sponsored rotation, and the exhaustion reserve
  (spec §7.3). Evidence: [MC] `FS_Live_Rot` holds and `FS_Live_NoRot` violates; [TEST] EELS
  and Nethermind.
- *Boundary*: no guarantee if the recovery key is exhausted or compromised (A-REC), under
  permanent censorship, or when no one pays the fee (A-FAIR).
- *Phase 5* [TEST] (`frame/nethermind_engine.py exhaustion`, EELS and Nethermind): past the operational
  tree's last window no operational signature is admissible and a recovery rotation moves the
  account on; after the recovery tree's last leaf no further rotation is admissible.
- *Phase 5 review* (`docs/phase5-review-findings.md`), open:
  - G5: an attacker with more operational nonces than the recovery tree has leaves can exhaust recovery by racing.
  - G1 (fixed in Phase 8, G1-a): Equivocation in a recovery store lost recovery for good. An opt-in open now burns the equivocating leaves, durably and sticky, and the store signs again; a leaf already signed for both digests stays exposed until the recovery floor passes it (`rust/README.md` "Equivocation").
  - G2 (fixed in Phase 8, R2): a rolled-back recovery store passed the "Missing state files" check and could sign a recovery leaf twice. The fix turns this into a liveness cost: a recovery store whose only witness is lost next to the primary is refused for good, so recovery is lost (as in G1). Recovery keys SHOULD have at least two witnesses on independent failure domains.
- *Phase 8 independent review* R1 (fixed): the signer spent recovery leaves on rotations the account always rejects.
  It now refuses, before using a leaf, everything the recovery VERIFY refuses that it can see
  (`docs/phase8-r1-design.md`); what it cannot see (retired trees, balances, a well-formed wrong retiring key) still
  costs that rotation's leaf.
- *Phase 8 independent review* R3 (fixed): a wrong first `--n0` lost the new operational key until another rotation.
  Its `n0` now comes from the `Rotated` log naming it (`docs/phase8-r3-design.md`); the log must be from a final block.
- *Phase 6* [TEST, EELS]: a rotation costs about 0.59 Mgas the first time and about 0.4 Mgas
  after, and adds one account storage slot that is never freed. The recovery tree bounds both:
  at most `2^h_R` rotations (32 at H5).

### T15. Mempool versus consensus (ADV-B) [AP7, AP8]
- *Threat*: relying on a client's mempool policy for safety. Examples: refusing contract
  sponsors that read state, the cap on non-canonical paymasters, or the validation-prefix
  simulation timeout. A builder can include any consensus-valid transaction.
- *Mitigation*: every safety property is stated over consensus validity. `VERIFY` changes no
  state beyond `APPROVE`'s protocol effects [SPEC; INSP of `frame/yul/`].
- *Phase 5* [TEST], direct block validation (`frame/nethermind_engine.py`):
  - Every negative case gives the same verdict as a block as it did in the mempool: 18 valid, 31 invalid, on EELS and Nethermind.
  - The transactions the pool refuses by policy are valid blocks on EELS and Nethermind: sponsors that read state, several sponsored transactions through one paymaster, and a value-free `CALL` from `VERIFY` to another account.
  - `VERIFY` with `SSTORE`, `TSTORE`, `LOG0` or a `CALL` with value makes the transaction invalid on EELS and Nethermind (AP8).
  - `sponsor-cap`, repeated on 10 fresh nodes, ran without a simulation timeout. The Phase 1 timeout did not recur.
- *Residual*: one execution-client implementation besides EELS (no second frame-transaction client was available, `frame/README.md`). A block builder that skips the pool can include anything consensus-valid, as shown above.

### T16. EIP-8141 revisions after `dc5d5fa6` (ADV-B, ADV-R) [AP3, AP7]
- *Change*: EIP-8141 has moved on since the pinned `dc5d5fa6`. Master is now `d44d2fd4`
  ([research-baseline.md](research-baseline.md) §7, update of 2026-12-08):
  - `7188434f` (#12714): proof frames replace the signature list;
  - `6eb8de50` (#12848): removes `PROOF_COMMIT_FLAG`;
  - `d44d2fd4` (#12852): reserves `nonce_keys`.

  Since 2026-12-09 master is `8f987970`. `1f9cc159` (#12826) changes only the leanSPHINCS
  reference; #12867 (verifier-defined claims) was merged and reverted, and is open as #12882.
  Since 2026-12-11 master is `2a8d5a46`: `4ac9c0fd` (#12559) changes the floor and `2a8d5a46`
  (#12912) the leanSPHINCS verifier. Neither changes a threat below.
  Since 2026-12-18 master is `d2bd6d42`. `17e50434` (#12931), `c97a3d15` (#12954) and `e20631d9`
  (#12958) change the claim format, the signature hash and how an account tests it; T17 covers what
  follows for identity and proof replacement. The nonce rules the threats below rest on are
  unchanged [SPEC, INSP]. Post #204 proposes one
  EIP-8250 nonce key per one-time key, which T16's refusal of `nonce_keys` rules out
  (`post-204-notes.md`).
  Since 2026-12-21 EIP-8141 is at `19ca3abf`. #13001 reverts `c1574728` (#12946), which had banned
  `SELFDESTRUCT` in frame transactions; see the self-destruct threat below.

  The frame accounts read signature-list entries, so they do not run on these revisions as
  written. The threats below apply to an account rebuilt on them.

  *Update, 2026-12-24*: two are built and tested, `PqaaLeanAccount` and `PqaaClaimAccountR`. EIP-8141
  is at `ab15ef23`; #12984 (`3c628d52`) adds a "Forward Compatibility" section and changes no rule. It lists what a
  later fork may do. For these two accounts [INSP]:
  - *New modes, flags and parameters; a higher `MAX_FRAMES`*: neither account inspects another
    frame. Their operational signature covers every frame, so what is signed is the signer's to check:
    `pqaa claim-sign` refuses unknown modes and flag bits, and more than 64 frames.
  - *New verifiers and pure-context instructions*: each account tests only the verifiers it stores,
    and `LmsClaimVerifierD`'s code has no undefined opcode.
  - *Nonce keys*: `PqaaLeanAccount` never reads the nonce. `PqaaClaimAccountR` does; see below.
  - *Proofs stripped*: neither reads a proof, only claims.
  - *Gas*: neither holds a gas constant; the signer does (A-GAS).

  `PqaaProofAccountB` (strategy B, older claim format) does inspect other frames. If it is ported, it
  must refuse unknown modes and flag bits.
- *Threat, keyed nonces*: EIP-8141 now says code "should not rely on `TXPARAM(0x01)` being the
  account nonce". If a fork allows non-empty `nonce_keys`, transactions with different key sets
  can be included with the same `TXPARAM(0x01)` value. A-NONCE fails in two ways:
  - The range check `[K·n, K·n + K)` admits a leaf in more than one included transaction.
  - A strategy B signature over `D` can be included again under another key set. `D` commits
    the nonce, but not `nonce_keys` (`frame/STRATEGY_B.md`).

  The EIP warns about exactly this: "An authorization bound to `nonce` but not to `nonce_keys`
  could be replayed under other keys".
  - Strategy A is not affected. The canonical signature hash covers `nonce_keys`.
  - `Drec` already omits the nonce by design. It is bound to the operational tree it retires,
    which cannot be installed again (T13).
- *Mitigation (proposed)*: the account refuses non-empty `nonce_keys` (`TXPARAM(0x0D) == 0`,
  as EIP-8250 permits). The alternative is to key the range and `D` by the key set.
  The refusal can only be written for EIP-8250. `TXPARAM(0x0D)` (`TXPARAM_NONCE_KEY_COUNT`) is
  defined there, not in EIP-8141: at `dc5d5fa6`, `d44d2fd4` and `ab15ef23` it is an undefined `param`,
  which halts, so the check would invalidate every transaction. It is also not needed before
  EIP-8250, because EIP-8141 requires `nonce_keys` to be empty. The frame accounts therefore
  leave it out until there is an EIP-8250 target to build and test against.
- *Residual, deployed accounts*: the frame accounts are deployed contracts with no upgrade path
  (no `DELEGATECALL`, no code change). A strategy B account (B, RB) deployed before EIP-8250
  cannot add the refusal later. When EIP-8250 activates, its signatures over `D` become
  replayable under other key sets, so it has to be retired and replaced by an account built for
  EIP-8250 before activation. A strategy A account is not exposed, because the canonical
  signature hash covers `nonce_keys`; its range check still needs the refusal. For
  `PqaaClaimAccountR`, a strategy A account, the refusal is in its signer since 2026-12-24:
  `pqaa claim-sign` signs no transaction with `nonce_keys`, and without the operational key's signature
  none is admitted, so a deployed account need not be replaced for this [INSP]. The open EIPs PR
  #12855 (EIP-8250 on EIP-8141's `nonce_keys`) states the general case: `TXPARAM` `0x0C`–`0x0F`
  halt before activation, so "immutable code that must validate both before and after
  activation cannot read them unconditionally", and code that authorises on `TXPARAM(0x01)`
  without binding the canonical signature hash can be replayed under other key sets after it.
  [stateful-signer-security.md](stateful-signer-security.md) §2.1 asks the authors this
  ([feedback-brief.md](feedback-brief.md) §7, question 3).
- *Threat, self-destruct replay (2026-12-21)*: at `19ca3abf` a frame transaction can deploy its own
  sender and run `SELFDESTRUCT` in it. EIP-6780 deletes the account at the end of the transaction,
  nonce included, so a transaction with `tx.nonce == 0` passes the nonce check again and its payer
  can be charged again. #13001 states this and leaves it to EIP-4758 (`SENDALL`), which is Stagnant
  and only Considered for Hegotá [SPEC]. A-NONCE fails for such an account.
  - *Update, 2026-12-24*: EIP-4758 is a Draft again (`1465ee1f`), and [ACDC #194](https://ethereum-magicians.org/t/all-core-devs-consensus-acdc-194-december-22-2026/30736)
    scheduled it for Hegotá on 2026-12-22, while its effect on applications is still being analysed. At
    `255a0b12` the opcode only sends the balance and halts, and does not alter the nonce, so the replay closes if
    it ships with EIP-8141 [SPEC]. EIP-8081 (`c4f09a4f`) does not list the change yet.
  - *Update, 2026-12-29*: notes from [ACDE #252](https://github.com/ethereum/pm/issues/2353) say the narrower [#13016](https://github.com/ethereum/EIPs/pull/13016) was
    chosen instead of EIP-4758. We have not checked them against a recording, and #13016 is still open (head `35b585b0`).
    There, `SELFDESTRUCT` in a frame transaction does not delete or reset `tx.sender`: the balance still goes to the
    beneficiary, and the nonce, code and storage stay. The replay closes if it merges in this form [SPEC]. `SELFDESTRUCT` could
    still drain a self-deployed account, so the rule in the residual below stands either way.
  - *Update, 2026-12-30*: #13016 merged in that form (`0bdafbfe`). At `b02c5f5f` the replay is closed for every sender [SPEC],
    and A-NONCE no longer has to exclude senders created in their own transaction. We have not tested it on a client.
  - The frame accounts are not exposed [INSP]. None is created in its own frame transaction: the
    harnesses put them in the pre-state, `PqaaLeanAccount` is deployed by a separate type 2
    `CREATE` (`frame/lean_account_run.py`), and the recovery signer refuses to sign before the
    deployment is final (`rust/src/lean_recovery.rs`). None can execute `SELFDESTRUCT` either: no
    Yul source uses `selfdestruct`, `delegatecall`, `callcode` or `create`, its `verbatim` opcodes
    are EIP-8141's (`0xaa`, `0xb0`–`0xb5`), and no built runtime in `frame/out/` holds `0xff`, `0xf4`
    or `0xf2` as an instruction.
  - *Residual*: since `0bdafbfe` the exposure is the account's balance, not its nonce. An account deployed
    counterfactually in its first frame transaction (EIP-8141's Example 1b) can be drained if its code, or code it reaches
    through `DELEGATECALL` or `CALLCODE`, can execute `SELFDESTRUCT`. A rebuilt frame account that
    deploys itself must keep all three out. Since `ab15ef23` (#13028, 2026-12-24) the public mempool
    carries such a deployment if the sender pays, so it no longer needs a builder. The initcode may
    not execute `SELFDESTRUCT` there, but the rule is the mempool's, not a block's, and it does not
    cover the code that the initcode installs [SPEC].
  - *Self-deployment, front-running*: anyone can create the account first, from the same salt and
    initcode. This sets its nonce to 1 and invalidates the pending transaction, which has nonce 0; the
    owner sends it again without the deploy frame [SPEC]. No frame account here deploys itself.
- *Threat, proof frames*: an LMS contract verifier in a proof frame is pure and cannot read the
  nonce. The range check has to move to the account's `VERIFY` code, which can only test claims
  (`HASCLAIM`). Leaving it out removes the T12 mitigation.
  - The S1 and S1b mitigations (refusing extra `ARBITRARY` entries) are specific to the
    signature list.
  - Under proof frames, no frame can read a proof, and the signature hash commits each proof's
    length and claim.
- *Unchanged at `d44d2fd4` and `8f987970`* [SPEC, INSP]:
  - the nonce check, and nonce consumption by a payment `APPROVE`;
  - invalidation by a failing `VERIFY` frame;
  - the mempool policy;
  - `MAX_VERIFY_GAS = 100,000`.

  T13–T15 still hold as stated.
- *Open*: EIPs PR #12882 no longer proposes verifier-defined claims, so it no longer affects the
  range check; it now removes proofs from the transaction hash (T17). EIPs PR #12845 (SSZ signature hash)
  merged on 2026-12-30 (`b02c5f5f`). [authority-properties.md](authority-properties.md) §8 describes the fields it commits.

### T17. Proof replacement and transaction identity (ADV-R, ADV-B, ADV-OP) [AP2, AP3, AP7]

Added in Phase 9 (EIP-8141 master `d2bd6d42`; profiles in
[phase9-specification-matrix.md](phase9-specification-matrix.md)). Analysis:
[phase9-proof-replacement.md](phase9-proof-replacement.md); measurements:
[phase9-measurements.md](phase9-measurements.md).

- *Threat, relayer*: proof bytes are unsigned, so a relayer or builder that holds two valid proofs
  of one claim can carry either. It cannot make one [ASSUMED: LMS strong unforgeability against
  parties without the key; bit flips and padding are rejected, TEST stage 4 cases 3, 5, 5b].
  - On the Nethermind pool tested, it cannot swap a pending transaction's proof either: the swap has
    the same fees and is refused as a replacement [TEST stage 6, R1].
  - A swap changes no `D`, no `D_B` and no gas, so it does not change what executes [TEST].
- *Threat, signer that reasons from identifiers* (ADV-OP): a signer or agent runtime that releases a
  leaf when a lookup of its transaction ID misses signs two messages with one leaf, under every
  identifier [MC `PR_Rpc_A_M`, `PR_Rpc_A_74`, `PR_Rpc_B_74`].
  - This needs no relayer and no reorg: two payloads competing for one nonce are enough.
  - Under RLP-M the miss can happen even though the payload was included with another proof
    [MC `PR_Infer_Payload_M`]. A miss with a consumed nonce occurs on a real pool [TEST Nethermind R2:
    a hash replaced by a re-signed fee bump looks up to `null`].
  - *Mitigation*: P3. The key store never reads an identifier and never releases a leaf
    [INSP `keystore.rs`; MC `PR_Safe_*`, the same state counts under M and 74].
- *Threat, random randomiser*: a signer that follows RFC 8554 §4.5 (random `C`) and re-signs the same
  `D` on the same leaf produces two valid proofs of one claim from one leaf, which is OTS reuse
  [TEST stage 4 case 2c: both included; 100 of 133 chains revealed lower at W2].
  - *Mitigation*: deterministic `C` (spec §3.3; AP2 over values), or retransmission of stored bytes.
  - No forgery was demonstrated [TEST, 2 × 10⁷ trials at W8]. Safety does not rest on that.
- *Threat, several proofs per transaction*: the account checks the claim it needs, not how many proof
  frames prove it. A transaction with two proofs of one claim (leaves 8 and 9) is accepted
  [TEST EELS and Nethermind]. Only the key holder can build it, and it spends two leaves of the window.
- *Threat, admission* (liveness): at master's `MAX_VERIFY_GAS = 100,000`, no LMS parameter set is
  admitted at a fixed declared limit.
  - A wallet that counts chain hashes before signing gets 61–99.9% of W2 signatures in, and none at
    W4 or W8 [ARITH on TEST costs].
  - Others need a builder's private channel, or #12644.
- *Residual*:
  - the variable-length claim format may be removed (EELS #4209 author, 2026-12-18), which would
    affect design D;
  - the Rust key store cannot sign a 40-byte `D`;
  - `pqaa frame-sign` still computes the `dc5d5fa6` signature hash;
  - #12974 is undecided: either outcome is safe for a signer that follows P3; neither is safe for
    one that does not.

## 5. Signer failure model

The fault classes of the mandate's §5, and how each is handled at B, with the changes of Phases 4–6 marked:

| Fault | Handling | Evidence | Rests on |
|---|---|---|---|
| Process termination, crash at any instruction | Bind before sign; open recovers from the replicas. A retried request after a kill returns the same leaf and bytes; an abandoned one costs at most one more leaf (Phase 6) | [MC] `KS_*`; [TEST] crash injection at every fault point; real-process kill at every boundary (`kill_boundaries.rs`, Phase 4); leaf cost per kill point (`results/2026-12-05-3b34ada/rust/crash-cost.csv`) | A-FSYNC |
| Power failure | Durable write = temporary file, `fsync`, rename, directory `fsync`, on every replica | [TEST] six power-loss models in `SimFs` | A-FSYNC, and the `SimFs` model is faithful |
| Partial (torn) writes | Rename makes each replica write atomic | [ASSUMED]: torn files are not modelled | A-FSYNC |
| Filesystem failure of one replica | Unreachable or missing replica means the operation fails. A missing recorded replica is repaired only from a surviving recorded witness; with only the primary left the key is refused for good (`NoSurvivingWitness`) | [MC] outages, `KSR_*`; [TEST] `ReplicaStateMissing`, `NoSurvivingWitness`, `crash_during_repair_of_a_missing_replica` | A-MONO |
| Stale replica | Open takes the maximum and repairs the others before any further operation; `RollbackDetected` | [MC], [TEST] | A-MONO |
| Snapshot restore of some replicas | As for a stale replica | [MC] `KS_AMONO*` | A-MONO, A-INDEP |
| Snapshot restore of the primary after a crash, with a kept reservation taken up for another digest | **Handled when the rollback is visible (Phase 4).** A leaf that one replica has `Reserved` and another `Free` or `Burnt` is burnt, so no other digest can be bound to it, and the restored binding later meets no conflict. **Residual:** a restore to a backup whose state for that leaf matches every other replica (both `Reserved`) is not visible, and can still end in Equivocation with the witness never rolled back: fail closed, nothing generated for the first digest, the store refuses every operation. Writing witnesses before the primary closes it when the witness is the monotone replica: [MC] at small bounds with one witness (`KSW_TwoBackups`, `KSW_ThreeBackups` hold `NoEquivocation`; `KSW_Partial` shows it fails when the witness can be rolled back; `tla/README.md` §15). Not implemented. `rust/README.md` "Equivocation" gives the operator steps; no tool resolves it | [MC] `KSS_AMONO_Adopt` (the trace, before the change); [MC] at small bounds, Phase 8: `KSM_Adopt_NoEquiv` (no Equivocation with one backup), `KSM_Bug_NoBurn` (the earlier rule reaches it), `KSM_Can_Equivocation` (the residual, with two backups); [TEST] `ambiguous_reservation_is_burnt_after_a_rollback`, `half_written_reservation_is_burnt`, `rollback_to_an_agreeing_backup_still_equivocates` | A-MONO; an availability cost |
| Simultaneous restore of every replica | **Not handled. This is the AP1 boundary** | [MC] `KS_ALL`, `KS_PARTIAL` violate | — |
| VM cloning, container replication | **Not handled if the clone contains every replica**: a second store | — | A-ONESTORE |
| Concurrent signing | Serialised transitions (mutex plus inter-process lock), re-read under the lock | [MC] `KS_RACE` violates without serialisation; [TEST] 8 threads, 6 handles, 12 processes | — |
| Network partition or witness unavailability | Fail closed: never write to fewer replicas | [MC] outages | — (an availability cost) |
| A single replica | Refused unless `--insecure-no-witness` is given on every call | [TEST] `witness_required`; [MC] `KS_SINGLE` violates | — |
| Fault in the signing computation | **Partly handled**. Verify-before-release in `sign()` keeps invalid outputs from being released (they are still generated). Faults that give a valid second value are not detected: in `C`, in the digest after the check, or a skipped binding comparison. An allocation onto a bound leaf in `window_sign` is refused since Phase 4, unless the fault skips that check too (A-NOFAULT row) | [INSP] `rust/src/keystore.rs` `sign`, `window_sign` (the guard is unreachable without a fault, so it has no test) | A-NOFAULT |
| Software upgrade changing derivation or encoding | **Fail closed since Phase 4** (AP2 condition 5). `key.json` version 2 records identifiers for the key derivation, randomiser, encoding and message mapping, and a known answer that open recomputes. Open refuses another version or context before reading state. A change in the LM-OTS layer is refused even if its identifier is kept. A change only in the LMS/HSS framing or the message mapping is caught only by its identifier and the committed vectors | [TEST] `signing_context_is_recorded_and_checked`, `cli_refuses_an_unsupported_context`; the `D_RAND` mutation (`rust/README.md`, "Sabotage checks") | A-DET; identifiers changed with every framing or mapping change |
| Seed file replaced by another with the same types and `I` | **Refused before generating since Phase 4**: `sign` recomputes the leaf's node from the seed and compares it with the authenticated tree (`KeyMismatch`) | [TEST] `foreign_seed_is_refused_before_signing` | — |

## 6. Standards conformance

Recorded under the owner's decision of 2026-12-05 to keep the seed-derived `C`
([authority-properties.md](authority-properties.md)). Quotations are in
`results/2026-12-05-314953d/specs/specs-crypto.md`.

- **NIST SP 800-208: not conformant, and not claimed.**
  - §6.1: `C` is not drawn from an approved RBG.
  - §6.1: `I` and SEED must also come from an approved RBG. The signer uses the OS CSPRNG (`getrandom`, `rust/src/lms.rs`), and nothing establishes that it is approved.
  - §8.1: an OTS key may generate the same signature again.
  - §8.1: the signer is not a FIPS 140 Level 3 hardware module.
  - §8.1: the module "shall not allow for the export of private keying material". SEED is held in a file.
- **RFC 8554**: §7.1's "another unpredictable process" is met only under A-PRF. The derivation's input format `I ‖ q ‖ 0xFFFD ‖ 0xFF ‖ SEED` is not one of the formats §9.1 lists; it is Appendix A's format with `i` outside `[0, p)`, and distinct from every listed format. §5.2, read
  literally, forbids using the seed for any purpose other than generating the private key, and
  the derivation of `C` is such a use. This conflict is recorded, not resolved.
- **RFC 8708 / RFC 9708 (CMS)**: read literally, "only one time" excludes regeneration. This
  applies only if the signer is used in CMS, which it is not.

## 7. Out of scope (v0.1)
- Social recovery and guardians. HSS multi-level keys (spec §8.8). Privacy of coordination data.
- Side channels in the signer implementation, and seed encryption at rest.
- A compromised signer process with access to SEED. No property that relies on the signer's correct behaviour holds then.
- The ERC-4337 adapter (designed in standards-analysis §1, not implemented). The EIP-8141 frame accounts exist as unaudited research artifacts (`frame/`).
- A PQAA account acting as payer for other senders (it would need a per-sender namespace; refused by the sender check).
- The frame accounts as the target of an EIP-7702 delegation (review finding R4, decided out of scope on 2026-12-07). They are deployed as contracts only (A-GAS).
