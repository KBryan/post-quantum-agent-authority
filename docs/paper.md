# Post-Quantum Agent Authority on Ethereum: Single-Use Hash-Based Keys Behind ERC-1271

*Research report, PQAA v0.1, 2026-12-01. Draft for review.*

## Abstract

Autonomous agents on Ethereum coordinate (ERC-8001) and establish trust (ERC-8107) using signatures
that, today, almost always come from secp256k1 keys, which a cryptographically relevant quantum
computer would break. We ask whether a post-quantum (PQ) authority layer for agents needs new
standards, and build one to find out. Our design, PQAA, is an ERC-1271 smart account whose authority
is held by RFC 8554 LMS hash-based keys. Delegate keys receive *grants* with Merkle-committed scope,
value and use budgets, validity windows and depth-bounded sub-delegation. Every operation consumes
exactly one LMS leaf on-chain. The key difficulty is that one-time keys must be consumed, while
ERC-1271 is a `view` call. We resolve it with **bind-then-verify**: the PQ signature is verified and
its leaf consumed in a state-changing `approveTyped` call. Later ERC-1271 checks only look up the
binding and re-check grant liveness, so revocation also withdraws signatures already produced. We
show that ERC-8001 and ERC-8107 accept PQAA agents **without modification**: three PQ agents complete
a coordination through the unmodified ERC-8001 reference implementation, and a PQ account controls a
mainnet ENS name and sets ERC-8107 trust edges through the unmodified reference registry. LMS-W4
verification costs 164–175k gas, and a complete PQ-authorised transaction costs 0.25–0.26 Mgas on
a mainnet fork under Amsterdam rules, or 0.35–0.36 Mgas for the first signature in each group of 256 leaves. We provide paper proofs for on-chain single use, replay resistance, bounded execution,
revocation, delegation monotonicity, downgrade resistance and atomic consumption. TLA+ models checked
with TLC (bounded) find no violation of any of these, nor of signer-side single use (21.3M–65.1M states
under crashes, concurrency and partial rollback), nor of a refined liveness property under explicit
fairness. Every deliberately broken variant is caught, and so are the two necessary assumptions: an
all-replica rollback and the absence of the signed `callGas` check. Evidence favours **no new ERC at this time**. We instead propose errata and
security considerations for ERC-8001 and ERC-8107, and feedback on EIP-8141.

## 1. Introduction

The brief separates six concerns: identity, trust, coordination, authentication, authorisation and
execution. Existing standards cover four of them. ENS and ERC-8107 cover identity and trust, and
ERC-8001 covers coordination. Execution is covered by ERC-4337 and EIP-8141, and in the simplest case
by the account itself. Authentication is delegated to ERC-1271 whenever the signer is a contract.
What none of them specifies is **authorisation for stateful PQ keys**: which key may sign what, how
often, until when, under whose delegation, and how a one-time key's single-use property survives
contact with a `view` interface.

Contributions:
1. A gap analysis of ERC-8001, ERC-8107, ERC-1271, ERC-4337 and EIP-8141 with a compatibility
   matrix (§3). It includes two findings in the ERC-8001 reference implementation and a residual
   quantum path in ERC-8107's ECDSA-first rule.
2. A minimal protocol (§4) and its implementation: an RFC 8554 verifier and an ERC-1271 account.
3. A crash-safe, rollback-detecting key store for one-time keys (§5).
4. Formal and empirical evidence, each kind kept separate (§6), and gas measurements (§7).
5. An evidence-based standards recommendation (§8).

## 2. Threat model (summary)

The adversaries are a quantum adversary that breaks ECDSA, P-256 and BLS but not SHA-256 or Keccak,
compromised relayers, hostile delegates, bounded reorgs, and key-store crashes and rollbacks.
Assumptions are explicit (A-HASH, A-KECCAK, A-MONO, A-ADDR, A-REORG). See `docs/threat-model.md` and
`docs/quantum-dependencies.md`. The latter shows that a PQ account is only as PQ as its ENS name,
its name's parent, its operators, and ultimately ENS governance. The `.eth` TLD is locked in the ENS
Root and the registrar owner sits behind a 2-day timelock (both verified on mainnet).

## 3. Do existing standards suffice?

See `docs/standards-analysis.md`. In short:
- **ERC-1271 is the right boundary.** Consumers see a boolean. Everything PQ-specific sits behind it.
- **ERC-1271 is `view`.** A stateful signature cannot be consumed inside it. Verifying a one-time
  signature statelessly in `isValidSignature` would re-accept it indefinitely, and after any signer
  reuse it would accept forgeries.
- **ERC-4337** can enforce single use natively through its 2-D nonce, keyed by `H(keyId, q)`.
- **EIP-8141** (at `dc5d5fa6`) cannot write state in `VERIFY` frames. Leaves must be bound to
  `tx.nonce`, and fee replacement then needs `K` leaves per nonce. A PQAA frame account was run on EELS and Nethermind
  with identical results. At `dc5d5fa6` its `VERIFY` frame cost 87–97k at W2 and 148–176k at W4 (H5 and H10). That fits the
  `MAX_VERIFY_GAS` of 300,000 proposed in EIPs PR #12644. Under the 100,000 in the EIP, only W2 fitted,
  just (see `standards-analysis.md` and `frame/README.md`).
  EIP-8141 has since changed (update, 2026-12-08). Proof frames replace the signature list
  (`7188434f`), and an empty `nonce_keys` list is reserved for EIP-8250 keyed nonces
  (`d44d2fd4`). The full frame accounts do not run on these revisions as written.
  **Under proof frames, no LMS set fits 100,000** (update, 2026-12-14; `frame/README.md`, "LMS
  under proof frames"). A measurement account verifies LMS in a contract verifier's proof frame
  and binds the leaf to the nonce through the claim key. A proof frame is charged its declared
  limit, the mempool counts declared limits, and the limit is covered by the signature hash, so
  the wallet must fix it before signing. A signature that needs more than its limit, or whose
  transaction a pool refuses, has spent its leaf. At the 99.99th-percentile limit the validation
  prefix is 106,715–114,721 gas at W1 and W2 and 200,318–202,645 at W4 [TEST, EELS at `d44d2fd4`].
  A wallet that declares a 100k prefix gets 89% of H5/W2 and 72% of H10/W2 signatures through,
  each failure costing a leaf. Under 300,000, W1, W2 and W4 fit at p99.99, and W4 fits even at its
  worst case (296k–299k). geth `hegota-devnet-0` refuses every LMS set at 100k, at both limits; a
  prefix of exactly 100,000 is admitted and 100,001 refused, and its four included H5/W2
  transactions pay EELS's gas exactly [TEST] (`frame/results/geth-proof/`). Nethermind admitted
  all of them only because its pool defaults to 300,000, its own choice; EIPs PR #12644 is still
  open. A leanSPHINCS transaction, by contrast, has a prefix of about 27k and costs 385,056 gas,
  set by the calldata floor, against 265k for LMS H10/W4 where admitted
  (`frame/results/eels-leansphincs-4175/`, EIP-8141 `2a8d5a46`).
  Under keyed nonces, a leaf range bound to the nonce no longer confines a leaf to one
  transaction. A fee-agnostic digest that binds the nonce but not `nonce_keys` can also be
  replayed under another key set. Refusing non-empty `nonce_keys` closes both. That check
  reads `TXPARAM(0x0D)`, which EIP-8250 defines, so it belongs in an EIP-8250 version of the
  account; until then EIP-8141 requires the list to be empty
  (`stateful-signer-security.md` §2.1, `threat-model.md` T16).
- Delegated, bounded authority is the category of ERC-7710/7715 (Drafts), whose permission
  context is implementation-defined. Safe's `signMessage` is a precedent for bind-then-verify.

## 4. Protocol

Normative text: `docs/protocol-spec.md`. Key ideas:
- `keyId = keccak(alg ‖ publicKey)`. Every operation carries `nonce`, and for LMS, `nonce` must equal the
  leaf index `q`. A per-key bitmap makes each leaf authorise at most one operation (P2).
- Grants form a forest of chains of depth ≤ 4. Authority is checked **at use time** over the whole
  chain: scope membership (one Merkle proof per level), per-call value, remaining budget, remaining
  uses and validity window. Each use debits every ancestor. Monotonic attenuation therefore holds
  by construction (P6), and revoking any ancestor disables the subtree instantly (P5).
- ERC-1271 approvals are typed: a delegate may approve only messages whose
  `(domainSeparator, typeHash)` is in its scope, so it can never approve a raw digest. It can
  approve a Permit2 permit only if the grantor puts Permit2's `(domainSeparator, typeHash)` in its
  scope. `isValidSignature` re-checks the approving grant's liveness.
- A relayer cannot burn an authorisation by under-funding gas: `callGas` is signed, and the
  account reverts, consuming nothing, if it cannot forward that much gas.

## 5. Key management for one-time keys

`rust/` implements RFC 8554 signing with a deterministic randomiser, so retries are idempotent,
and a key store whose leaves move `Free → Reserved → Bound(D)`. Every transition is durably
written (write, fsync, rename, fsync dir) to *all* replicas before any signature bytes are released.
On open, the store takes the maximum cursor across replicas, flags disagreement as rollback, and
refuses to sign if replicas bind one leaf to two digests. Safety needs A-MONO (one replica never
rolled back). The TLA+ model shows this assumption is necessary.

## 6. Evidence

See `docs/assurance-ledger.md` for the property-by-evidence matrix. Model checking also corrected the
specification in five places. Key-store writes must be serialised. A-MONO must be read literally:
sequential restores of different replicas count as an all-replica rollback. The approval-overwrite
rule must match the contract, because "absent or expired" breaks liveness. P9 needs explicit
preconditions and a co-delegate exception. P5 must allow a revoked key to revoke its own descendants. Four classes are kept apart:
**[PROOF]** paper proofs (`docs/proofs.md`), **[MC]** TLC model checking with bounded constants
(`tla/`), **[TEST]** Foundry unit, fuzz and stateful-invariant tests plus Rust tests (with mutation
testing showing that the invariants catch injected bugs), and **[ASSUMPTION]**.

## 7. Cost

`bench/` and `docs/pq-scheme-evaluation.md`. LMS-W4 verification costs 164–175k gas across H5–H25,
W2 93–102k, and W8 about 1.26–1.31 Mgas. A full `execute` (H10/W4) costs **259,282 gas** on a mainnet
fork (block 26,535,569) under Amsterdam rules, above the calldata floor (213,912). The first signature in each
group of 256 leaves writes a new bitmap word and costs 357,202. Under Osaka the two cost 255,382 and 272,482.
Deployment rises from 3.5 to 24.7 Mgas, because Amsterdam charges for the state it creates. In the coordination flow,
ERC-1271 checks cost only storage reads, because the PQ verification is paid once at approval time.

## 8. Recommendation

`docs/erc-recommendation.md`: **no new ERC now.** Contribute ERC-8001 errata and a security
consideration on stateful ERC-1271 signers, an ERC-8107 security consideration (ECDSA-first and PQ
controllers), and EIP-8141 feedback on stateful verification. Revisit if two independent
implementations need to share grant or scope encodings. The candidate would be a narrow PQ
permission-context profile for ERC-7710/7715.

## 9. Limitations and future work

- HSS (`L > 1`) needs on-chain bind-then-verify of child keys, and is not supported by the account.
- Stateless algorithms (ML-DSA, Falcon, SLH-DSA) are reserved slots awaiting precompiles.
- ERC-4337, EIP-8141 and ERC-7579 adapters are designed but not implemented. For EIP-8141 there
  are only measurement accounts (`frame/`), with no general execution path and no grants. On
  proof frames there is one measurement account (`PqaaProofAccount`), without rotation or
  strategy B, and no LMS set fits the 100,000 `MAX_VERIFY_GAS` there (§3).
  `PqaaFrameAccountR` and `PqaaFrameAccountRB` add key rotation: a recovery tree authorises a
  `rotate` call, run in a SENDER frame, that installs a new operational tree
  (`frame/ROTATION.md`).
- Recovery keys (beyond the recovery tree of the R and RB frame accounts), guardian schemes, and
  seed encryption at rest are not covered.
- The verifier's hot paths are in assembly and measure ≈ 287 gas per hash against a ≈ 184 gas
  precompile floor, so further verifier tuning will not change the cost picture.
- The A0Rust integration (replacing the in-memory ECDSA `WalletManager` path with `pqaa-signer`) is
  proposed, not merged. Autonomous Acres was not available to this study.
