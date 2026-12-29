# Standards Analysis and Compatibility Matrix

Question: do existing standards already provide **post-quantum, explicit, bounded, revocable,
single-use authority** for autonomous agents? If not, exactly what is missing?

Sources were read in full from `ethereum/ERCs` and `ethereum/EIPs` at `master` on 2026-12-01.
On-chain facts were read from Ethereum mainnet at block ≈ 26,535,569 (Fusaka/BPO2).

## 1. What each standard actually guarantees

### ERC-8001 — Agent Coordination Framework (Final)
- Typed-data intents (`AgentIntent`) plus one `AcceptanceAttestation` per participant.
  Lifecycle: `Proposed → Ready → Executed | Cancelled | Expired`.
- Signatures are "ECDSA (65 or 64 bytes) **or ERC-1271**". The reference `_isValidSig`
  sends any address with code to ERC-1271, called via `STATICCALL` (`view`).
- Replay protection: EIP-712 domain, per-agent monotonic intent nonce, one acceptance per
  participant per intent.
- **No authority semantics.** It answers "did participant P agree?", not "was the key
  that agreed allowed to agree to this, how often, and until when?". It leaves equivocation
  to modules (reputation, slashing).
- Full audit, evidence and proposed PR: [erc-8001-errata.md](erc-8001-errata.md) (E1–E9, D1–D4).
- **Finding F-1 (reference implementation).** The Final spec says the EIP-712 domain
  name MUST be `"ERC-8001"`, but `assets/erc-8001/contracts/AgentCoordination.sol` uses
  `"ERC-8001-Core"` (both in `DOMAIN_SEPARATOR` and in `eip712Domain()`). Wallets that
  build the domain from the spec will produce signatures the reference contract rejects.
  PQAA is unaffected because the master commits to the exact `domainSeparator` (spec §5).
- **Finding F-2 (spec wording vs implementation).** The spec says `acceptCoordination`
  MUST revert if "the caller is not listed as a participant". The reference implementation
  checks `attestation.participant` and lets anyone relay. Relaying is what PQ accounts
  need, so the reference behaviour is the useful one. The spec text should say
  "the attestation's participant".

### ERC-8107 — ENS Trust Registry (Review)
- Web-of-trust edges between ENS names, with levels `Unknown/None/Marginal/Full`, scopes,
  denial, and path verification. Identity = ENS name; authority = the name's controller.
- Signature authority: "Implementations **MUST attempt ECDSA recovery before ERC-1271**".
  The order exists to support EIP-7702 EOAs.
- Gates for ERC-8001: `validateParticipantWithPath` / `validateParticipantAddress`.
- **No key-level authority semantics either.** Authority follows ENS ownership. Operators
  (`isApprovedForAll`) may withdraw edges, and anything else requires the controller.
- **Finding F-3 (residual).** ECDSA-first means a quantum adversary that finds *any*
  secp256k1 key whose address equals a contract controller's address could sign as that
  controller. That is a 160-bit preimage search: about 2^80 Grover iterations, each one an
  EC scalar multiplication plus Keccak computed in superposition. This is far beyond
  foreseeable capability and below the 128-bit post-quantum target only in a generic sense.
  The same bound already protects every Ethereum contract address (EIP-3607), so PQAA does
  not try to close it. It is recorded as an assumption, A-ADDR.

### ERC-1271 — Contract signatures
- `isValidSignature(bytes32, bytes) → bytes4`. It is `view` and called via `STATICCALL`.
- **Consequence (central to PQAA):** a one-time (stateful) key cannot be *consumed* inside
  ERC-1271. Either the PQ signature is verified statelessly in the view call, which allows
  replays and, after any key reuse, forgeries, or consumption happens **before** the
  view call. PQAA does the latter (bind-then-verify, spec §6.4).

### ERC-4337 — Account abstraction via EntryPoint
- `validateUserOp` is a normal (state-changing) call. Under ERC-7562 an account may read
  and write its own storage during validation.
- 2-D nonce: `uint192 key ‖ uint64 sequence`, where the EntryPoint enforces `sequence`
  strictly per `key`.
- **Native one-time-key enforcement is available.** Set `key = uint192(H(keyId, q))` and
  `sequence = 0`. The EntryPoint then rejects any second use of `(keyId, q)` with no
  account storage at all. (Using `sequence = q` with a fixed key would also work, but it
  forces strictly in-order leaves, so one dropped operation stalls the key forever.
  Hashing per leaf avoids that.)
- Bundlers are untrusted relayers. They can censor or delay, and the PQAA `callGas`
  rule (spec §6.3) stops them from griefing by under-funding gas.

### EIP-8141 — Frame transactions (Core, Draft; scheduled for Hegotá)
- Native AA. `VERIFY` frames run with `STATICCALL` semantics plus `APPROVE`.
  **`SSTORE` is banned in the validation prefix**, and mempool validation may read only
  `tx.sender` storage.
- The protocol nonce is consumed exactly once per transaction at `APPROVE`. It is never
  rolled back, even if later frames fail. Pending transactions are identified by
  `(sender, nonce)`.
- Signature schemes: `SECP256K1`, `P256`, and `ARBITRARY` (bespoke witness, introspectable via
  `SIGDATACOPY`). No PQ scheme is enshrined. An empty-`msg` `ARBITRARY` witness is elided from
  the canonical signature hash, but its length is committed, so the verifier must reject
  non-canonical encodings and unused bytes. LMS signatures have a fixed length per parameter
  set, so the length commitment costs nothing.
- **Consequence:** an LMS leaf cannot be marked used in validation. The safe binding is
  `q ∈ [K·nonce, K·nonce + K)`: each nonce gets `K` leaves, so up to `K − 1` fee-bump
  replacements are possible without key reuse. Once the nonce is consumed, every leaked
  signature for it is dead. A replacement must raise both `max_fee` and
  `max_priority_fee_per_gas` (10% by convention), and both are in the canonical signature
  hash, so every bump costs a leaf. The verifier MUST reject any `q` outside
  `[K·nonce, K·nonce + K)`.
  - **Liveness:** if all `K` leaves for a nonce are spent on transactions that never land, the
    nonce never advances and the key cannot sign again. The account needs a recovery path (a
    second key tree, or a rotation authorised by a recovery key, as in
    [frame/ROTATION.md](../frame/ROTATION.md)), or `K` must be sized so that this cannot happen
    in practice.
  - **Capacity:** a tree of height `h` supports `2^h / K` transactions over its life, for
    example 256 at `h = 10`, `K = 4`.
- The alternative is to sign a digest that excludes the fee fields and includes a signed
  cap, checked against `max_fee` (`TXPARAM(0x04)`). The payer is never charged more than
  `max_fee`, so fee bumps then need no re-signature. The EIP's Security Considerations
  require such a digest to commit to every subsequent `SENDER` frame, because execution
  approval authorises them all. Computing that digest in the EVM adds validation gas.
  The nonce binding is implemented in the measurement account `frame/yul/PqaaFrameAccount.yul`
  (`K = 4`), and both EELS and Nethermind reject out-of-range `q`. A fee-agnostic digest
  account is implemented and measured as well: `frame/yul/PqaaFrameAccountB.yul`, specified in
  `frame/STRATEGY_B.md`. It costs about 1.3k more validation gas for two frames. Neither
  account is in the v0.1 contracts, because EIP-8141 is not on mainnet.
- `SSTORE` in `VERIFY` will not be relaxed: the authors require that removing every `VERIFY`
  frame leaves execution unchanged, so builders can aggregate large PQ signatures
  (Magicians, derek, post #152). Nonce binding is the design, not a workaround.
- **Public mempool: `W ≤ 4` fits under a 300,000 cap.** `MAX_VERIFY_GAS` caps the
  validation prefix's `limits.execution` plus signature validation. The EIP text at
  `dc5d5fa6` sets it to `100,000`. EIPs PR #12644 raises it to `300,000`. That PR is open,
  with approvals from client teams. Nethermind's pool budget defaults to 300k, its own choice:
  Nethermind PR #15762, which would have set it to 100k, was closed unmerged on 2026-11-10, and
  its description says geth, Reth and Ethrex refuse prefixes above 100k. A PQAA frame
  account was run on EELS and Nethermind ([frame/README.md](../frame/README.md)), with
  identical results on both. Its `VERIFY` frame, including the account's own work, cost:

  | Config | Signature | `VERIFY` gas, spec §3.3 `C`: mean (range) | Under 100k | Under 300k | Transaction gas |
  |---|---|---|---|---|---|
  | H10/W1 | 8,848 B | 101.9k (97.3–105.8k) | sometimes | yes | 585k (calldata floor) |
  | H10/W2 | 4,624 B | 92.9k (86.8–96.4k) | usually | yes | 315k (calldata floor) |
  | H10/W4 | 2,512 B | 160.1k (150.0–174.1k) | no | yes | 184–236k |
  | H5/W8 | 1,296 B | over 1M | no | no | n/a |

  H5 rows are within 2.5k of H10. Cost is about 267 gas per chain hash. The library
  benchmark (`bench/verify-matrix.csv`, 287 per hash, called from Solidity) is slightly
  higher. Under 100k, W2 fits but the rare signature that needs many hashes does not, so it
  depends on luck or grinding the randomiser. Grinding is not allowed by spec §3.3 and would
  need a security review. W4 needs the 300k cap. W8 fits neither. Under the 100k text, a W4
  PQAA frame transaction can be sent only privately, to a builder.
- **Calldata decides the price, not verification.** The EIP-7976 floor charges 64 gas per
  signature byte, because canonical-hash signature bytes are priced as non-zero. It binds
  at W1 and W2. So with the 300k cap, H10/W4 is the cheaper transaction, even though its
  verification costs more. EIPs PR #12617 would leave calldata out of `MAX_VERIFY_GAS`.
- One pending frame transaction per sender in the public mempool. An agent's frame
  transactions are serialised (relevant to throughput, not to safety).
- Our verifier calls the SHA-256 precompile as `staticcall(gas(), 0x02, …)`. The mempool
  bans `GAS` in validation except immediately before a `*CALL`, so this form is allowed.
- Reviewed against EIP-8141 at `dc5d5fa6` (2026-11-01) and EIPs PR #12644 (open, 2026-12-04).

**Since `dc5d5fa6` (update, 2026-12-08).** EIP-8141 master is now `d44d2fd4`. The analysis above
and the EIP-8141 column of the matrix (§2) stay at `dc5d5fa6`, where the measurements were made.
Three merges followed:
- `7188434f` (#12714, 2026-12-05): **proof frames replace the signature list.** A `PROOF`
  frame asserts a claim `(verifier, key, msg)`, and other frames test it with `HASCLAIM`. No
  frame can read a proof, and `SIGDATACOPY` is gone. An `ARBITRARY` scheme becomes a contract
  verifier, run in a pure context.
  - A protocol verifier for **leanSPHINCS**, a stateless hash-based scheme, is added. So a PQ
    scheme is now enshrined.
  - A proof is still priced by its length at the EIP-7976 floor.
  - A contract verifier cannot read the nonce. The `q ∈ [K·nonce, K·nonce + K)` check therefore
    moves to the account's `VERIFY` code, which can only test claims.
  - The frame accounts in `frame/` do not run on this revision as written.
- `6eb8de50` (#12848, 2026-12-07): removes `PROOF_COMMIT_FLAG`. The signature hash again
  commits to each proof's length only.
- `d44d2fd4` (#12852, 2026-12-07): reserves an empty `nonce_keys` list for EIP-8250 keyed
  nonces. Once a fork allows non-empty `nonce_keys`, transactions with different key sets can
  share one `TXPARAM(0x01)` value. Two things break:
  - the nonce binding above, which then admits a leaf in more than one transaction;
  - a fee-agnostic digest that binds the nonce but not `nonce_keys`, which can be replayed
    under another key set.

  Under EIP-8250 the account must refuse non-empty `nonce_keys` (`TXPARAM(0x0D) == 0`), or
  bind its range and digest to the key set. `TXPARAM(0x0D)` is defined by EIP-8250 only; on
  EIP-8141 alone it halts, and the empty list is enforced by the protocol ([stateful-signer-security.md](stateful-signer-security.md) §2.1,
  [threat-model.md](threat-model.md) T16).

Since then, to `8f987970` (2026-12-09): `1f9cc159` (#12826) specifies leanSPHINCS by its leanVM
crate, with the same key, signature size and gas. #12867 (verifier-defined claims, claim/witness
split) was merged and reverted pending review, and is open again as #12882.

Since then, to `4ac9c0fd` (2026-12-10):
- `3e077bf4` lets a codeless account set a delegate from a `SENDER` frame (EIP-7851). PQAA
  accounts have code, so this does not affect them.
- `4ac9c0fd` changes the calldata floor to
  `FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE × content_bytes`. `FLOOR_GAS_PER_BYTE` is 64,
  and `content_bytes` is the RLP length of every frame. Before, the floor priced only frame
  `data`, plus `FRAME_TX_PER_FRAME_COST` and `TX_VALUE_COST`, which now apply on the standard
  side only. The proof bytes still dominate a leanSPHINCS transaction, so our estimate moved
  from about 0.51 to about 0.52 Mgas [ARITH] (superseded below).

Since then, to `2a8d5a46` (2026-12-11, the latest as of 2026-12-13): leanSPHINCS follows
ethereum/lean-sphincs (`e03316df`). The claim key is `keccak256(pk)`, the proof is `pk` (36 bytes)
‖ signature (5,646 bytes), the verifier costs 21,200 gas, and a key is specified for 340,000
signatures (standard profile) or 32,610,000 (automated profile). Measured on EELS PR #4175 (open)
with the `4ac9c0fd` floor, a leanSPHINCS transaction costs 385,056 gas (ETH transfer) or 389,536
(68-byte call), set by the floor [TEST] ([feedback-brief.md](feedback-brief.md) §3,
`frame/results/eels-leansphincs-4175/`).

**Fork status.** The Hegotá meta EIP ([EIP-8081](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8081.md),
last changed 2026-10-20) lists EIP-8141 as *Scheduled for Inclusion*, with no activation
dates set. That decision came before the leanSPHINCS verifier was added (`7188434f`,
2026-12-05), so scheduling does not by itself commit Hegotá to that verifier. The consensus
layer's post-quantum EIPs (EIP-8450 and EIP-8530, both leanXMSS) are not listed for Hegotá.

**Update, 2026-12-19.** Master is `d2bd6d42`. The signature hash is a 40-byte SHAKE256 output (#12931,
#12954); claims carry a key and a message of 32 to 64 bytes; `TXPARAM` no longer returns the
signature hash (#12958); the intrinsic cost is 9,000 (#12966); and frame-data cost is stated to be
outside `MAX_VERIFY_GAS` (#12617). The leanSPHINCS claim key is the 36-byte public key itself. The
table is in [research-baseline.md](research-baseline.md) §7.

**Update, 2026-12-21.** Master is `9d3f9505`. leanSPHINCS now follows ethereum/lean-sphincs `27c690a` (#12932): a 40-byte public key, a message of exactly 40 bytes (the wide signature hash, unpadded), a 6,772-byte signature and 23,500 gas, against 36 bytes, 32 bytes, 5,646 bytes and 21,200 gas before. Per-key limits are now 130,687 signing requests
(standard profile) and 33,981,680 (automated profile). The leanSPHINCS figures above are those of
their dated revisions. Master also adds keyed accounts (#12975), limits public propagation to
self-paying senders (#12991) and caps fees at 2**128 (#12863). The table is in
[research-baseline.md](research-baseline.md) §7.

**Update, 2026-12-21 (later).** EIP-8141 is at `19ca3abf`. #13001 lifts the `SELFDESTRUCT` ban in frame
transactions (#12946) and leaves the self-deploy nonce replay to EIP-4758, which is only Considered for
Hegotá. No standard analysed here depends on the ban; the frame accounts are not exposed
([threat-model.md](threat-model.md) T16).

**Update, 2026-12-24.** [ACDC #194](https://ethereum-magicians.org/t/all-core-devs-consensus-acdc-194-december-22-2026/30736),
on 2026-12-22, made two fork decisions that matter here [SPEC]:
- EIP-4758 is scheduled for Hegotá, which would close that replay. EIP-8081 (`c4f09a4f`) still lists it as Considered.
- [EIP-8558](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8558.md) (PQ Orbit, Draft at
  `92808c50`) is scheduled as the headliner of Izar, the fork after Hegotá. It replaces the validators' BLS
  signatures with leanXMSS, without aggregation, so at most 6,144 core and 2,048 orbit validators attest per epoch
  and only the core's votes finalise. The numbers are not final, no activation date is set, and the EIP calls itself
  an interim design. It changes no account or transaction rule used here. It does change what finality rests on
  ([threat-model.md](threat-model.md), A-FFG).

  As of 2026-12-28, [`consensus-specs` `v1.7.3`](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3)
  sets the core to 7,168 and the orbit to 1,024, while the EIP on `master` still gives 6,144 and 2,048. The total stays
  at 8,192 attesters per epoch. Two consensus devnets are planned, and neither adds an account or transaction rule
  used here. [orb-devnet-1](https://notes.ethereum.org/@ethpandaops/orb-devnet-1) runs `v1.7.3` with Izar active from
  genesis for about a week, to collect networking data; it has no launch date and leaves out the fork transition and PQ
  registrations. izar-devnet-0 is to cover the pre-registrations and the full transition, and waits for a spec freeze.

EIP-8141 is at `ab15ef23`. #13028 lets the public mempool carry a transaction that deploys its own sender through the EIP-7997
factory, if the sender pays, so #12991's limit no longer covers deployment. Sponsors that are not the sender and contract verifiers
stay private [SPEC] ([research-baseline.md](research-baseline.md) §7).

EIP-8483 (post-quantum material registration for validators) is listed as Scheduled for Hegotá.

**Update, 2026-12-29.** Two things changed:
- [EIP-8560](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8560.md) (Last Call) pauses attester slashings on mainnet from 2027-01-07 06:27:35 UTC until Izar. It changes no
  account or transaction rule, but it weakens what finality rests on ([threat-model.md](threat-model.md), A-FFG) [SPEC].
- Notes from [ACDE #252](https://github.com/ethereum/pm/issues/2353) report four decisions. We have not checked them against a recording, and none is
  merged:
  - Hegotá is split. EIP-8483 moves to a small execution-layer fork that ships with Heze, then Izar follows, then Bogota with frame
    transactions ([ethereum-foundations.md](ethereum-foundations.md) §1).
  - The self-deploy nonce replay is closed by [#13016](https://github.com/ethereum/EIPs/pull/13016), which keeps `tx.sender` after
    `SELFDESTRUCT`, not by EIP-4758.
  - Frame transactions use SSZ tree hashes. This is EIPs #12845, still open.
  - The frame transaction specification is to freeze in about two weeks.

Unchanged at `d44d2fd4`, `8f987970`, `4ac9c0fd`, `2a8d5a46` and `d2bd6d42`:
- `MAX_VERIFY_GAS` is still `100,000`; #12644 is still open;
- one pending transaction per sender;
- nonce consumption at a payment `APPROVE`;
- no `SSTORE` in `VERIFY`.

Open: #12845, which moves the transaction to SSZ, with SHAKE256/320 tree hashes since head `28729d6a`
(`Commit_A` under it: [authority-properties.md](authority-properties.md) §8), and #12974 and #12882, which
both make the transaction hash independent of proof bytes.

### Other relevant drafts (as of 2026-12-01)
| EIP | Scope | Status | Relevance |
|---|---|---|---|
| EIP-7932 | Secondary signature-algorithm registry + `SIGRECOVER` precompile | Draft | Agility at the protocol level; complementary to PQAA's `alg` byte |
| EIP-8051 / EIP-8355 | ML-DSA verification precompiles (8355: ML-DSA-44/65/87) | Draft | Would make stateless ML-DSA viable on-chain; slot in as `ALG_ML_DSA_44` |
| EIP-8052 / EIP-7619 | Falcon-512 precompile(s) | Draft | Same, for Falcon |
| EIP-7885 | NTT precompile | Draft | Building block for lattice verifiers in EVM |
| EIP-8288 | In-mempool STARK aggregation of PQ signatures (frame mode) | Draft | Long-term cost reduction; orthogonal |
| ERC-7710 | Smart-contract delegation: `redeemDelegations` with an opaque permission context | Draft | Same *category* as PQAA grants. Authority encoding is implementation-defined, so PQAA could be exposed as a 7710 manager |
| ERC-7715 | Wallet RPC to request permissions | Draft | Natural home for an "approve this typed message" request to PQ accounts |
| ERC-7579 / ERC-6900 | Modular accounts (validators, executors) | Draft | PQAA's checks could be packaged as a validator module |
| Safe `signMessage` | Pre-approved message hashes; `isValidSignature` with an empty signature | De-facto standard | Precedent for PQAA's bind-then-verify |

No precompile for LMS, XMSS or SLH-DSA has been proposed. LMS needs none, because
`SHA256` (0x02) has been available since Frontier.

### Deployments outside Ethereum (as of 2026-12-10)
Algorand reports Falcon in production. This is a vendor blog post, not a specification, so
every figure below is **[REPORTED]**
([source](https://algorand.co/blog/how-algorand-uses-post-quantum-signatures), dated
2026-11-02, updated 2026-11-16):
- State proofs signed with Falcon since 2022.
- Falcon accounts built on LogicSignatures since November 2025.
- Native Falcon-1024 accounts on mainnet since August 2026 (v5.0.0). A signature is about
  1,280 B, against 64 B for Ed25519.
- Hybrid Ed25519 + Falcon accounts, so that a break in either scheme leaves the account
  protected. The post does not say whether they are live.
- "Cryptographic agility" (several signature schemes at once) in the Q3 2026 protocol release.
- Still Ed25519: consensus keys (Falcon-1024, Falcon-512 or a hybrid under evaluation) and the
  VRF (a post-quantum VRF paper is due in early 2027).

The post gives no verification cost, public-key size, signing mode or hash function. It also
gives no migration path for existing Ed25519 accounts. It is evidence that a major chain runs
Falcon accounts in production, which supports keeping `ALG_FALCON_512` as a reserved slot
([protocol-spec.md](protocol-spec.md)). It does not change the EVM cost picture, which still
depends on EIP-8052 / EIP-7619. Its hybrid accounts and concurrent schemes are close to PQAA's
`alg` byte, with one difference: PQAA's `keyId` commits to a single algorithm, while a hybrid
account requires two signatures.

## 2. Compatibility matrix

Legend: ✅ supported as-is, ⚠️ supported with a stated caveat, ❌ not supported.

| Requirement | ERC-8001 | ERC-8107 | ERC-1271 | ERC-4337 | EIP-8141 | PQAA account (this work) |
|---|---|---|---|---|---|---|
| Accept a PQ-controlled participant/controller | ✅ via 1271 | ✅ via 1271 (ECDSA tried first, F-3) | ✅ | ✅ | ✅ (`ARBITRARY`) | ✅ |
| Verify PQ signature on-chain | ❌ (delegates) | ❌ (delegates) | ⚠️ `view` only | ✅ in `validateUserOp` | ✅ in `VERIFY` | ✅ LMS (RFC 8554) |
| **Consume a one-time key atomically** | ❌ | ❌ | ❌ (`STATICCALL`) | ✅ (own storage, or 2-D nonce) | ⚠️ only via `tx.nonce` binding | ✅ bitmap, `nonce = q` |
| Bounded authority (scope/value/uses/time) for a delegate key | ❌ | ❌ | ❌ | ❌ (account-specific) | ❌ (account-specific) | ✅ Merkle scope + counters |
| Delegation with monotonic attenuation | ❌ | ⚠️ trust edges, not authority | ❌ | ❌ | ❌ | ✅ use-time intersection over chain |
| Revocation that also withdraws pending signatures | ⚠️ cancel intent only | ✅ edges/denial | ❌ | ❌ | ❌ | ✅ grant revoke / epoch |
| Algorithm agility without downgrade | ❌ | ❌ | ❌ | ❌ | ⚠️ scheme byte, 3 schemes | ✅ `keyId` commits to `alg` |
| Replay across accounts/chains | ✅ domain | ✅ domain | n/a | ✅ | ✅ | ✅ domain + bitmap |
| Relayer cannot burn authority | n/a | n/a | n/a | ⚠️ gas rules | ⚠️ | ✅ signed `callGas` |

The EIP-8141 column is at `dc5d5fa6`. At `d44d2fd4` (§1, "Since `dc5d5fa6`"):
- a PQ participant is accepted through a contract verifier in a proof frame, not `ARBITRARY`;
- agility comes from naming the verifier by address, with three protocol verifiers, one of
  them leanSPHINCS;
- the `tx.nonce` binding holds only while `nonce_keys` is empty, or refused by the account.

## 3. The genuine gap

1. **Identity, trust, coordination: no gap.** ERC-8001 and ERC-8107 work unchanged with a
   PQ-controlled ERC-1271 account. This is demonstrated by `contracts/test/Erc8001Integration.t.sol`,
   which runs three PQ agents through the unmodified reference implementation.
2. **Authentication: no standards gap, a cost gap.** RFC 8554 LMS verifies on today's EVM
   at about 164–175k gas (W4) or 93–102k (W2) using only the SHA-256 precompile. Stateless schemes
   (ML-DSA, Falcon) wait on precompiles that already have EIP drafts.
3. **Authorisation: this is the gap.** No standard defines how a **stateful** PQ key's
   single-use property survives the `view` boundary of ERC-1271. None defines how an agent
   key's authority is **scoped, bounded, attenuated on delegation, and revoked** in a way
   that also withdraws signatures it already produced. Every smart-account vendor would
   otherwise invent its own, and verifiers such as ERC-8001 and ERC-8107 could not reason
   about any of it.
4. **Execution: partial gap.** ERC-4337 can enforce single use natively (2-D nonce).
   EIP-8141 cannot enforce it during validation and needs the `tx.nonce`-binding convention
   above. Both are conventions, not new interfaces. Separately, in-EVM LMS verification
   at W4 exceeds the public-mempool `MAX_VERIFY_GAS` of 100,000 in the current EIP text. It
   fits under 300,000, the value proposed in EIPs PR #12644. Under EIP-8250 keyed nonces the
   binding also needs the account to refuse non-empty `nonce_keys` (§1, "Since `dc5d5fa6`").

Whether gap 3 warrants an ERC is argued in [erc-recommendation.md](erc-recommendation.md).
