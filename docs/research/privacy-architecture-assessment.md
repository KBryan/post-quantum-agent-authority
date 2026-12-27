# Privacy architecture assessment: ERC-8001 and ERC-8107 compatibility

Phase 6 of the Chaumian privacy track ([README](README.md)). Base `R0 = ac3a0f4`. Evidence head
`H = M = 5f7e3c0` (raw output in `results/2026-12-15-5f7e3c0/chaum-privacy/`).

Every statement about ERC-8001 and ERC-8107 is from the vendored contracts at ethereum/ERCs
`d4ede02` [INSP]. No normative text of either standard is changed or proposed.

## 1. What the standards reveal today

| Record | What it reveals | Source |
|---|---|---|
| ERC-8001 `AgentIntent` (proposal calldata) | Proposer (`agentId`), `participants` (sorted addresses), `coordinationType`, `coordinationValue`, `expiry`, `nonce`, `payloadHash` | `IAgentCoordination.sol` |
| ERC-8001 storage and events | `participants` and `acceptedBy` via `getCoordinationStatus`. `CoordinationProposed` (proposer, type, count, value). `CoordinationAccepted` (participant, counts). `CoordinationExecuted` (executor, result) | same |
| Intent hash | It commits to the participants (`keccak256(abi.encodePacked(participants))` in the reference implementation), so equal intent hashes imply equal participant sets | `contracts/external/erc8001/contracts/AgentCoordination.sol` line 197 |
| Per-agent nonce | `getAgentNonce(agent)` counts each agent's proposals: an activity measure | `IAgentCoordination.sol` |
| ERC-8107 edges | Every `TrustSet`, `TrustRevoked` and `DenialSet` is an event keyed by trustor and trustee ENS namehash, with level, scope, expiry and nonce. The whole trust graph is public | `ITrustRegistry.sol` |
| ERC-8107 gates | `IdentityGateSet` publishes the coordinator, type, gatekeeper and all `ValidationParams` | same |
| ERC-8107 path checks | `validateParticipantAddress(…, path)` takes the full path in calldata, and its terminal node must resolve to the participant | same |
| PQAA account | `Authorised(keyId, nonce, grantId, opType)`, `GrantCreated(grantId, parent, keyId, scopeRoot)`, `TypedApproval(digest, grantId, expiry)`, and the rest (README §Phase 0) | `PQAuthorityAccount.sol` |

**Do participants and intent hashes leak relationships?** Yes [INSP]:

- Co-participation is public.
- An intent hash ties a payload to the participant set.
- Acceptance order and timing are public.

**Do ERC-8107 paths reveal identity and trust graphs?** Yes [INSP]. Each verified path is published,
and every edge in it was published by its trustor.

## 2. Architectures

### A. Private transport, public authority

**Design.** Coordination messages, ERC-8001 acceptances and signed PQAA operations reach relayers
through a mix cascade (the prototype's `cascade`). On-chain authority verification is unchanged.

| Criterion | Assessment |
|---|---|
| Feasibility | Feasible. It sits entirely off chain. The prototype shows the transformations [TEST] |
| Privacy gained | Hides which **network endpoint** submitted which message, from relayers and network observers, given an honest mix and PA-BATCH ([MC] `PCU_Safe_*`). It hides nothing that lands on chain |
| Privacy leakage | Everything in §1. If the acting address identifies the principal, A protects nothing of substance (H1, `privacy-threat-model.md` §6.1) |
| Security assumptions | PA-HONEST-MIX, PA-BATCH, PA-SIZE, PA-PQ; mixes refuse replays and count distinct accepted items toward their threshold ([MC] `PCU_Bug_NMinusOne` trace) |
| Authority soundness | Unaffected. Mixes hold no authority, and R-SEP holds by construction ([MC] `PA_Safe`, `PA_Bug_MixAlters`; [TEST] `mix_cannot_alter_signed_action`) |
| Quantum dependencies | Layer KEMs must be PQ at sending time (harvest now, deanonymise later). The prototype uses ML-KEM-768 only. The relayer's own transaction signature is ECDSA, which affects liveness only |
| Gas cost | None added on chain [INSP] |
| Engineering complexity | Moderate: mix operation, key rotation, replay caches, dummy traffic. Latency equals the batch interval multiplied by the number of mixes |
| Compatibility | Full. No contract changes |

### B. Pseudonymous authority (Chaumian roster plus existing standards)

**Design** [PAPER]:

1. Each pseudonym is a **separate PQAA account** with its own LMS master key: one tree per
   pseudonym (`private-agent-authority.md` §3.5). It also has an ENS name controlled by that
   account.
2. Pseudonyms are registered through a roster (the prototype's `roster`). An **issuer** decides
   eligibility on applications and mails the accepted letters as one batch.
3. For each roster epoch, the issuer's ENS node attests every roster pseudonym with ERC-8107
   `setTrustBatch`. Each attestation has `expiry` set to the end of the epoch.
4. Coordinators set gates with `requiredAnchors` including the issuer and `enforceExpiry = true`.
   A participant's path is `gatekeeper → … → issuer → pseudonym`.

**Mapping CP4 onto existing fields.** ERC-8107 attestations already carry `expiry`, and gates already
have `enforceExpiry`. Epoch-scoped revocation is therefore expressible **without any interface
change**:

- the issuer does not re-attest a revoked principal's next pseudonym;
- the current one expires at the epoch's end.

An immediate `revokeTrust` on one pseudonym is targeted revocation, and it links the principal to
that pseudonym whenever the revocation is attributable (`privacy-threat-model.md` §6.2;
[MC] `PCU_Bug_TargetedRevoke`).

| Criterion | Assessment |
|---|---|
| Feasibility | Feasible without changing ERC-8001, ERC-8107 or the PQAA account. Every step uses existing functions [INSP]. Not built or run on a chain here |
| Privacy gained | Pseudonymity **within an issuer's roster batch**. Observers, counterparties and the issuer cannot link a pseudonym to its principal beyond `L₁`, given PA-HONEST-MIX, PA-BATCH, PA-ISSUER, PA-FEE and PA-NOLEAK-NET ([MC] `PCU_Safe_*` for registration in the symbolic model) |
| Privacy leakage | The issuer and epoch, so membership of the issuer's population. The roster size. Each pseudonym's actions, their times and co-participation. The fee payer. The ENS registration transaction of each pseudonym name. Any targeted revocation |
| Security assumptions | PA-ISSUER, PA-ELIG (policy, not cryptography), PA-FEE (**unsolved here**), A-REORG and A-FFG for attestations, plus every AP1/AP2 assumption per pseudonym key (A-MONO, A-ONESTORE, A-PRF, A-NOFAULT) |
| Authority soundness | Authority comes only from an explicit, public path ending in the issuer's attestation. A self-made or self-rotated key has none ([MC] `PA_Safe`; controls `PA_Bug_NoRosterCheck`, `PA_Bug_SelfRotate`; [TEST] `unregistered_pseudonym_is_refused`). P2–P6 hold per pseudonym account, unchanged |
| Revocation | One-epoch latency (CP4 as specified; [MC] `PA_Can_RevokedWithinEpoch` reaches it, `PA_Safe` holds `RevokedExcluded`). Immediate revocation costs a full re-registration of every non-revoked principal |
| Quantum dependencies | The issuer's ENS name and each pseudonym's ENS name must be controlled by PQ accounts (`docs/quantum-dependencies.md` §1). ENS DAO governance stays a systemic ECDSA dependency. LMS per pseudonym is hash-based. Mix layers need PQ KEMs |
| Gas cost | **Not measured.** Per pseudonym per epoch: one account deployment, one ENS registration, and one share of the issuer's `setTrustBatch`. Per action: the existing account's cost. The repository's measured reference is `execute` at H10/W4, 259,282 tx gas on a mainnet fork under Amsterdam rules, 357,202 for the first signature in each 256 leaves [TEST `bench/fork-receipts-amsterdam.csv`], of which LMS verification averages 166,659 [TEST `bench/verify-matrix.csv`] |
| Engineering complexity | High operationally: one stateful LMS key store per pseudonym, with a witness each (AP1), retired at every epoch; an issuer service; mixes. Key exhaustion and replacement are themselves timing signals |
| Compatibility | No normative change to ERC-8001, ERC-8107 or PQAA. ERC-8001 still records each pseudonym as a participant |

### C. Privacy-preserving authority proofs

**Design.** An agent proves in zero knowledge, to an on-chain verifier, that it holds a credential
that:

- satisfies a gate (a hidden roster entry or a hidden trust path);
- has not been revoked as of a recent state;
- is bound to a one-time nullifier.

The verifier is an ERC-1271 account using PQAA's bind-then-verify pattern: a mutating call checks
the proof and records an approval, and the view `isValidSignature` reports it.

| Criterion | Assessment |
|---|---|
| Feasibility | **Not established.** It needs a post-quantum (hash-based) proof system with an EVM verifier; a proof over ERC-8107 storage, or a separately maintained commitment to the trust graph; and a revocation accumulator. None exists in this repository, and none was evaluated |
| Privacy gained | Could hide which roster entry or path acts, and make uses unlinkable, with immediate revocation through non-revocation proofs. The acting address is still public (§2.1 of the mapping). Per-use unlinkability then needs a shared group account, or a fresh account per use |
| Privacy leakage | The gate and policy, the state root used, the nullifier, the timing and the acting address. A shared group account accepts once per intent in ERC-8001 (`accepted[participant]`), so the group acts as **one** participant |
| Security assumptions | Soundness of the proof system (and its setup, if any). Freshness of the proven state, whose window bounds revocation latency. Correct circuits. These are new trusted computing base the repository has never assessed |
| Authority soundness | Rests on the proof system's soundness instead of a public signature check. That is a weaker evidence position than PQAA's today |
| Quantum dependencies | Pairing-based proofs (for example Groth16) are not post-quantum. Hash-based proofs avoid that but have not been measured here |
| Gas cost | **Not measured**, and no figure is claimed |
| Engineering complexity | Very high: circuits, proving infrastructure, a state-proof or commitment pipeline, revocation accumulators, audits |
| Compatibility | `validateParticipantAddress` takes a `TrustPath`, so C cannot pass through ERC-8107's interface. It would be a separate gate beside ERC-8107. ERC-8001 works unchanged through ERC-1271 |

## 3. Can verification be separated from private transport?

**Yes, and it must be** [PAPER, MC]:

- The prototype's `AuthorityVerifier` reads only an issuer-signed roster and a signed action, never a
  mix artefact.
- `PrivateAuthority.tla` lets the adversary control every mix and deliver anything, and `PA_Safe`
  still holds.
- Transport privacy can therefore be added or removed without touching authority, which is
  design rule R-SEP.

## 4. How post-quantum signatures affect the design

- **LMS does not help privacy, and adds burden** [TEST `lms_tree_links_uses`,
  `lms_leaf_index_leaks_use_count`]:
  - a tree links its uses through `I`;
  - `q` counts them;
  - every pseudonym is another stateful key needing AP1/AP2 machinery.
- **Size.** The prototype's H5/W4 LMS signature is 2,348 bytes (4 + 2,180 + 4 + 5 × 32 [INSP]), and the padded payload is 2,560 bytes.
  Each ML-KEM-768 layer adds 1,104 bytes. A 3-mix item is 5,906 bytes (2,594 + 3 × 1,104; `item_len(0, 3)`
  [INSP of `cascade.rs`]). Larger signatures (SLH-DSA) raise every item's fixed size.
- **Statelessness would remove the per-pseudonym key-store burden**, but not linkability (§3.5 of the
  mapping).

## 5. Recommendation

The smallest defensible research direction, in order of preference:

1. **No implementation now.** Nothing here justifies production code, contract changes, or an ERC or
   EIP proposal. The research question has a partial answer (§6), and its main blocker, an
   unlinkable fee path (PA-FEE), is outside Chaum's constructions.
2. **If the owner wants to continue: a bounded measurement-and-specification study of
   architecture B**, still with no standards change:
   - (a) Measure on a local chain: pseudonym-account deployment, issuer `setTrustBatch` for k
     pseudonyms, and `validateParticipantAddress` with a path ending `issuer → pseudonym`.
   - (b) Analyse PA-FEE precisely, for example EIP-8141 sponsors and what a sponsor sees.
   - (c) Add a third principal and a second epoch to `PrivacyCascade.tla`, to check epoch-revocation
     observations.
3. **Do not pursue architecture C** until a post-quantum proof system with a measured EVM verifier
   exists, and the owner accepts the new trusted computing base.

Architecture A alone is not recommended as a deliverable: by H1 it protects nothing that lands on
chain.
