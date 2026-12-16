# Private agent authority: mapping Chaum (1979) onto PQAA

Phase 2 of the Chaumian privacy track ([README](README.md)). Base `R0 = ac3a0f4`. Source reading:
[chaum-1979-analysis.md](chaum-1979-analysis.md).

The question for this phase: can an agent prove that it has valid authority and satisfies trust
requirements without unnecessarily revealing:

- its underlying identity;
- its principal;
- its delegation relationships;
- its communication patterns?

This phase states relationships and hypotheses only. Results are in
[privacy-threat-model.md](privacy-threat-model.md), the prototype and the models.

## 1. Two kinds of trust that must not be conflated

Every mapping below separates two kinds of trust:

- **Trust for soundness**: who must behave correctly for *authority* to be correct.
  - In PQAA today that is the key holders, the account code and Ethereum consensus.
  - No relayer or intermediary is trusted for soundness (`docs/threat-model.md` T4).
- **Trust for privacy**: who must behave correctly for *unlinkability* to hold.
  - In Chaum's cascade that is "at least one mix" (M79/9 p. 3).
  - In a roster it also includes the issuer, which must not add letters of its own and must not
    mark applicants by giving them distinguishable treatment.

**Design rule R-SEP** [PAPER]. No privacy component may be trusted for soundness. A compromised mix,
relayer or roster cache may reduce privacy, or delay liveness, but must not create, widen, revive or
replay authority. CP3 is this rule ([privacy-threat-model.md](privacy-threat-model.md) §4). PQAA's
existing rule that relayers hold no authority (`docs/quantum-dependencies.md` §4) is its special case.

## 2. What the public chain forces

These facts constrain every relationship below [INSP at `R0`]:

1. **Acting address.** ERC-8001 identifies each participant by `address` and stores the sorted
   `participants` list. A participant is therefore always visible on chain as *some* address. Privacy
   can only make that address a pseudonym; it cannot hide that the address participated.
2. **ERC-8107 paths are public.** `validateParticipantAddress(coordinator, type, participant, path)`
   takes the path in calldata. The path's terminal node must resolve to `participant`. Every edge
   exists as public storage written through a public `TrustSet` event. Whoever verifies a path
   publishes it.
3. **PQAA grants are public.** `GrantCreated(grantId, parent, keyId, scopeRoot)` links a delegate key
   to its grantor in the same account. A delegate is therefore always visibly *a delegate of that
   account*.
4. **Fees are public.** Someone pays gas, and the payer is public. A pseudonym funded from its
   principal's address is linked to it by the funding transfer. A pseudonym paid for by a shared
   relayer or EIP-8141 sponsor is linked to that sponsor.
5. **Timing is public.** Inclusion time, and the order of registration, first use and later uses,
   are visible.

## 3. The seven relationships

For each relationship the table gives:

- **Paper**: what M79/9 establishes.
- **Repo**: what PQAA establishes at `R0`.
- **New**: what would need a new construction.
- **Assumptions**: what that construction would need.
- **Experiment**: what can be evaluated experimentally in this track.

### 3.1 Digital pseudonyms: can an agent authenticate under an unlinkable pseudonym?

| | |
|---|---|
| Paper | A roster pseudonym is a public key that the issuer cannot trace to its applicant, given batch processing and one honest mix (p. 5). Its uses are linkable to each other, not to the applicant (p. 6) |
| Repo | Nothing hides the link between keys. A delegate key is linked to its account by `GrantCreated`. A separate PQAA account per pseudonym (its own master key) has no on-chain link to the principal's account, but has no authority either, because nothing grants it any [INSP spec §4–§6] |
| New | A way to give a pseudonym **authority** without a public edge to the principal. Options: (a) a Chaumian roster whose *issuer* vouches for the pseudonym (§4); (b) a zero-knowledge proof of a hidden credential (architecture C) |
| Assumptions | Issuer honesty for eligibility; one honest mix; unlinkable funding of the pseudonym's first transaction; the principal's network behaviour does not link the pseudonym (CP2) |
| Experiment | Done. The prototype builds a roster through a 3-mix cascade, and checks that the signed roster does not depend on the order of applications ([TEST] `roster_is_independent_of_application_order`). `tla/privacy/PrivacyCascade.tla` checks that every observation, the issuer's included, is unchanged when two principals' pseudonyms are swapped, given one honest mix ([MC] `PCU_Safe_*`, bounded and symbolic) |

**Control the mapping must keep.** Controlling a key is not trust. ERC-8107 must not treat a
pseudonym as trusted because it holds a key. It must treat it as trusted because a **trust path
validated under the gate's parameters** ends at it. In option (a) that path is `gatekeeper → … →
issuer → pseudonym`. It reveals the issuer and the pseudonym, and hides the principal only within
the issuer's roster batch.

### 3.2 Distributed trust: can validation avoid a single trusted privacy intermediary?

| | |
|---|---|
| Paper | A cascade is broken only if every mix is subverted (p. 2–3) |
| Repo | Validation is already performed by contracts that anyone can recompute; no intermediary is trusted for soundness. For privacy there is no intermediary at all, and no privacy |
| New | Independent operators for each mix; mix keys published and rotated per epoch, signed by the previous key (M79/9 countermeasure 2, p. 4–5); a public batch log so that dropping is detectable |
| Assumptions | At least one honest mix **per batch** and at least two honest items in that mix's batch (H4); mix operators are independent failure and collusion domains (the privacy analogue of A-INDEP) |
| Experiment | Corrupted-mix and collusion tests in the prototype; the self-composition models with every mix compromised (`tla/privacy/`, broken control) |

Verification itself needs no privacy intermediary: an on-chain verifier is distributed by
construction. The intermediaries that need distributing are the **mixes**, and in architecture B the
**issuer**. The issuer is a single party for eligibility (soundness). It can be split only by a
threshold issuance scheme, which the memo does not have and this track does not build.

### 3.3 Mix networks: can coordination metadata be hidden from observers?

| | |
|---|---|
| Paper | Who sends to whom, and when, is hidden at the transport level, subject to §6 of the analysis |
| Repo | No transport is specified. Relayers see every signed request (ADV-R) |
| New | A cascade that carries signed PQAA operations and ERC-8001 acceptances to relayers |
| Assumptions | One honest mix; fixed-size padding; batching; dummy traffic for low-volume periods |
| Experiment | Size, order and timing leakage tests in the prototype (padding, lexicographic output order, in-order forwarding as a broken control) |

**What this cannot hide** [PAPER from §2]: the content that lands on chain. A mixed submission of
`acceptCoordination(intentHash, {participant: P, …})` still records `P`, the time and the
coordination. Transport privacy hides only *which network endpoint* submitted, which is a weaker
property than CP1. It is worth having only if CP1 holds for `P` too. This is H1.

### 3.4 Return addresses: can agents receive responses without disclosing identity?

| | |
|---|---|
| Paper | One-use return addresses (5)–(8), with replay countermeasures (p. 4–5) |
| Repo | None. ERC-8001 carries no messages; payloads travel off chain by unspecified means. Responses that land on chain are events, readable by anyone |
| New | Off-chain replies to a pseudonymous agent through a one-use return address. Reading on-chain responses privately is a separate problem: an RPC provider learns which logs a client asks for |
| Assumptions | One honest mix; each return address used once; mixes keep a replay cache per key epoch |
| Experiment | The prototype implements (5)–(8) with AEAD layers and tests single use (a second use is refused) and wrong-key rejection |

### 3.5 One-time identifiers: how does pseudonym rotation interact with LMS one-time keys?

| | |
|---|---|
| Paper | Return addresses are single use. Pseudonyms are long-lived but per roster |
| Repo | LMS leaves are single use (P1, P2, AP2), but a tree is a **linkable** identity. Every RFC 8554 signature carries `I` (16 bytes) and `q` (spec §3.2). Grants and `keyId` name the tree |
| New | A pseudonym scheme in which each pseudonym is a separate key |
| Assumptions | AP2 holds for every pseudonym key; A-ONESTORE per pseudonym; AP4 (a pseudonym key is a purpose of its own) |
| Experiment | Rust tests H3: two signatures from one tree carry the same `I`, and `q` reveals the count of earlier uses; two fresh trees share nothing in their encodings |

**Findings** [INSP, TEST in Phase 4]:

- **LMS gives no anonymity.** A pseudonym that is an LMS tree links all of its uses by `I` and the
  root. Its `q` publishes how many signatures it has made, which is an activity measure. Making each
  use unlinkable needs **one tree per use**. At `LMS_SHA256_M32_H5` that is 32 leaves generated and
  31 wasted per pseudonym. A bare LM-OTS key cannot be registered instead: the PQAA account accepts
  only HSS public keys with `L = 1` (spec §3.2), not LM-OTS keys.
- **Statefulness transfers.** Each pseudonym tree is a stateful key with the whole AP1/AP2 burden:
  - durable binding;
  - a witness;
  - no clones.

  Crash recovery that reuses a leaf both enables forgery and links the two signatures. **Rotation
  means retirement**: a rotated-away pseudonym tree must never sign again, or the new and old
  pseudonyms are linked by the old one's later use.
- **Exhaustion is a privacy event.** A pseudonym that runs out of leaves must be replaced. The
  replacement's first appearance, close in time to the old one's last use, is a linking signal.
  Fixed-size, pre-registered pseudonym batches avoid ad hoc replacement.
- **Stateless alternatives move the problem, not remove it.** An SLH-DSA or ML-DSA pseudonym key
  (stateless) avoids the AP1 burden. It is still linkable across uses, and its signatures are larger
  (FIPS 205: 7,856 bytes for 128s, as recorded in `docs/research-baseline.md` §7). Per-use
  unlinkability needs one key per use whatever the scheme. Only a zero-knowledge proof of membership
  avoids revealing *which* key acts.

### 3.6 Verifiable anonymous participation: can eligible agents prove participation without identity?

| | |
|---|---|
| Paper | Elections over a roster: anyone checks eligibility and no double voting (p. 5–6) |
| Repo | ERC-8001 lets anyone see that each participant accepted (`accepted[participant]`, one acceptance per participant per intent). ERC-8107 gates check eligibility by a public path |
| New | ERC-8001 participants that are roster pseudonyms, gated by an ERC-8107 path `gatekeeper → … → issuer → pseudonym` |
| Assumptions | The proposer knows the participants' pseudonym addresses before proposing (ERC-8001 fixes `participants` at proposal); a fresh pseudonym per coordination, otherwise co-participation links pseudonyms over time |
| Experiment | The TLA+ authority model checks that eligible and ineligible participants stay distinguishable to the verifier, with a broken control in which a self-created pseudonym is accepted |

**Structural limit** [PAPER]:

- ERC-8001 publishes the **co-participation graph**: which addresses take part in each coordination
  together.
- With long-lived pseudonyms this graph supports intersection attacks across coordinations. With
  one-time pseudonyms it does not link coordinations, but each coordination then needs a fresh trust
  edge per participant (one ERC-8107 `setTrust` per pseudonym, by the issuer), whose timing is public.
- Neither choice changes ERC-8001. Both are leakage the threat model must state.

### 3.7 Signed receipts: can accountability exist without breaking anonymity?

| | |
|---|---|
| Paper | Mix receipts prove a *mix* dropped an item; exhibiting them reveals that item's link (p. 3) |
| Repo | Accountability is total: every operation is attributable to a `keyId` and `grantId` in public logs |
| New | Accountability for a **pseudonymous agent's** misbehaviour |
| Assumptions | Depend on the option chosen; see below |
| Experiment | The prototype implements mix receipts and tests that a dropped item can be proven and a forged receipt is refused |

**Three possible meanings of CP6, and what each costs** [PAPER]:

1. **Pseudonym-level accountability.** Misbehaviour is attributed to the pseudonym: its signed
   messages are the evidence, and the sanction is to exclude the pseudonym.
   - It costs nothing in anonymity.
   - It deters nothing if the principal can re-register under a fresh pseudonym in the next roster.
     The issuer cannot recognise them without linking.
2. **Bonded pseudonyms.** Each pseudonym posts stake that can be slashed on public evidence. The
   evidence names only the pseudonym.
   - Accountability is economic, not identifying.
   - It needs unlinkable funding of the bond, the same problem as fees (§2.4).
3. **Escrowed identity.** The issuer, or a threshold of trustees, keeps a sealed mapping from
   pseudonym to principal, opened only on stated evidence.
   - This is conditional deanonymisation.
   - Under it, CP1 holds only against parties outside the trustee threshold.
   - The memo has no such mechanism. Building one is a new construction and is out of scope.

None of these is "universal identification". The threat model fixes CP6 as option 1 for the
prototype, and records options 2 and 3 as open.

## 4. ERC-8107: can a trust path be verified privately?

**What must stay public for soundness** [PAPER]:

| Item | Why it must be public, or at least publicly committed |
|---|---|
| The gate's parameters (`gatekeeperNode`, `maxPathLength`, `minEdgeTrust`, `scope`, `enforceExpiry`, `requiredAnchors`) | They define what "trusted" means. A verifier that checks against hidden parameters checks nothing anyone else can confirm |
| A commitment to the trust state the path is checked against (the registry storage, or a root over it) | Soundness is relative to a state. A proof against a stale state can use a revoked edge |
| The freshness of that state | **Revocation and liveness.** ERC-8107 edges can be revoked (`TrustRevoked`), denied (`DenialSet`) and expire. A private proof must be checked against a state recent enough that revocation latency is bounded. That bound becomes part of CP4 |
| A per-use replay tag (a nullifier, or the pseudonym itself) | Replay (CP5). Without it, one valid proof authorises unbounded uses |
| The acting address | ERC-8001 requires it (§2.1) |

**What can be hidden, and the cost** [PAPER]:

- **The principal behind a pseudonym, with no new cryptography: architecture B.** The issuer node
  attests to every pseudonym in a roster batch. The public path ends `… → issuer → pseudonym`. The
  principal is hidden within the batch of pseudonyms that the issuer attested in the same window.
  - Cost: the issuer holds an ENS name and signs one `setTrust` per pseudonym (or a `setTrustBatch`).
  - Revocation of a principal is possible only by epoch (H2).
- **The path itself, the intermediaries, or which roster entry acts: architecture C.** A
  zero-knowledge proof over the ERC-8107 storage would prove that some path satisfying the gate
  exists to a hidden node, bound to the acting address. That needs:
  - a proof system that is post-quantum (hash-based) to meet CP7;
  - a proof of Ethereum storage contents, or a separately maintained commitment to the trust graph;
  - an on-chain verifier whose gas cost is **not measured** in this repository.

  ERC-8107's `validateParticipantAddress` cannot accept such a proof: its interface takes a
  `TrustPath`. Architecture C therefore sits **beside** ERC-8107 as a different gate, not inside it
  [INSP of the vendored interface].

**A pseudonym is not trusted because it controls a key** [PAPER, MC in Phase 5].

- In architecture B the pseudonym's address is accepted only through a path, and the path's last
  edge is the issuer's attestation.
- A pseudonym the agent creates by itself has no such edge, and the gate refuses it. This is the
  property CP3 states, and `tla/privacy/` checks it with a broken control that skips the roster check.

## 5. Interim conclusions

1. Chaum's constructions supply a **transport** layer (cascades, return addresses) and an
   **eligibility** layer (rosters). They supply no **authority** layer. Authority stays where PQAA
   puts it: in explicit, public grants, or in a new construction.
2. On Ethereum the acting address is always public (§2). The strongest property available without
   new cryptography is therefore **pseudonymity within a roster batch**, not anonymity. Revocation is
   then possible only per epoch.
3. LMS is a poor pseudonym mechanism: it is linkable, stateful and exhaustible. It is acceptable only
   as one tree per pseudonym, with each pseudonym's uses linkable to each other.
4. Privacy-preserving *authority proofs* (C) need zero-knowledge machinery whose post-quantum
   security and EVM cost this repository has not established.
