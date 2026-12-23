# ERC-8001 Errata

**Filed:** [ethereum/ERCs#2258](https://github.com/ethereum/ERCs/pull/2258) (2026-12-01), with the
recommended options D1-A, D2-A, D3 (note) and D4 (leave as is). The PR's asset test adds 8
specification-derived tests. Against the previous contract, 7 of them fail, each on its erratum.
Editing the file also triggered current `eipw` rules on pre-existing lines. Those were fixed editorially
(straight quotes, `ERC-` prefixes, link references above Copyright, no links to Draft proposals).
All CI checks pass. The PR awaits 2 editor reviews. **D1 and D2 were revised on 2026-12-23**, see the end of §3.

Target: `ethereum/ERCs`, commit `d4ede02`. Covers `ERCS/erc-8001.md` (status **Final**, last changed
2025-12-16 in `110d5c24`) and `assets/erc-8001/` (last changed in `212d0167`).

EIP-1: *"A Final EIP … should only be updated to correct errata and add non-normative clarifications."*
So every fix below either (a) makes the **reference implementation** conform to the unchanged
normative text, or (b) is a **non-normative clarification**. Items needing a normative change are
flagged as author decisions (§3).

## 1. Evidence

Every deviation has a Foundry test that runs against the **unmodified** reference and currently
**passes because it asserts the deviation** (`contracts/test/Erc8001Deviations.t.sol`, 10 tests).
The corrected implementation (`contracts/errata/erc8001/`, diff in `AgentCoordination.diff`) has a
mirror suite asserting the spec's behaviour (`Erc8001ErrataConformance.t.sol`, 10 tests). The asset's
own original 4 tests still pass against the corrected implementation (`Erc8001ErrataOriginalSuite.t.sol`).

```
cd contracts && forge test --match-contract "Erc8001(Deviations|ErrataConformance|OriginalSuiteOnFixed)"
```

## 2. Errata in the reference implementation (spec unchanged)

| # | Spec text (normative) | Reference behaviour | Fix | Test |
|---|---|---|---|---|
| E1 | Domain "MUST use `{name: "ERC-8001", version: "1", chainId, verifyingContract}`" | `DOMAIN_NAME = "ERC-8001-Core"`. A wallet that builds the domain from the spec gets `Bad intent signature`. The asset's own tests missed it because they take the digest from `core.getTypedDataDigest()` | `"ERC-8001"`, plus a test that derives the domain from the spec | `test_E1_*` |
| E3 | `getCoordinationStatus` "MUST return … `Expired` if the intent has expired and was not executed or cancelled" | Returns the stored status, so an expired intent is reported as `Proposed` or `Ready` forever | Derive `Expired` when `block.timestamp >= expiry` (also in `getCoordinationDetails`) | `test_E3_*`, `test_E3b_*` |
| E4 | Expired means `expiry <= block.timestamp` (propose, execute, and the attestation's "MUST be > now at accept and execute") | `accept` and `execute` use `block.timestamp <= expiry`, so at `timestamp == expiry` an expired intent can still be accepted **and executed**. The same holds for an acceptance at exactly its expiry | Strict `<` in accept/execute; anyone may cancel at `>=` | `test_E4_*`, `E4b`, `E4c` |
| E5 | `cancelCoordination` on success: "status MUST be `Cancelled`" | Sets `Expired` when cancelled after expiry | Always `Cancelled` | `test_E5_*` |
| E7 | "compatible with EOA and contract wallets via ECDSA and ERC-1271" | Any address with code goes straight to ERC-1271, so an **EIP-7702-delegated EOA's** valid ECDSA signature is rejected unless its delegate implements ERC-1271 | Use ECDSA when `code.length == 0` **or** the code is a 7702 delegation indicator (`0xef0100‖addr`), then fall back to ERC-1271 for delegated EOAs. Accounts with real code stay ERC-1271-only, so no ECDSA path is added for contracts (unlike ERC-8107's ECDSA-first rule, which adds a 2^80 quantum address-preimage path) | `test_E7_*` |
| E8 | — | `assets/erc-8001/test/AgentCoordination.t.sol` imports `../src/…`, but the contracts live in `../contracts/`, so the asset test does not compile as published | Fix the import paths | build |
| E9 | — | Comment on `CoordinationState.status` lists `0=PROPOSED,…,4=EXPIRED`, but the enum starts at `None = 0` | Fix the comment | — |

Compatibility: E1 changes the domain separator. Any signature produced against `"ERC-8001-Core"`
deployments stays valid **only for those deployments**. Deployed contracts are immutable and
unaffected. The errata change the reference for future deployments.

## 3. Spec-level issues (author decision required)

### D1 (E2): who may call `acceptCoordination`
- Text: "MUST revert if … **the caller** is not listed as a participant".
- Reference: checks `attestation.participant`, so anyone may relay (`test_E2_*`).
- Evidence the text is the erratum: the Rationale says *"Separation of intent and acceptance allows
  off-chain collation and a single on-chain check"*, which implies relaying. The acceptance signature
  already authenticates the participant, so a caller check adds no security. Relaying is what lets
  gasless agents and post-quantum ERC-1271 accounts (bind-then-verify) take part cheaply.
- **Option A (recommended):** clarify the text to "the attestation's `participant` is not listed as a
  participant" and keep the reference as is.
- **Option B:** keep the text and add `require(msg.sender == attestation.participant)` to the reference.
  Relayers then break. PQ accounts must call `acceptCoordination` themselves through an `execute`
  (about 2× the gas).

### D2 (E6): status when every participant accepted but an acceptance has lapsed
The status function in `getCoordinationStatus` is not exhaustive. `Proposed` needs "not all accepted",
`Ready` needs "expiries have not elapsed", and `Expired` needs "the intent has expired". When all
participants accepted, the intent is live, and one acceptance has lapsed, no case applies. The
reference reports `Ready` while `executeCoordination` reverts (`test_E6_*`).
- **Option A (recommended, non-normative):** add a note that this state is reported as `Ready`, and
  that executors MUST check acceptance expiries (or `executeCoordination` will revert). This matches
  every deployment.
- **Option B (normative, likely not errata-eligible):** define it as `Expired`.

### D3: `payloadHash` encoding is not defined
`AgentIntent.payloadHash` is documented as `keccak256(CoordinationPayload)`. That is not an encoding,
so two implementations can disagree on it and reject each other's intents. The reference uses
`keccak256(abi.encode(version, coordinationType, coordinationData, conditionsHash, timestamp, metadata))`.
- **Recommended (non-normative):** state the reference encoding as the interoperable choice.

### D4: errors
The spec SHOULD-recommends `ERC8001_*` custom errors, and the reference uses revert strings. This is
not an erratum (SHOULD). Changing it would break existing `expectRevert` tests downstream.
**Recommended: leave as is.**

### Revision of D1 and D2 (2026-12-23, pushed to #2258 as `0b1b0541`)

- **D1:** ERC-8001 keeps its text, and the reference gains the caller check. Any participant may submit another's attestation, so this is milder
  than option B. Two reasons: #2258 then changes no rule of a Final ERC, and ERC-8448 builds on the caller rule. Relaying by outsiders, which PQAA
  uses, moves to an optional extension with one function: [erc-8001-relayed-acceptance.md](erc-8001-relayed-acceptance.md).
- **D2:** the reference reports `Expired`, not `Ready`, once every participant has accepted and an acceptance has lapsed. The intent can never execute,
  and ERC-8448 requires `Expired`. The note in the text stays non-normative. This matches ethereum/ERCs#2357, which
  #2258 now covers and which was closed the same day.
- **D5, proposer acceptance: no change.** Some coordinators (VoxelVerse, Autonomous Acres) record the proposer's acceptance in `proposeCoordination`, without
  a `CoordinationAccepted`. The reference does not. A note describing both was drafted and dropped: ERC-8448 says that proposing does not count as an
  acceptance, and a note could read as approval. Each profile states its own rule.

`contracts/errata/erc8001/` and its tests still show the options chosen on 2026-12-01.

## 4. Proposed PR (one PR, author-approved)

Title: `Update ERC-8001: Fix reference implementation errata`

Files:
1. `assets/erc-8001/contracts/AgentCoordination.sol`: E1, E3, E4, E5, E7, E9.
2. `assets/erc-8001/test/AgentCoordination.t.sol`: E8 import fix, plus spec-derived conformance
   tests (domain from spec text, expiry boundaries, `Expired` status, cancel status, EIP-7702 EOA).
3. `ERCS/erc-8001.md`: the D1 text erratum (if option A: one word-level correction that aligns a MUST
   with the Rationale and the reference), plus the non-normative notes D2-A and D3. The header stays
   `status: Final`. Editors may ask for D1 to be split into its own PR, because it touches normative text.

Because you are the listed author, your approval on the PR satisfies the bot's author-approval rule.
An editor still merges.
