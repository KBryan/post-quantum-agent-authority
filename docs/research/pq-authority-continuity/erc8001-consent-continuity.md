# Phase 5: ERC-8001 consent and coordination continuity

Standard: ERC-8001 (Final, `110d5c24`). Implementations: the **vendored reference** (byte-identical to ERCs
`5b768841`) and the **errata** of ERCs#2258 (open). No authority epochs, revalidation or new signed fields were
added to either; the one experimental policy (epoch-bound consent) exists only in the formal model.

Participants: **A** an EOA that migrates (and later rotates and recovers), **B** a post-quantum account
(migrated in setup), **C** an ERC-1271 smart account (`OwnerWallet` with one secp256k1 owner), **V** a plain EOA,
**P7** an EIP-7702 EOA delegated to a contract without ERC-1271, **PM** an EIP-7702 EOA delegated to the PQ wallet
but not set up (migration pending), **E** a zero-ETH PQ account.

Post-quantum consent is given as a claim: a relayer's frame transaction carries a PROOF frame of the participant's
key over the EIP-712 digest, and the participant's wallet answers ERC-8001's ERC-1271 call with `HASCLAIM`. The
reference's code-length rule therefore routes PQ accounts to ERC-1271 without any change to ERC-8001 [MEAS].

## Experiments

| ID | Setup | Observed | Required by ERC-8001? | Evidence |
|---|---|---|---|---|
| 8001-A | `A` migrates, then proposes, accepts and executes by claim | All succeed; status `Executed` | Yes: signature validates under the domain via ERC-1271 | [MEAS] workflow case `migration_before_proposal`; lifecycle stage B |
| 8001-B | `A` proposes with ECDSA, migrates before all acceptances | Intent stays `Proposed`; `A` accepts by claim; executes | Yes; nothing in ERC-8001 ties an intent to the proposer's key | [MEAS] `migration_after_proposal`, `_partial_acceptance` |
| 8001-B (nonces) | Proposer nonce across migration | Nonce 1 cannot be reused after migration; nonce 2 by claim succeeds; `getAgentNonce(A) = 2` | Yes (strictly increasing per agent) | [MEAS] `test_erc8001_proposer_continuity` |
| 8001-C | `A` accepts with ECDSA, then migrates before execution | **Recorded acceptance stays effective**: X1 executes | Yes: execute checks status, expiries and payload only | [MEAS] stage B, `migration_after_all_acceptances` |
| 8001-C (unsubmitted) | `A` signs an acceptance with ECDSA before migration, submits after | Refused | Follows from "signature does not validate" at submission time | [MEAS] stage B |
| 8001-D | `A` rotates while X2, X3 are outstanding | Recorded acceptance by the old key remains; an acceptance proved with the rotated-out key is refused; the new key's acceptance succeeds | Recorded: yes. Unsubmitted: decided by the wallet's ERC-1271 (current key only) | [MEAS] stage C |
| 8001-D (expiry) | Intent Y3 with expiry 5,000 | At timestamp 6,000 an acceptance is refused and anyone cancels; vendored reference then reports `Expired` (5), not `Cancelled` | Spec: "status MUST be `Cancelled`" on success | [MEAS]; known erratum E5 (`docs/erc-8001-errata.md`, ERCs#2258) |
| 8001-D (cancellation) | Who may cancel after migration | A stranger cannot cancel before expiry; `A` cancels through a PQ transaction (`msg.sender = A`) | Yes | [MEAS] |
| 8001-E | Recovery while X3 is outstanding | `A`'s acceptance given before recovery stays; X3 executes | Recorded: yes | [MEAS] stage D |
| 8001-E (theft) | Thief holds `E`'s operational key, accepts intent Y; owner recovers | **The thief's acceptance survives recovery; after B accepts, Y executes on consent the thief gave** | Yes: ERC-8001 has no retraction, and only the proposer (`B`) may cancel before expiry | [MEAS] `test_sponsored_zero_eth_recovery` |
| 8001-F | V (EOA), B (recovered PQ), C (ERC-1271), P7, PM in one intent | **Errata**: all accept, `Ready`, executes. **Vendored**: P7 and PM refused (ECDSA not tried for code), intent stays `Proposed` | Spec says "compatible with EOA and contract wallets via ECDSA and ERC-1271" without fixing the order | [MEAS] `test_mixed_authorisation` |
| 8001-G | Validity at submission vs at execution | See §2 | — | [MEAS], [SPEC], [MODEL] |

## 2. 8001-G: what the framework expresses

| Notion | Expressed by ERC-8001? | How |
|---|---|---|
| Signature validity at submission | Yes | propose/accept MUST revert on an invalid signature |
| Recorded on-chain consent | Yes | a boolean per participant, plus `CoordinationAccepted` |
| Consent freshness at execution | Partly | only `attestation.expiry`; no re-check of the signer's authority |
| Current account authorisation policy | No | the standard never consults it after acceptance |
| Historical authorisation evidence | Partly | the event carries `acceptanceHash`; the signature is not stored |
| Retraction | No | no function; only the proposer's cancellation before expiry |

The result: consent recorded on-chain is **historical**, not current. That is a coherent design, but it means a
participant whose key is compromised cannot withdraw consent the thief gave; the acceptance expiry is the only
bound. The formal model confirms the general shape: with the baseline rules `NoCompromisedConsentAfterRecovery`
is violated in 9 steps; an epoch-bound acceptance (an extension, not ERC-8001) restores it
[MODEL: `ACL_ThiefConsent`, `ACL_ThiefConsentRevalidate`].

## 3. Consent continuity matrix

Machine-readable: [matrices/consent-continuity.csv](matrices/consent-continuity.csv).

| Consent artefact | Migration | Rotation | Recovery (after theft) | Guaranteed by |
|---|---|---|---|---|
| Recorded acceptance (owner's) | Effective | Effective | Effective | Application (ERC-8001) |
| Recorded acceptance (thief's) | — | — | **Effective** | Application (no retraction) |
| Unsubmitted ECDSA acceptance | Refused | Refused | Refused | Protocol (EIP-7851 state) + reference's code-length rule |
| Unsubmitted PQ acceptance, old key | — | Refused | Refused | Wallet (ERC-1271 current-key rule) |
| Pending intent proposed by the account | Continues | Continues | Continues | Application |
| Proposer nonce | Monotonic across all | 〃 | 〃 | Application |
| Proposer's cancellation right | Retained (`msg.sender` unchanged) | Retained | Retained, but the thief also had it | Application |
| Expiry | Unaffected | Unaffected | Unaffected | Application |

## 4. Independent assessment

- ERC-8001 supports post-quantum accounts **without amendment** through ERC-1271, provided the wallet implements
  `isValidSignature` over claims and a relayer carries the proof. No change to the Final text is needed.
- The Final reference excludes EIP-7702 EOAs whose delegate lacks ERC-1271 (P7, PM) — a migration-pending state
  that many accounts will pass through. The errata fixes this. This is a property of the reference, not of
  `0xef0101` accounts, which both versions treat correctly.
- One clarification would help any implementer: whether an implementation may refuse execution on grounds
  beyond the four listed (trust gates, revalidation) (gap G6). The status after a late cancellation is already
  erratum E5 of ERCs#2258.
