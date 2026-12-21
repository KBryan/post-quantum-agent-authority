# Phase 10: formal verification

Models: `formal/authority-continuity/` (seven modules, 16 configurations, output in `results/`). Tool: TLC
2026.12.06.191047 (rev 5073dc5), JDK 17.0.21, 4 workers. All results are **bounded** [MODEL]; they do not establish
correctness of any implementation or of unbounded executions.

## 1. What is modelled

One account `A`; two parties in one ERC-8001 intent (`A` and an always-willing `P`); one ERC-8107 attestation
`V → name(a)`; ENS state of `name(a)` (owner, `addr`, registration id); an attacker who may break ECDSA, steal the
operational key, use either, and migrate first. Switches select protocol and policy variants: `EIP8151`,
`HasclaimConsumers`, `AtomicMigration`, `EpochInDigest`, `OpCanRotate`, `SponsorAvailable`, `GateAtExecution`,
`RegContinuity`, `ConsentRevalidate` (an extension, not ERC-8001), `BreakOnlyAfterMigration`, `SubnameReassign`.

Account states of the brief map to variables: *Legacy* `code = none`; *MigrationPending* `code = deleg`;
*QuantumAuthorised* `code = disabled ∧ op ∈ OwnerKeys`; *RecoveryPending* a signed, unsubmitted rotation;
*Recovered* `lastChange = rec`; *Locked* `code = disabled ∧ op = none`.

Actions of the brief map as follows: `BeginMigration`, `CompleteMigration` (same names); `RotateOperationalKey`,
`InitiateRecovery` → `SignRotation`; `SponsorRecovery`, `CompleteRecovery` → `SubmitRotation`; `ExpireRecovery` →
a signature past its deadline is dropped and cannot apply; `Propose/Accept/Execute/CancelCoordination` →
`Propose`, `AcceptBy`, `Execute`, `Cancel`; `IssueTrustAttestation` → `IssueTrust`; `ExpireTrustAttestation` → the
clock passing `exp`; `UpdateENSRegistration` → `ExpireName`, `ReRegister*`, `ParentReassign`; `EvaluateTrust` →
`GateAdmitsA`.

## 2. Properties and the layer that guarantees them

| # | Property | Layer | `ACL_Base` | Shown non-vacuous by |
|---|---|---|---|---|
| 1 | `AddressPreservation` | Protocol | holds (by construction) | — |
| 2 | `AssetPreservation` (action) | Protocol | holds | — |
| 3a | `ProtocolEcdsaRetired` | Protocol | holds | holds even in `ACL_ProtocolOnly` |
| 3b | `LegacyAuthorityRetirement` | Protocol (EIP-8151) + applications | holds | `ACL_No8151`, `ACL_Hasclaim` |
| 4 | `AuthorisedRecoveryOnly` | Wallet | holds | `ACL_OpRotates` |
| 5 | `RecoveryNonceMonotonicity` (action), `NoReinstatement` | Wallet | hold | `ACL_NoEpoch` |
| 6 | `SponsorAuthorityIsolation` | Wallet (digest binds the key) | holds | — |
| 7 | `AtomicMigrationInv` | Protocol + wallet | holds | `ACL_NonAtomic` |
| 8 | `NoConflictingOperationalAuthority` | Wallet | holds | — |
| 9 | `CoordinationNonceConsistency` (action) | Application | holds | — |
| 10 | `NoExecutionWithoutRequiredConsent` | Application | holds | — |
| 11 | `NoExecutionWithoutRequiredTrust` | Application (coordinator) | holds | `ACL_GateAtProposal` |
| 12 | `RegistrationContinuityEnforcement` | Application (coordinator) | holds | holds also with reassignment (`ACL_SubnameReassignReg`) |
| 12b | `NoUnintendedTrustInheritance` | Application + governance | holds | `ACL_NoRegCheck`, `ACL_SubnameReassign` |
| 13 | `NoExpiredCoordinationExecution` | Application | holds (by construction) | — |
| 14 | `NoUnintendedAuthorityInheritance` | Protocol + user (timing) | holds under `BreakOnlyAfterMigration` | `ACL_BreakBeforeMigration`, `ACL_OpRotates` |
| 14b | `NoCompromisedConsentAfterRecovery` | Application | **violated** (`ACL_ThiefConsent`) | holds with the extension (`ACL_ThiefConsentRevalidate`) |

## 3. Results

| Config | Result | Distinct states | Depth | Shortest counterexample |
|---|---|---|---|---|
| `ACL_Base` | all of 1–14 hold | 10,954,176 | 22 | — |
| `ACL_ProtocolOnly` | 3a holds with no EIP-8151 and HASCLAIM consumers | 16,430,772 | 23 | — |
| `ACL_No8151` | 3b violated | 275 | 4 | migrate, break ECDSA, an ecrecover app accepts the key |
| `ACL_Hasclaim` | 3b violated | 280 | 4 | migrate, break, a HASCLAIM consumer accepts |
| `ACL_NonAtomic` | 7 violated | 146 | 4 | failed set-up: ECDSA disabled, no key |
| `ACL_NoEpoch` | 5 violated | 618 | 5 | sign two rotations, apply both, replay the first |
| `ACL_OpRotates` | 4 violated | 291 | 4 | operational key stolen, thief rotates to its own key |
| `ACL_GateAtProposal` | 11 violated | 817 | 5 | propose, accept, execute without the gate passing |
| `ACL_NoRegCheck` | 12b violated | 19,192 | 8 | trust issued, name expires, stale re-registration, execute |
| `ACL_SubnameReassign` | 12b violated | 7,459 | 7 | trust issued, parent reassigns, execute |
| `ACL_SubnameReassignReg` | 12 holds | 14,768,232 | 22 | — |
| `ACL_BreakBeforeMigration` | 14 violated | 203 | 4 | break ECDSA, attacker migrates first |
| `ACL_ThiefConsent` | 14b violated | 69,353 | 9 | migrate, sign rotation, op key stolen, thief accepts, owner recovers, execute |
| `ACL_ThiefConsentRevalidate` | all hold | 8,753,664 | 22 | — |
| `ACL_Live` | 15–17 hold | 10,954,176 | 22 | — |
| `ACL_LiveNoSponsor` | 16 violated | 184,349 | 12 | stolen key, no sponsor: stutters forever |

## 4. Liveness

Fairness (`LiveSpec`): weak fairness for the owner's migration, for the owner signing a far-deadline rotation
while its operational key is stolen, for the sponsor submitting a signed rotation, for the clock and for
cancellation. The attacker has no fairness: it may act or not. Inclusion is assumed: an enabled, fair action
eventually happens, i.e. transactions are eventually included.

| Property | Statement | Result |
|---|---|---|
| 15 `EventualMigration` | eventually `code = disabled` (by the owner, or by whoever holds ECDSA) | holds |
| 16 `EventualRecovery` | a stolen operational key is eventually replaced, while the model's bounds still allow a rotation | holds; **fails without a sponsor** |
| 17 `EventualResolution` | an open intent is eventually executed or cancelled | holds (anyone cancels after expiry) |

Availability of authorised account updates is property 16 restricted to the owner; it depends on the recovery key
being available (assumed) and on someone paying (the sponsor).

## 5. Modelling corrections made during the study

1. A first run reported trust "inheritance" because `V` could issue trust *after* a stranger re-registered the name.
   That is `V`'s decision, not inheritance; `IssueTrust` now requires `A` to hold the name.
2. A first liveness run failed because the owner could exhaust its signature budget on short deadlines. Expired
   signatures can never apply, so they are now dropped when the owner signs again.

Both were artefacts of the model, not of the design; both are recorded so the change of verdict is traceable.

## 6. Limits

Bounded constants (three owner keys, time 0..2, two rotations, one re-registration). No gas, fees, mempool or
reorgs (reorgs and deadlines are covered by the repository's `tla/LeanRotation.tla`, re-run here: 11 of 12
configurations identical). No recovery-key compromise. No multiple intents or attestations. ERC-8001 is modelled
at its observable interface, not the reference code.
