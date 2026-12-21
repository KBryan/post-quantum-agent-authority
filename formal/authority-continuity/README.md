# Authority continuity models (TLA+)

Bounded models of one account's authority lifecycle: migration from ECDSA, post-quantum operation, rotation,
recovery, ENS identity, ERC-8107 trust and ERC-8001 consent. Analysis:
[docs/research/pq-authority-continuity/formal-verification.md](../../docs/research/pq-authority-continuity/formal-verification.md).

| Module | Content |
|---|---|
| `AccountAuthority.tla` | Constants (protocol and policy switches), variables, who-can-act predicates |
| `AccountMigration.tla` | `BeginMigration` (EIP-7702), `CompleteMigration`, `FailedSetup`, `QuantumBreak`, attacker actions |
| `AccountRecovery.tla` | `SignRotation`, `SubmitRotation` (sponsor), `OpRotates` (control), `CompromiseOp`, `ThiefSpends` |
| `IdentityContinuity.tla` | ENS: `ExpireName`, `ReRegister`, `ReRegisterStaleAddr`, `ParentReassign` |
| `TrustContinuity.tla` | `IssueTrust`, `RevokeTrust`, `GateAdmitsA`, `IntendedTrust` |
| `CoordinationContinuity.tla` | ERC-8001 `Propose`, `AcceptBy`, `Execute`, `Cancel`, `Tick` |
| `AuthorityLifecycle.tla` | `Init`, `Next`, `Spec`, `LiveSpec`, the properties |
| `gen.py` | Writes every `ACL_*.cfg`, `AuthorityLifecycle.cfg` (= `ACL_Base`) and `expected.tsv` |
| `run.sh` | Runs TLC on the named configurations (default: all), writes `results/<config>.out` |

Bounds in every configuration: owner keys `{k1,k2,k3}`, attacker key `kx`, time `0..2` (intent expiry 2), at most
two rotations (`MaxEpoch = 3`), one re-registration, one intent with two participants, one attestation. Signed
rotations carry a deadline of `t` or `MaxTime`; at most two unexpired signatures exist at a time.

## Run

```sh
python3 gen.py
TLA2TOOLS=../../tla/tla2tools.jar ./run.sh          # needs JDK 17; ~25 minutes on 4 workers
./run.sh ACL_Base ACL_No8151                        # selected configurations
```

## Results

TLC 2026.12.06.191047 (rev 5073dc5), JDK 17.0.21 (Homebrew), 4 workers, 4 GB heap, breadth-first, `-deadlock`
(deadlock not checked: the bounded clock stops).

| Config | Expected | Result | States generated | Distinct | Depth | Trace length |
|---|---|---|---|---|---|---|
| `ACL_Base` | holds | holds | 43,171,055 | 10,954,176 | 22 | — |
| `ACL_ThiefConsent` | violated | `NoCompromisedConsentAfterRecovery` | 206,498 | 69,353 | 9 | 9 |
| `ACL_ThiefConsentRevalidate` | holds | holds | 35,293,243 | 8,753,664 | 22 | — |
| `ACL_No8151` | violated | `LegacyAuthorityRetirement` | 412 | 275 | 4 | 4 |
| `ACL_Hasclaim` | violated | `LegacyAuthorityRetirement` | 423 | 280 | 4 | 4 |
| `ACL_ProtocolOnly` | holds | holds | 83,921,657 | 16,430,772 | 23 | — |
| `ACL_NonAtomic` | violated | `AtomicMigrationInv` | 169 | 146 | 4 | 2 |
| `ACL_NoEpoch` | violated | `NoReinstatement` | 1,087 | 618 | 5 | 5 |
| `ACL_OpRotates` | violated | `AuthorisedRecoveryOnly` | 453 | 291 | 4 | 4 |
| `ACL_GateAtProposal` | violated | `NoExecutionWithoutRequiredTrust` | 1,528 | 817 | 5 | 4 |
| `ACL_NoRegCheck` | violated | `NoUnintendedTrustInheritance` | 54,545 | 19,192 | 8 | 7 |
| `ACL_SubnameReassign` | violated | `NoUnintendedTrustInheritance` | 19,699 | 7,459 | 7 | 6 |
| `ACL_SubnameReassignReg` | holds | holds | 57,725,223 | 14,768,232 | 22 | — |
| `ACL_BreakBeforeMigration` | violated | `NoUnintendedAuthorityInheritance` | 273 | 203 | 4 | 3 |
| `ACL_Live` | holds | holds (3 temporal properties) | 43,171,055 | 10,954,176 | 22 | — |
| `ACL_LiveNoSponsor` | violated | `EventualRecovery` | 855,918 | 184,349 | 12 | 12 (stutters) |

Every expected outcome was met. Raw output is in `results/`. A violation is found at the stated depth by
breadth-first search, so its trace is a shortest one.

## Limits

Bounded: these runs show the properties for these constants only. Cryptography is an abstract predicate (a key
signs exactly when its holder chooses). Gas, fees, the mempool, reorgs (see `tla/LeanRotation.tla`) and
recovery-key compromise are not modelled. `AddressPreservation` holds by construction (no variable for the
address) and `NoExpiredCoordinationExecution` holds because `Execute` requires `t < expiry`, as the reference does;
both are listed for completeness, not as findings.
