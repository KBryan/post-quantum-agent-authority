# Results

Written by `collect.py`. Do not edit.

## Model checking

| Configuration | Question | Expected | Result | States | Distinct | Depth | Trace | Seconds |
|---|---|---|---|---|---|---|---|---|
| `Safe_Snapshot` | all safety properties, model Snapshot | holds | holds | 500,889 | 122,396 | 16 | – | 5.4 |
| `Safe_Live` | all safety properties, model Live | holds | holds | 426,600 | 102,684 | 17 | – | 4.6 |
| `Safe_Continuous` | all safety properties, model Continuous | holds | holds | 316,652 | 75,412 | 16 | – | 3.1 |
| `Safe_Epoch` | all safety properties, model Epoch | holds | holds | 361,240 | 85,884 | 17 | – | 3.5 |
| `Trust_Snapshot_None` | authority Snapshot with trust policy None | holds | holds | 240,444 | 42,444 | 13 | – | 2.1 |
| `Can_Snapshot_None` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.6 |
| `Trust_Snapshot_Acceptance` | authority Snapshot with trust policy Acceptance | holds | holds | 37,896 | 6,534 | 11 | – | 1.0 |
| `Can_Snapshot_Acceptance` | can anything execute? | NeverExecutes | NeverExecutes | 1,696 | 474 | 5 | 5 | 0.4 |
| `Trust_Snapshot_Execution` | authority Snapshot with trust policy Execution | holds | holds | 168,804 | 29,484 | 13 | – | 2.3 |
| `Can_Snapshot_Execution` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.5 |
| `Trust_Live_None` | authority Live with trust policy None | holds | holds | 202,536 | 35,154 | 13 | – | 2.8 |
| `Can_Live_None` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 1.0 |
| `Trust_Live_Acceptance` | authority Live with trust policy Acceptance | holds | holds | 33,684 | 5,724 | 11 | – | 1.2 |
| `Can_Live_Acceptance` | can anything execute? | NeverExecutes | NeverExecutes | 1,696 | 474 | 5 | 5 | 0.6 |
| `Trust_Live_Execution` | authority Live with trust policy Execution | holds | holds | 150,291 | 25,839 | 13 | – | 2.2 |
| `Can_Live_Execution` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.6 |
| `Trust_Continuous_None` | authority Continuous with trust policy None | holds | holds | 202,536 | 35,154 | 13 | – | 2.2 |
| `Can_Continuous_None` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.6 |
| `Trust_Continuous_Acceptance` | authority Continuous with trust policy Acceptance | holds | holds | 33,684 | 5,724 | 11 | – | 1.0 |
| `Can_Continuous_Acceptance` | can anything execute? | NeverExecutes | NeverExecutes | 1,696 | 474 | 5 | 5 | 0.6 |
| `Trust_Continuous_Execution` | authority Continuous with trust policy Execution | holds | holds | 150,291 | 25,839 | 13 | – | 1.6 |
| `Can_Continuous_Execution` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.5 |
| `Trust_Epoch_None` | authority Epoch with trust policy None | holds | holds | 172,404 | 29,484 | 13 | – | 1.6 |
| `Can_Epoch_None` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.6 |
| `Trust_Epoch_Acceptance` | authority Epoch with trust policy Acceptance | holds | holds | 30,336 | 5,094 | 11 | – | 0.8 |
| `Can_Epoch_Acceptance` | can anything execute? | NeverExecutes | NeverExecutes | 1,696 | 474 | 5 | 5 | 0.5 |
| `Trust_Epoch_Execution` | authority Epoch with trust policy Execution | holds | holds | 135,540 | 23,004 | 13 | – | 1.6 |
| `Can_Epoch_Execution` | can anything execute? | NeverExecutes | NeverExecutes | 1,892 | 602 | 5 | 5 | 0.6 |
| `Three_Participants_Snapshot` | three participants, one change each | holds | holds | 398,537 | 80,152 | 17 | – | 3.9 |
| `Three_Participants_Live` | three participants, one change each | holds | holds | 362,785 | 72,344 | 19 | – | 3.5 |
| `Three_Participants_Continuous` | three participants, one change each | holds | holds | 307,548 | 61,032 | 17 | – | 3.2 |
| `Three_Participants_Epoch` | three participants, one change each | holds | holds | 340,681 | 67,608 | 19 | – | 3.4 |
| `Two_Intents` | two intents that share the participants' authority | holds | holds | 140,008 | 63,228 | 14 | – | 2.6 |
| `Implies_Snapshot_Live` | does Snapshot imply Live? | HoldsLive | HoldsLive | 1,481 | 641 | 6 | 6 | 0.5 |
| `Implies_Snapshot_Continuous` | does Snapshot imply Continuous? | HoldsContinuous | HoldsContinuous | 1,481 | 641 | 6 | 6 | 0.6 |
| `Implies_Snapshot_Epoch` | does Snapshot imply Epoch? | HoldsEpoch | HoldsEpoch | 1,472 | 634 | 6 | 6 | 0.4 |
| `Implies_Live_Snapshot` | does Live imply Snapshot? | holds | holds | 426,600 | 102,684 | 17 | – | 3.5 |
| `Implies_Live_Continuous` | does Live imply Continuous? | HoldsContinuous | HoldsContinuous | 4,482 | 1,816 | 7 | 7 | 0.4 |
| `Implies_Live_Epoch` | does Live imply Epoch? | HoldsEpoch | HoldsEpoch | 1,472 | 634 | 6 | 6 | 0.4 |
| `Implies_Continuous_Snapshot` | does Continuous imply Snapshot? | holds | holds | 316,652 | 75,412 | 16 | – | 3.3 |
| `Implies_Continuous_Live` | does Continuous imply Live? | holds | holds | 316,652 | 75,412 | 16 | – | 3.5 |
| `Implies_Continuous_Epoch` | does Continuous imply Epoch? | HoldsEpoch | HoldsEpoch | 1,472 | 634 | 6 | 6 | 0.5 |
| `Implies_Epoch_Snapshot` | does Epoch imply Snapshot? | holds | holds | 361,240 | 85,884 | 17 | – | 3.9 |
| `Implies_Epoch_Live` | does Epoch imply Live? | holds | holds | 361,240 | 85,884 | 17 | – | 4.2 |
| `Implies_Epoch_Continuous` | does Epoch imply Continuous? | holds | holds | 361,240 | 85,884 | 17 | – | 4.3 |
| `Epoch_Incomplete` | an epoch that misses some changes of authority | HoldsContinuous | HoldsContinuous | 1,441 | 592 | 6 | 6 | 0.6 |
| `Continuous_Endpoints` | continuity inferred from two valid endpoints | P6_AuthoritySemantics | P6_AuthoritySemantics | 1,796 | 880 | 7 | 7 | 0.6 |
| `Missing_As_Valid` | missing evidence read as valid | P8_EvidenceCompleteness | P8_EvidenceCompleteness | 6 | 6 | 2 | 2 | 0.6 |
| `Missing_As_Invalid` | missing evidence read as invalid | P8_EvidenceCompleteness | P8_EvidenceCompleteness | 6 | 6 | 2 | 2 | 0.5 |
| `Missing_Valid_Executes` | missing evidence read as valid, model Live | P6_AuthoritySemantics | P6_AuthoritySemantics | 4,741 | 1,802 | 7 | 7 | 0.7 |
| `Auth_Implies_Trust` | is an authenticated participant trusted? | AuthImpliesTrust | AuthImpliesTrust | 6,367 | 2,066 | 5 | 5 | 0.6 |
| `Text_Terminal` | ERC-8001 text: is Expired terminal? | P4_TerminalStability | P4_TerminalStability | 2,814 | 1,281 | 6 | 6 | 0.7 |
| `Text_Safe` | ERC-8001 text: everything else | holds | holds | 522,045 | 125,132 | 16 | – | 6.5 |
| `Live_Resolve_Snapshot` | fair clock and expiry only | holds | holds | 500,889 | 122,396 | 16 | – | 10.4 |
| `Live_Resolve_Live` | fair clock and expiry only | holds | holds | 426,600 | 102,684 | 17 | – | 10.2 |
| `Live_Resolve_Continuous` | fair clock and expiry only | holds | holds | 316,652 | 75,412 | 16 | – | 8.6 |
| `Live_Resolve_Epoch` | fair clock and expiry only | holds | holds | 361,240 | 85,884 | 17 | – | 9.1 |
| `Live_NoClock` | time may stop | P9_Resolution | P9_Resolution | 150,847 | 50,152 | 11 | 10 | 3.9 |
| `Live_Responsive_Snapshot` | all act, no change of authority, no gap in evidence | holds | holds | 18 | 16 | 7 | – | 0.9 |
| `Live_Responsive_Live` | all act, no change of authority, no gap in evidence | holds | holds | 18 | 16 | 7 | – | 0.5 |
| `Live_Responsive_Continuous` | all act, no change of authority, no gap in evidence | holds | holds | 18 | 16 | 7 | – | 0.4 |
| `Live_Responsive_Epoch` | all act, no change of authority, no gap in evidence | holds | holds | 18 | 16 | 7 | – | 0.7 |
| `Live_Absent` | one participant never accepts | P9_Executes | P9_Executes | 18 | 16 | 7 | 4 | 0.7 |
| `Live_Hasty` | everyone acts, but the clock does not wait | P9_Executes | P9_Executes | 31 | 24 | 7 | 8 | 0.6 |
| `Live_Ready_Snapshot` | Ready intent, authority may change | holds | holds | 98,801 | 25,042 | 15 | – | 2.3 |
| `Live_Ready_Live` | Ready intent, authority may change | P9_ReadyExecutes | P9_ReadyExecutes | 86,451 | 21,307 | 17 | 16 | 2.0 |
| `Live_Ready_Continuous` | Ready intent, authority may change | P9_ReadyExecutes | P9_ReadyExecutes | 47,887 | 11,567 | 15 | 16 | 1.5 |
| `Live_Ready_Epoch` | Ready intent, authority may change | P9_ReadyExecutes | P9_ReadyExecutes | 64,559 | 15,558 | 17 | 16 | 1.5 |
| `Live_Resume_Snapshot` | authority is lost and restored inside the window | holds | holds | 914 | 494 | 9 | – | 0.5 |
| `Live_Resume_Live` | authority is lost and restored inside the window | holds | holds | 781 | 406 | 9 | – | 0.5 |
| `Live_Resume_Continuous` | authority is lost and restored inside the window | P9_ResumesAfterRestoration | P9_ResumesAfterRestoration | 754 | 387 | 9 | 9 | 0.4 |
| `Live_Resume_Epoch` | authority is lost and restored inside the window | P9_ResumesAfterRestoration | P9_ResumesAfterRestoration | 651 | 331 | 9 | 9 | 0.4 |

## lifecycle

- Action: executeCoordination
- Requirement: ERC-8001, Semantics, executeCoordination: MUST revert if not Ready
- Assumptions: EE, CC, EC: plain (E) and ERC-1271 (C) participants
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| #2258, CC: execute | Ready | executes | executes | Executed |
| #2258, CC: execute again | Executed | refused: Not ready | refused: Not ready | Executed |
| #2258, CC: execute before the acceptances | Proposed | refused: Not ready | refused: Not ready | Proposed |
| #2258, EC: execute | Ready | executes | executes | Executed |
| #2258, EC: execute again | Executed | refused: Not ready | refused: Not ready | Executed |
| #2258, EC: execute before the acceptances | Proposed | refused: Not ready | refused: Not ready | Proposed |
| #2258, EE: execute | Ready | executes | executes | Executed |
| #2258, EE: execute again | Executed | refused: Not ready | refused: Not ready | Executed |
| #2258, EE: execute before the acceptances | Proposed | refused: Not ready | refused: Not ready | Proposed |
| published, CC: execute | Ready | executes | executes | Executed |
| published, CC: execute again | Executed | refused: Not ready | refused: Not ready | Executed |
| published, CC: execute before the acceptances | Proposed | refused: Not ready | refused: Not ready | Proposed |
| published, EC: execute | Ready | executes | executes | Executed |
| published, EC: execute again | Executed | refused: Not ready | refused: Not ready | Executed |
| published, EC: execute before the acceptances | Proposed | refused: Not ready | refused: Not ready | Proposed |
| published, EE: execute | Ready | executes | executes | Executed |
| published, EE: execute again | Executed | refused: Not ready | refused: Not ready | Executed |
| published, EE: execute before the acceptances | Proposed | refused: Not ready | refused: Not ready | Proposed |

## cancel

- Action: cancelCoordination
- Requirement: ERC-8001, Semantics, cancelCoordination: before expiry only the proposer
- Assumptions: one plain and one ERC-1271 participant
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| #2258: execute afterwards | Cancelled | refused: Not ready | refused: Not ready | Cancelled |
| #2258: participant who did not propose | Ready | refused: Not authorised | refused: Not authorised | Ready |
| #2258: proposer | Ready | cancels | cancels | Cancelled |
| published: execute afterwards | Cancelled | refused: Not ready | refused: Not ready | Cancelled |
| published: participant who did not propose | Ready | refused: Not authorised | refused: Not authorised | Ready |
| published: proposer | Ready | cancels | cancels | Cancelled |

## expiry

- Action: executeCoordination, cancelCoordination
- Requirement: ERC-8001, Semantics, executeCoordination and getCoordinationStatus
- Assumptions: block time is set by the test; where the published reference differs from the text it is a known erratum (docs/erc-8001-errata.md)
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| #2258: a stranger cancels after expiry | Expired | cancels | cancels | Cancelled |
| #2258: an acceptance has lapsed | Expired | refused: Acceptance expired | refused: Acceptance expired | Expired |
| #2258: at the expiry of an acceptance | Expired | refused: Acceptance expired | refused: Acceptance expired | Expired |
| #2258: execute after that | Cancelled | refused: Not ready | refused: Not ready | Cancelled |
| #2258: last second before an acceptance lapses | Ready | executes | executes | Executed |
| #2258: the intent has expired | Expired | refused: Intent expired | refused: Intent expired | Expired |
| published: a stranger cancels after expiry | Ready | cancels | cancels | Expired |
| published: an acceptance has lapsed | Ready | refused: Acceptance expired | refused: Acceptance expired | Ready |
| published: at the expiry of an acceptance | Ready | executes | executes | Executed |
| published: execute after that | Expired | refused: Not ready | refused: Not ready | Expired |
| published: last second before an acceptance lapses | Ready | executes | executes | Executed |
| published: the intent has expired | Ready | refused: Intent expired | refused: Intent expired | Ready |

## authority

- Action: executeCoordination after a change of authority
- Requirement: none in ERC-8001: UNSPECIFIED. Live and Epoch are test policies in the reference's execution hook
- Assumptions: the account is a test wallet; its counter counts every change
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| Continuous: freeze and recovery to another key, first event missing | Ready | Unknown | Unknown | not enforced |
| Continuous: freeze and recovery to another key, whole history | Ready | Invalid | Invalid | not enforced |
| Continuous: no change, whole history | Ready | Valid | Valid | not enforced |
| Continuous: revocation, first event missing | Ready | Unknown | Unknown | not enforced |
| Continuous: revocation, then restored, first event missing | Ready | Unknown | Unknown | not enforced |
| Continuous: revocation, then restored, whole history | Ready | Invalid | Invalid | not enforced |
| Continuous: revocation, whole history | Ready | Invalid | Invalid | not enforced |
| Continuous: rotation, first event missing | Ready | Unknown | Unknown | not enforced |
| Continuous: rotation, whole history | Ready | Valid | Valid | not enforced |
| Epoch: freeze and recovery to another key | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Epoch: no change | Ready | executes | executes | Executed |
| Epoch: revocation | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Epoch: revocation, then restored | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Epoch: rotation | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Live: freeze and recovery to another key | Ready | executes | executes | Executed |
| Live: no change | Ready | executes | executes | Executed |
| Live: revocation | Ready | refused: authority: live | refused: authority: live | Ready |
| Live: revocation, then restored | Ready | executes | executes | Executed |
| Live: rotation | Ready | executes | executes | Executed |
| Snapshot: freeze and recovery to another key | Ready | executes | executes | Executed |
| Snapshot: no change | Ready | executes | executes | Executed |
| Snapshot: revocation | Ready | executes | executes | Executed |
| Snapshot: revocation, then restored | Ready | executes | executes | Executed |
| Snapshot: rotation | Ready | executes | executes | Executed |

## before-acceptance

- Action: acceptCoordination
- Requirement: ERC-8001, Semantics, acceptCoordination: MUST revert if the signature does not validate
- Assumptions: test wallet with one signer
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| signed, then freeze and recovery to another key, then submitted | Proposed | refused: Bad acceptance signature | refused: Bad acceptance signature | Proposed |
| signed, then no change, then submitted | Proposed | accepted | accepted | Proposed |
| signed, then revocation, then restored, then submitted | Proposed | accepted | accepted | Proposed |
| signed, then revocation, then submitted | Proposed | refused: Bad acceptance signature | refused: Bad acceptance signature | Proposed |
| signed, then rotation, then submitted | Proposed | refused: Bad acceptance signature | refused: Bad acceptance signature | Proposed |

## trust

- Action: executeCoordination
- Requirement: ERC-8107, Re-evaluation at Execution: SHOULD, and only for a coordinator that relies on the gate
- Assumptions: local stand-ins for the ENS registry and resolver; ERC-8107's reference registry, unmodified
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| Epoch + ERC-8107 gate: authority kept, trust kept | Ready | executes | executes | Executed |
| Epoch + ERC-8107 gate: authority kept, trust withdrawn | Ready | refused: trust | refused: trust | Ready |
| Epoch + ERC-8107 gate: authority revoked, trust kept | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Epoch + ERC-8107 gate: authority revoked, trust withdrawn | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Epoch, no trust policy: authority kept, trust kept | Ready | executes | executes | Executed |
| Epoch, no trust policy: authority kept, trust withdrawn | Ready | executes | executes | Executed |
| Epoch, no trust policy: authority revoked, trust kept | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Epoch, no trust policy: authority revoked, trust withdrawn | Ready | refused: authority: epoch | refused: authority: epoch | Ready |
| Live + ERC-8107 gate: authority kept, trust kept | Ready | executes | executes | Executed |
| Live + ERC-8107 gate: authority kept, trust withdrawn | Ready | refused: trust | refused: trust | Ready |
| Live + ERC-8107 gate: authority revoked, trust kept | Ready | refused: authority: live | refused: authority: live | Ready |
| Live + ERC-8107 gate: authority revoked, trust withdrawn | Ready | refused: authority: live | refused: authority: live | Ready |
| Live, no trust policy: authority kept, trust kept | Ready | executes | executes | Executed |
| Live, no trust policy: authority kept, trust withdrawn | Ready | executes | executes | Executed |
| Live, no trust policy: authority revoked, trust kept | Ready | refused: authority: live | refused: authority: live | Ready |
| Live, no trust policy: authority revoked, trust withdrawn | Ready | refused: authority: live | refused: authority: live | Ready |
| Snapshot + ERC-8107 gate: authority kept, trust kept | Ready | executes | executes | Executed |
| Snapshot + ERC-8107 gate: authority kept, trust withdrawn | Ready | refused: trust | refused: trust | Ready |
| Snapshot + ERC-8107 gate: authority revoked, trust kept | Ready | executes | executes | Executed |
| Snapshot + ERC-8107 gate: authority revoked, trust withdrawn | Ready | refused: trust | refused: trust | Ready |
| Snapshot, no trust policy: authority kept, trust kept | Ready | executes | executes | Executed |
| Snapshot, no trust policy: authority kept, trust withdrawn | Ready | executes | executes | Executed |
| Snapshot, no trust policy: authority revoked, trust kept | Ready | executes | executes | Executed |
| Snapshot, no trust policy: authority revoked, trust withdrawn | Ready | executes | executes | Executed |

## evidence

- Action: read the coordinator's logs
- Requirement: ERC-8001, Semantics, events
- Assumptions: same chain state before each of the three runs
- Evidence: `interop/test/Temporal.t.sol`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| coordinator logs when authority is revoked before execution | Ready | same logs | same logs | Executed |
| coordinator logs when nothing changes | Ready | same logs | same logs | Executed |
| coordinator logs when trust is withdrawn before execution | Ready | same logs | same logs | Executed |

## TestTemporalMixedLifecycle

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| execute | Ready | success | success | Executed |
| execute again | Executed | reverted: Not ready | reverted: Not ready | Executed |

## TestTemporalCancelAndExpiry

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| the ERC-8580 account, which only accepted, cancels | Ready | reverted: Not authorised | reverted: Not authorised | Ready |
| the proposer cancels | Ready | success | success | Cancelled |
| execute after cancellation | Cancelled | reverted: Not ready | reverted: Not ready | Cancelled |
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| execute after the intent expired | Ready | reverted: Intent expired | reverted: Intent expired | Ready |
| cancel after expiry | Ready | success | success | Expired |

## TestTemporalRotation

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| recorded signature, one slot after acceptance | Ready | Valid | Valid | Ready |
| execute with nothing changed | Ready | success | success | Executed |
| recorded signature, after the policy was replaced | Ready | Valid | Valid | Ready |
| new signature by the replaced policy, root from before the change | Ready | Valid | Valid | Ready |
| new signature by the replaced policy, root from after it | Ready | Invalid | Invalid | Ready |
| new signature by the policy in force | Ready | Valid | Valid | Ready |
| execute after the policy was replaced | Ready | success | success | Executed |
| recorded signature, root 65 slots old | Ready | Invalid | Invalid | Ready |
| execute when neither the policy nor the signature is valid any more | Ready | success | success | Executed |

## TestTemporalLag

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| status after the acceptance signed by the replaced policy | Proposed | Ready | Ready | Ready |
| nonces[A] in the state of the root and at acceptance | Ready | different | different | Ready |
| nonces[A] at acceptance and five slots later | Ready | same | same | Ready |
| execute | Ready | success | success | Executed |

## TestTemporalSignatureAge

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| recorded signature, root 64 slots old | Ready | Valid | Valid | Ready |
| recorded signature, root 65 slots old | Ready | Invalid | Invalid | Ready |
| new signature by the same policy | Ready | Valid | Valid | Ready |
| execute | Ready | success | success | Executed |

## TestTemporalEpoch

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| policy commitment at acceptance and now | Ready | same | same | Ready |
| nonces[A] at acceptance and now | Ready | different | different | Ready |
| new signature by the policy in force | Ready | Valid | Valid | Ready |
| execute | Ready | success | success | Executed |

## TestTemporalRecovery

- Action: proposeCoordination, acceptCoordination, executeCoordination, isValidSignature
- Requirement: ERC-8001, Semantics, acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation
- Assumptions: ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only
- Evidence: `interop/geth/temporal_test.go`

| Case | Initial | Expected | Observed | Final |
|---|---|---|---|---|
| the plain account proposes | None | success | success | Proposed |
| the plain account accepts | Proposed | success | success | Proposed |
| the ERC-8580 account accepts | Proposed | success | success | Ready |
| the spend key replaces the policy | Ready | invalid transaction: proof frame claim does not hold (policy signature) | invalid transaction: proof frame claim does not hold (policy signature) | Ready |
| new signature by the lost key, 65 slots after the recovery | Ready | Invalid | Invalid | Ready |
| new signature by the recovered account | Ready | Valid | Valid | Ready |
| execute with the acceptance from before the recovery | Ready | success | success | Executed |
