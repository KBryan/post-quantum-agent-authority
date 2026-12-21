# Phase 7: combined ERC-8001 and ERC-8107 workflow

Test: `test_trust_gated_workflow`, 11 cases, each its own chain [MEAS]. Coordinator: `TrustGatedCoordination`,
the vendored ERC-8001 reference with one override: in the executing transaction it requires
`validateParticipantAddress` for every participant (gatekeeper `v`, depth 1, `Marginal`, `enforceExpiry`). This is
application policy layered on both standards.

Scenario per case: `V` trusts `a` and `b` (ECDSA attestations); `A` proposes an intent with participants `A`, `B`;
`B` (post-quantum) accepts by claim; `A` accepts; a change happens at the point the case names; execution with
the gate; status read.

In the rotation and recovery cases the party that changes key is `A` (`B` is already post-quantum and its
rotation would exercise the same code paths). Recovery uses the same wallet call as rotation (§ 8107-D).

## Cases

| Case | `A`'s authorisation at execution | Consent state | Trust state at execution | Expected | Observed | Normative basis |
|---|---|---|---|---|---|---|
| baseline | ECDSA (EOA) | both recorded | valid | Executed | Executed (3) | 8001 execute rules; gate passes |
| migration before proposal | PQ (epoch 1) | propose, accept by claim | valid | Executed | Executed | ERC-1271 path; addr unchanged |
| migration after proposal | PQ | ECDSA proposal, claim acceptance | valid | Executed | Executed | intent not tied to key |
| migration after partial acceptance | PQ | B by claim, A by claim | valid | Executed | Executed | 〃 |
| migration after all acceptances | PQ | both recorded before migration | valid | Executed | Executed | recorded acceptance is a boolean |
| rotation before execution | PQ (epoch 2) | recorded | valid | Executed | Executed | trust keyed by name, gate by address |
| recovery before execution | PQ (epoch 2) | recorded | valid | Executed | Executed | 〃 |
| trust expiry before execution | ECDSA | recorded | `v→a` expired | Not executed | `GateRejected`; stays `Ready` (2) | `enforceExpiry` |
| trust revoked before execution | ECDSA | recorded | `v→a` revoked | Not executed | `GateRejected`; `Ready` | `revokeTrust` |
| addr record changed | ECDSA | recorded | `addr(a) ≠ A` | Not executed | `GateRejected`; `Ready` | `validateParticipantAddress` round trip |
| name reassigned by parent | ECDSA | recorded | `a` controlled by `T`, `addr(a) = A` | (by ERC-8107: trust follows the name) Executed | Executed | "the name, not the key, is the identity"; continuity check concerns registration, not control |

Mixed authorisation mechanisms in one intent are covered by 8001-F (`test_mixed_authorisation`).

## Does it hold together without amendment?

**Yes, for every case tested**, with two qualifications:

1. Execution-time trust requires a coordinator that evaluates the gate in the executing transaction. Neither
   standard requires it; the gate here is an application choice. With a gate evaluated only at proposal, the
   model executes on stale trust (`ACL_GateAtProposal`, 5 steps) [MODEL].
2. A rejected execution leaves the intent `Ready` until it expires or is cancelled. ERC-8001 has no "failed"
   state, so callers must treat `GateRejected` as a retryable refusal.

The name-reassignment case executes because ERC-8107 deliberately attaches trust to names; whether a
coordinator should also track control (via ENS events) is its policy. The study does not count it as a defect
of either standard, but it is the clearest demonstration that address continuity, name continuity and
controller continuity are separate.
