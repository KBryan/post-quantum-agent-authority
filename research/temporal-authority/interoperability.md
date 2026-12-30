# Functional interoperability

Every observation, with initial state, action, requirement, expected and observed outcome, final state and assumptions, is in
[results/tables.md](results/tables.md) and `results/observations.json`: 148 rows, all as expected. This page says what they show.

Three sets of tests, all local:

| Set | What runs | Participants |
|---|---|---|
| PR #245, unchanged | `frame/geth/erc8580-erc1271`, 7 tests | ERC-8580 prototype alone |
| `interop/geth/temporal_test.go`, 7 tests | published ERC-8001 reference in geth `137e737c` with our patch | plain account and ERC-8580 prototype |
| `interop/test/Temporal.t.sol`, 7 tests | published ERC-8001 reference, ERCs#2258 at `0b1b0541`, and a test coordinator with a policy in the execution hook | plain accounts and a small ERC-1271 test wallet |

## 1. Baseline of PR #245

| Test | Expected | Observed |
|---|---|---|
| Coordination: the account proposes and accepts, status Ready | pass | pass |
| Offchain: `isValidSignature` in `eth_call`; the frame design fails there | pass | pass |
| Window: 19,170 cases agree with the model | pass | pass |
| Expires: valid at 64 slots, not at 65 | pass | pass |
| TxHash, OtherAccount, SpendKey: what `sighash` must bind | pass | pass |

It ends at Ready, with one participant. Execution, mixed participants and changes of policy after acceptance are new here.
Its limits still hold: no zero-knowledge proof (policy checks run in the clear), one client, blocks and calls only, no public mempool. Nothing follows
from it about privacy, proof cost or production security.

## 2. Matrix

Expected outcome of the last step under each model, and what the unchanged ERC-8001 reference did. ✓ proceeds, ✗ refused, ? cannot be decided.

| Case | Specification | A | B | C | D | Observed in ERC-8001 | Evidence |
|---|---|---|---|---|---|---|---|
| Plain accounts: propose, accept, execute | Semantics | ✓ | ✓ | ✓ | ✓ | ✓ | `lifecycle` EE |
| ERC-1271 accounts | Semantics; ERC-1271 | ✓ | ✓ | ✓ | ✓ | ✓ | `lifecycle` CC |
| Mixed: plain and ERC-1271 | as above | ✓ | ✓ | ✓ | ✓ | ✓ | `lifecycle` EC |
| Mixed: plain and ERC-8580 | as above | ✓ | ✓ | ✓ | ✓ | ✓ | `TestTemporalMixedLifecycle` |
| Second execution | `executeCoordination` | ✗ | ✗ | ✗ | ✗ | ✗ | `lifecycle` |
| Proposer cancels, then execute | `cancelCoordination` | ✗ | ✗ | ✗ | ✗ | ✗ | `cancel`, `TestTemporalCancelAndExpiry` |
| A participant who did not propose cancels | `cancelCoordination` | ✗ | ✗ | ✗ | ✗ | ✗ | the same |
| Execute after expiry of the intent or of an acceptance | `executeCoordination` | ✗ | ✗ | ✗ | ✗ | ✗ | `expiry` |
| Rotation before the acceptance is submitted, signature by the old key | `acceptCoordination` | ✗ | ✗ | ✗ | ✗ | ✗ | `before-acceptance` |
| The same with ERC-8580, root at most 64 slots old | ERC-8580, *Root freshness* | ✓ | ✓ | ✓ | ✗ | ✓ | `TestTemporalLag` |
| Rotation after acceptance | none | ✓ | ✓ | ✓ | ✗ | ✓ | `authority`, `TestTemporalRotation` |
| Recovery to another key after acceptance | none | ✓ | ✓ | ✗ | ✗ | ✓ | `authority`, `TestTemporalRecovery` |
| Revocation after acceptance | none | ✓ | ✗ | ✗ | ✗ | ✓ | `authority` |
| Revocation, then restored | none | ✓ | ✓ | ✗ | ✗ | ✓ | `authority` |
| History of the account not available | none | ✓ | ✓ | ? | ✓ | ✓ | `authority`, "first event missing" |

Notes.

- B assumes that whoever has authority at execution signs again. Rows with A, B or D were run with that model (`Snapshot`, `Live`, `Epoch`). C was evaluated
  by replaying the account's events, because no contract can enforce it.
- The `TestTemporalLag` row reads the models with the state the account looked at, ρ. The columns B, C and D there follow from the definitions; only A was run.
- In the recovery row C is ✗ for an account that is frozen first, as in the Foundry test. In ERC-8580 the update key replaces the policy in one step, so there is no
  state without a policy in force and C is ✓.
- D needs no history, only the counter at two states.
- A rotation keeps A(p,t) Valid, so A and C do not notice that the key or policy that gave the consent has been retired. B replaces that consent by a new one. Only D
  ties the consent to the authority that gave it.
- Recovery of this repository's own account during a coordination was measured earlier, in EELS:
  [erc8001-consent-continuity.md](../../docs/research/pq-authority-continuity/erc8001-consent-continuity.md), 8001-D and 8001-E. The outcome is the same: the acceptance stays.

**ERC-8001 as it is behaves as model A in every row.**

## 3. Lifecycle: text, published reference, ERCs#2258

| | Text | Published reference | #2258 |
|---|---|---|---|
| Execution at exactly the expiry second | refused | **executes** (erratum E4) | refused |
| Status after expiry | Expired | Proposed or Ready (E3) | Expired |
| Status when an acceptance has lapsed and the intent has not | not said | Ready (E6) | Expired, in a non-normative note |
| Status after a cancellation that follows expiry | Cancelled | Expired (E5) | Cancelled |

These are the known errata of [docs/erc-8001-errata.md](../../docs/erc-8001-errata.md), seen again here. One consequence is not recorded there: **under the text, Expired
is not terminal**. Anyone may cancel after expiry, and the status then goes from Expired to Cancelled. The brief's property 4 is therefore false for the text and for #2258,
and true for what the published reference stores. What holds everywhere is weaker and is what matters: a finished coordination never executes (`P4w`).

## 4. Trust is a separate choice

`test_TrustIsIndependent` runs 3 authority models × with or without the ERC-8107 gate × authority kept or revoked × trust kept or withdrawn: 24 cases. The coordination executes
exactly when the chosen authority model and the chosen trust policy both allow it. Neither stands in for the other.
