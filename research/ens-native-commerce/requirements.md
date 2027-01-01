# Requirements

**done**: shown by the evidence named. **partial** and **not done** are open, with the reason.

| Requirement | State | Evidence |
|---|---|---|
| Works without ERC-8004 | done | no contract, call or data of it. See [limitations.md](limitations.md) for ERC-8547's identifier |
| Local only, synthetic assets | done | `demo.py` starts its own anvil and stops if the chain is not 31337 |
| Upstream suites run unchanged | partial | `run.sh baseline`: 4, 238 and 184 pass. ERC-8107's mainnet fork tests were not run |
| ENS identities and service records | done | `demo.py`, `identity.py` |
| Wrapped names, ENSv2 | not done | not deployed locally; ERC-8107 does not cover ENSv2 |
| ERC-8107 eligibility before money is committed | done | `test_eligible_provider_and_unendorsed_provider`, `test_only_a_path_through_the_validator_counts` |
| Expired and withdrawn trust | done | `test_trust_expires`, `test_trust_is_asked_again_…` |
| Registration continuity | partial | offchain only: `identity.py`, and the demo's `registrationAgain` |
| Mandate: budget, payment, order, category, merchants | done | `test_outside_the_mandate`, `test_another_service_is_refused` |
| Freeze and revoke, with defined meaning | done | [architecture.md](architecture.md), `test_freeze_between_acceptance_and_execution`, `test_unfreeze_…` |
| ERC-8001: propose, accept, ready, execute, expire | done | `test_the_scenario`, `test_the_initial_agreement_expires_…` |
| ERC-8001: cancel | partial | the coordinator has it; the desk does not offer it. Before funding an intent reserves nothing and runs out by itself |
| ERC-8448: pull, atomic, zero supplement | done | `test_the_scenario`, `test_a_deadline_may_be_extended_…` |
| Failed application uses up the attempt; a retry needs new consent | done | `test_failed_application_and_retry` |
| Concurrent and stale amendments | done | one pending at a time; `test_either_side_withdraws_…`; the order contract's nonce |
| Provider-initiated amendments | not done | the desk has no function for it |
| Can AgentCard be the buyer? | done: no | `test_agent_card_cannot_be_the_buyer_but_can_fund_the_desk` |
| Scenario A to E with the stated balances | done | `run.sh demo` |
| Post-quantum participation | done | `Pqaa.t.sol`, `demo.py --mode pqaa` with keys of `pqaa` |
| Policy in Verum, generated code untouched | done | `run.sh verify` proves it again and compares the output |
| P1 to P8 | done, at the level stated for each | [financial-invariants.md](financial-invariants.md) |
| Generated code compared with a reference | done | `PolicyDifferential.t.sol` |
| TLA+ with the listed actions and properties | done, bounded | [tla/README.md](tla/README.md) |
| ERC-8547 evidence: confirmed, refuted, unknown | partial | the profile's entries are evaluated. No attestation is signed |
| Gas, one-time and recurring, and fees | done | [economics.md](economics.md) |
| Delivery evidence | synthetic only | no inference was run |
