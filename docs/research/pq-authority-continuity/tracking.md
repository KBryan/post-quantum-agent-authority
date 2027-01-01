# Research tracking

Status on 2026-12-20. "Done" means executed with recorded output, not proven in general.

## Hypotheses

| ID | Statement (abridged) | Classification | Main evidence |
|---|---|---|---|
| H1 | Same address after the move to post-quantum authorisation | Supported within tested conditions | [MEAS] EELS devnet-0, geth replay; [SPEC] set-delegate writes code at `tx.sender` |
| H2 | Balances, tokens and contract relationships preserved, fees aside | Supported within tested conditions | [MEAS] ETH, ERC-20, ERC-721, ERC-1155, allowances, operators |
| H3 | Account-level ECDSA retired permanently without blocking later updates | Partially supported | [MEAS] transactions, 7702 and default code refused; [MEAS] HASCLAIM secp claims still accepted; ecrecover retirement depends on EIP-8151 (CFI) |
| H4 | Recovery with no ETH in the account | Supported within tested conditions (block validity); public-mempool admission not tested | [MEAS] sponsor-sent rotation; [SPEC] mempool drafts |
| H5 | ENS identity kept through migration and rotation | Supported within tested conditions (stand-in ENS) | [MEAS] owner and `addr` unchanged; lifecycle events not tested on real ENS |
| H6 | Recorded consent handled consistently across authority changes | Partially supported | [MEAS] recorded acceptance survives every change, including recovery from theft; unsubmitted ECDSA consent dies at migration; no retraction in ERC-8001 |
| H7 | Trust stays meaningful subject to validity, semantics and policy | Partially supported | [MEAS] records survive; [MEAS] gate follows the name, not the controller (as ERC-8107 states) |
| H8 | Recovery confidential until ordering | Dependent on proposed protocol changes | [REPRO] EIP-8209 needs proof frames in reveals and a commitment over claims |
| H9 | Mechanism changes without every application changing its identity model | Partially supported | [MEAS] address-keyed state continues; ECDSA-signature applications must change (EIP-8151) or keep accepting a retired key (without it) |
| H10 | Mixed mechanisms in one ERC-8001 workflow | Supported within tested conditions (errata); partially for the Final reference | [MEAS] EOA, PQ, recovered PQ, ERC-1271, EIP-7702 |

## Phases and experiments

| Phase | Experiment | Status | Evidence | Document |
|---|---|---|---|---|
| 0 | Protocol baseline | Done | [SPEC] revisions pinned | protocol-baseline.md |
| 1 | Repository audit, reuse matrix | Done | [REPRO] where re-run | repository-audit.md |
| 2 | Continuity model and predicates | Done | — | authority-model.md |
| 3 | End-to-end migration | Done | [MEAS] | account-migration.md |
| 4 | Legacy compatibility, stages A–D | Done for 14 behaviours; ERC-2098, ERC-5267 by specification only | [MEAS], [SIM], [SPEC] | legacy-compatibility.md |
| 5 | 8001-A migration before proposal | Done | [MEAS] | erc8001-consent-continuity.md |
| 5 | 8001-B migration after proposal | Done | [MEAS] | 〃 |
| 5 | 8001-C migration after acceptance | Done | [MEAS] | 〃 |
| 5 | 8001-D rotation | Done | [MEAS] | 〃 |
| 5 | 8001-E recovery during coordination | Done | [MEAS] | 〃 |
| 5 | 8001-F mixed environments | Done (vendored and errata) | [MEAS] | 〃 |
| 5 | 8001-G validation semantics | Done | [MEAS], [SPEC], [MODEL] | 〃 |
| 6 | 8107-A migration | Done | [MEAS] | erc8107-trust-continuity.md |
| 6 | 8107-B rotation | Done | [MEAS] | 〃 |
| 6 | 8107-C endorser migration | Done | [MEAS], [SIM] | 〃 |
| 6 | 8107-D recovery | Done | [MEAS] | 〃 |
| 6 | 8107-E ENS lifecycle | **Partial**: addr change, reassignment [MEAS]; expiry, re-registration [MODEL]; grace, renewal, wrapped, emancipated **not run** (need mainnet ENS fork) | | 〃 |
| 6 | 8107-F execution-time trust | Done | [MEAS] | 〃 |
| 6 | 8107-G trust policy layers | Done | [SPEC] | 〃 |
| 7 | Integrated workflow, 11 cases | Done | [MEAS] | integrated-coordination.md |
| 8 | Sponsored zero-ETH recovery | Done (blocks); mempool **not run** | [MEAS], [SPEC] | sponsored-recovery.md |
| 9 | Confidential recovery, models A–E | A, B [MEAS]; C, D [REPRO]; E **not run** (analysis) | | confidential-recovery.md |
| 10 | TLA+ models | Done: 16 configurations | [MODEL] | formal-verification.md |
| 11 | EELS | Done | [MEAS] | cross-client-results.md |
| 11 | geth | Done: replay of all 23 fixtures, unmodified lightclient fork | [MEAS] | 〃 |
| 11 | Nethermind | **Not run** | — | 〃 |
| 12 | Economics | Done for 17 steps on devnet-0 | [MEAS] | economic-analysis.md |
| 3 | EIP-8585 codeless migration (added 2026-12-31) | Done: text analysis, Foundry simulation, and EELS devnet-0 with our EIP-8585 patch (21 tests); independent client **not run** (none exists) | [SPEC], [SIM], [EELS] | eip-8585-codeless-migration.md |
| 13 | Gap analysis | Done: G1–G9 | [SPEC], [MEAS] | standards-gap-analysis.md |

## Dependencies

| Dependency | State on 2026-12-20 | Blocks |
|---|---|---|
| EIP-8151 in Hegotá | CFI, not SFI | H3 in full; legacy ecrecover retirement |
| EIP-8141 c1f411a6 client implementations | EELS devnet-0 implements an older revision; no client at c1f411a6 with set-delegate | Exact current-revision measurement |
| EIP-8209 | Draft, not in EIP-8081, no client. 2026-12-22: both needed changes merged (EIPs#13000) | H8 |
| Public frame mempool rules | Draft (EIPs#12991); geth fork restricts public frames to self-payment | H4 mempool part |
| Mainnet ENS fork (`MAINNET_RPC_URL`) | Not available here | 8107-E lifecycle |
| Nethermind build with devnet-0 rules | Not available as a fixture runner | Third client |
