# Post-quantum authority continuity on Ethereum

Research study, written 2026-12-20 on branch `research/pq-authority-continuity` (from `main` at `6f7da20`).
Research only: nothing was sent to a public network, no real keys or funds were used, and nothing here has
been posted or merged. The drafts in [drafts/](drafts/) are for human review.

**Question.** When an existing Ethereum account moves from ECDSA to post-quantum authorisation, what carries
over? The address, the assets, the ENS name, the ERC-8001 consent and the ERC-8107 trust are each tested
separately, and so is what each guarantee rests on: the protocol, the wallet, the application or governance.

**Disclosure.** The repository's author is an author of ERC-8001 and ERC-8107. Both are used here as case
studies and are assessed with the same rigour as the protocol EIPs. Findings that hold for any application
are kept apart from findings about these two standards ([findings.md](findings.md) §3).

## Start here

| Reader | Document |
|---|---|
| Anyone | [community-summary.md](community-summary.md): the result in plain terms |
| Decision maker | [executive-summary.md](executive-summary.md) |
| Researcher | [findings.md](findings.md), then [research-paper.md](research-paper.md) |
| Reproducer | [reproduction.md](reproduction.md) |
| Status of every hypothesis and experiment | [tracking.md](tracking.md) |

## Documents

| File | Phase | Content |
|---|---|---|
| [tracking.md](tracking.md) | all | Hypotheses, experiments, dependencies, statuses |
| [protocol-baseline.md](protocol-baseline.md) | 0 | Revisions, statuses, Hegotá classification, client state; [matrices/protocol-dependency.csv](matrices/protocol-dependency.csv) |
| [repository-audit.md](repository-audit.md) | 1 | Reuse matrix of the repository's earlier work |
| [literature-review.md](literature-review.md) | 0–1 | Primary sources and how they bear on the question |
| [research-methodology.md](research-methodology.md) | all | Environments, evidence classes, harness design, self-test |
| [authority-model.md](authority-model.md) | 2 | `S(t) = (A,B,D,K,R,I,T,C,N)`, continuity predicates, transitions |
| [account-migration.md](account-migration.md) | 3 | End-to-end migration on EELS devnet-0, atomicity, receipts |
| [eip-8585-codeless-migration.md](eip-8585-codeless-migration.md) | 3 (added 2026-12-31) | Second migration path: EIP-8585 keystore accounts without code; run on EELS with our patch |
| [legacy-compatibility.md](legacy-compatibility.md) | 4 | Stages A–D; [matrices/account-compatibility.csv](matrices/account-compatibility.csv) |
| [erc8001-consent-continuity.md](erc8001-consent-continuity.md) | 5 | 8001-A to 8001-G; [matrices/consent-continuity.csv](matrices/consent-continuity.csv) |
| [erc8107-trust-continuity.md](erc8107-trust-continuity.md) | 6 | 8107-A to 8107-G; [matrices/trust-continuity.csv](matrices/trust-continuity.csv) |
| [integrated-coordination.md](integrated-coordination.md) | 7 | Trust-gated ERC-8001 workflow, 11 cases |
| [sponsored-recovery.md](sponsored-recovery.md) | 8 | Zero-ETH recovery after compromise |
| [confidential-recovery.md](confidential-recovery.md) | 9 | Models A–E |
| [formal-verification.md](formal-verification.md) | 10 | TLA+ models, 16 TLC configurations |
| [cross-client-results.md](cross-client-results.md) | 11 | EELS, geth, Nethermind; [matrices/cross-client.csv](matrices/cross-client.csv) |
| [economic-analysis.md](economic-analysis.md) | 12 | Gas of every lifecycle step; [costs.csv](../../../frame/results/continuity/costs.csv) |
| [standards-gap-analysis.md](standards-gap-analysis.md) | 13 | Gaps G1–G9, ten fields each |
| [findings.md](findings.md) | — | Findings F1–F14, hypotheses H1–H10, the 18 research questions |
| [limitations.md](limitations.md) | — | What the evidence does not show |
| [reproduction.md](reproduction.md) | — | Commands, revisions, expected output |
| [references.md](references.md) | — | Primary sources with revisions |
| [research-paper.md](research-paper.md) | — | The study as one paper |
| [community-summary.md](community-summary.md) | — | Accessible summary |
| [drafts/magicians-post.md](drafts/magicians-post.md) | — | Draft Ethereum Magicians post (not posted) |
| [drafts/github-comments.md](drafts/github-comments.md) | — | Draft GitHub comments (not posted) |

## Code and results

| Path | Content |
|---|---|
| `frame/continuity/test_authority_continuity.py` | EELS harness: 7 test functions, 23 fixtures, 174 probe expectations |
| `frame/continuity/run.sh`, `extract.py`, `selftest.py`, `build_contracts.py` | Fill, extract, self-test, contract build |
| `contracts/test/continuity/` | Fixture contracts, the trust-gated coordinator, the no-EIP-8151 counterfactual (Foundry) |
| `formal/authority-continuity/` | TLA+ modules, configurations, TLC output |
| `frame/results/continuity/` | Expectations, block receipts, costs, geth replay, self-test, fixture hashes |

## Evidence classes

Each claim carries one of: **[REPRO]** previously reproduced, **[MEAS]** newly measured, **[SPEC]**
specification-derived, **[MODEL]** formally modelled (bounded), **[SIM]** experimentally simulated (a
counterfactual environment), **[INCONC]** inconclusive. Guarantees are attributed to a layer:
**protocol**, **wallet**, **application** or **governance/user**.
