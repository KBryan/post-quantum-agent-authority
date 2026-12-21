# Phase 1: repository audit and reuse matrix

Read on 2026-12-20 at `main` `6f7da20`. "Re-run here" means executed again in this study, on this date,
with its output compared to the recorded one.

## 1. Reuse matrix

| Existing work | Where | State before this study | Re-run here | Used by this study | Needs revision because |
|---|---|---|---|---|---|
| `PqaaLeanAccount` (leanSPHINCS operational key, recovery key in code, sponsor-sent rotation) | `frame/yul/lean_account.yul`, `docs/sponsor-sent-rotation-design.md`, `frame/results/lean-account/` | 111/111 on EELS + Nethermind; geth pool 30/30 (recorded 2026-12-20) | No (needs a Nethermind chainspec; see limitations) | **Design reused**: rotation digest over (tag, chain id, account, epoch, new key, deadline), sponsor-sent submission, operational key cannot rotate | Written for c1f411a6 rules on patched EELS, which lack set-delegate; it cannot be the delegate of a migrated EOA there. Re-expressed in the Op DSL for devnet-0 |
| `PqaaProofAccount`, `PqaaFrameAccount*`, `PqaaClaimAccount*` (LMS) | `frame/yul/` | Measured in phases 5–9 | No | Not used | LMS is stateful; leanSPHINCS is the scheme EIP-8141 ships as a protocol verifier |
| Hidden rotation with EIP-8209 | `frame/commit_reveal.py`, `docs/hidden-rotation-study.md` | 22/22 scenarios, 85/85 steps | **Yes: identical JSON** (patched EELS with the EIP-8209 patch) | Phase 9, models C and D | None; findings still apply to EIP-8209 `cae82202` |
| `LeanRotation.tla` | `tla/` | 12 configurations recorded | **Yes: 11 of 12 identical** (not `LR_Safe_L`, 14 M states) | Phase 10 reuses its result (reorgs and deadlines) instead of re-modelling them | — |
| Sponsor-as-sender recovery against the draft pool rules | branch `research/sponsor-as-sender`, `frame/results/sponsor-sender/` | Passed its rules (recorded) | No | Phase 8 (mempool argument) | Pool rules still draft |
| ERC-8001 errata | `contracts/errata/erc8001/`, `docs/erc-8001-errata.md` | ERCs#2258 open | Built and used | 8001-F, counterfactual | — |
| Vendored ERC-8001 and ERC-8107 references | `contracts/external/` | Byte-identical to ERCs `5b768841` (checked here) | Built and used | Phases 5–7 | — |
| ENS stand-in | `contracts/test/utils/EnsStandIn.sol` | Used by the Chaum studies | Used | Phases 6–7 | No expiry, registrar or NameWrapper |
| Phase 9 identity matrices, proof replacement | `docs/phase9-*.md` | Merged | No | Background for transaction identity under proof replacement | — |
| Assurance ledger and labels `[SPEC] [PAPER] [MC] [TEST] [INSP] [ASSUMED] [PROOF]` | `docs/assurance-ledger.md` | — | — | Not extended: this study's evidence stays in its own directory | — |
| EELS harness conventions (`execution_testing`, `fill`) | `frame/README.md` | — | Smoke test of upstream 7851 migration tests: 82 passed, 33 skipped | Phases 3–8 | — |
| geth harness | `frame/geth/` | Go tests calling the pool | No | Superseded for this study by `evm blocktest` replay of fixtures | — |
| Nethermind harness | `frame/nethermind_engine.py` | Engine API, its own chainspec | No | Not used (see cross-client-results.md) | Would need conversion of 23 fixtures to its genesis |

## 2. Missing infrastructure that this study built

| Built | Path |
|---|---|
| EELS harness for migration with application state, on unmodified devnet-0 | `frame/continuity/test_authority_continuity.py` |
| Probe pattern: every application outcome stored and checked in post-state | same file, `PROBE` |
| Harness self-test (each expectation inverted must fail with a storage mismatch) | `frame/continuity/selftest.py` |
| Extraction of receipts, frame receipts and costs | `frame/continuity/extract.py` |
| Fixture contracts (ERC-20 with permit, ERC-721, ERC-1155, ecrecover app, SignatureChecker app, ERC-1271 owner wallet) | `contracts/test/continuity/ContinuityFixtures.sol` |
| Trust-gated ERC-8001 coordinator (application policy, not part of either standard) | `contracts/test/continuity/TrustGatedCoordination.sol` |
| Counterfactual without EIP-8151 | `contracts/test/continuity/No8151Counterfactual.t.sol` |
| Lifecycle model | `formal/authority-continuity/` |

## 3. Superseded assumptions

- *"A migrated EOA cannot be built on the repository's EELS."* True of the c1f411a6-patched tree (no
  set-delegate), not of upstream `devnets/hegota/0`, which implements set-delegate, EIP-7851 and EIP-8151.
- *"geth can only be exercised through Go tests."* `evm blocktest` from the lightclient fork replays this
  study's EELS fixtures unchanged.
- Gas figures recorded for `PqaaLeanAccount` (e.g. 289,608 for a transfer) are under c1f411a6 rules and are
  not comparable with this study's devnet-0 figures (§ economic-analysis).
