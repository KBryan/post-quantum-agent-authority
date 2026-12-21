# Phase 11: cross-client reproduction

## 1. Clients and evidence class

| Client | Revision | Class | How run | Result |
|---|---|---|---|---|
| EELS `devnets/hegota/0` | `f3ca78c8393dc172aa26a4bce905dd209c48f240` | Unmodified upstream development branch | `uv run fill … --fork Bogota` (via `frame/continuity/run.sh`) | 23/23 fixtures filled; 174/174 expectations; self-test 174/174 |
| geth `lightclient/go-ethereum` | `52f72c8db8fba23c9884974cbbed26e05f43e2c7` (2026-12-19) | Unmodified upstream development fork | `go build ./cmd/evm` (Go 1.27.3), `evm blocktest <fixture>` | **23/23 pass** |
| Nethermind | — | — | Not run | — |
| Foundry/revm | `forge` in `contracts/` | Simulation (no EIP-7851/8151) | `forge test --match-contract No8151Counterfactual` | 9/9 (counterfactual) |
| Repository's patched EELS (c1f411a6 + EIP-8209) | earlier session | Locally modified | `frame/commit_reveal.py` | reproduction only: identical JSON |

No locally patched client produced any result about migration, sponsored recovery or applications. The patched
EELS was used only to re-run the earlier EIP-8209 study, and its results are labelled as such.

## 2. What agreement covers

`evm blocktest` imports every block of a fixture, checks that blocks marked invalid are rejected and the rest are
valid with the fixture's header (state root, receipts root, gas used, block access list hash), then compares the
post-state and `lastblockhash`. So geth agreeing means:

| Comparison | Covered? |
|---|---|
| Transaction acceptance (validity) | Yes: refused transactions (legacy type after migration, default-code frame, old key, expired rotation) are refused by both |
| Execution results | Yes: post-state, including every probe slot (each application outcome) |
| Gas accounting | Yes: header `gasUsed` and receipts root (per-transaction cumulative gas) |
| Account state transitions | Yes: code `0xef0101 ‖ wallet`, wallet slots, nonces, balances |
| Proof verification interface | Yes, at devnet-0 encoding (secp256k1 and leanSPHINCS claims) |
| Receipts | Yes, through the receipts root (status, cumulative gas, logs); whether frame receipts enter the root was not checked |
| Mempool admission | **No** |
| Application state | Yes, through post-state storage |

Per-test `lastblockhash` and geth's state roots: `frame/results/continuity/lastblockhash.json`,
`geth-blocktest.json`.

## 3. Nethermind: why not run

- The official image available locally, `nethermindeth/nethermind:master-71667a0`, was built on 2026-12-04, before
  several devnet-0 pieces (e.g. EIP-8151 pool limits, #17088) were merged; whether it implements devnet-0's
  EIP-8141 encoding was not established.
- The repository's Nethermind harness (`frame/nethermind_engine.py`) feeds EELS-built blocks through the Engine
  API on its own chainspec and genesis. Converting this study's 23 fixtures (each with its own pre-state of 12
  contracts and ~15 accounts) is a separate piece of work, not attempted.
- The repository's earlier `PqaaLeanAccount` results include Nethermind (111/111), but under c1f411a6 rules, not
  devnet-0, and without migration.

Status: **not run**; recommended follow-up (§ findings).

## 4. Matrix

Machine-readable: [matrices/cross-client.csv](matrices/cross-client.csv).

| Experiment | EELS devnet-0 | geth 52f72c8 | Nethermind | Foundry [SIM] |
|---|---|---|---|---|
| Account lifecycle (stages A–D) | pass | pass | not run | partial (counterfactual) |
| Refused after change (6 cases) | pass | pass | not run | — |
| Sponsored zero-ETH recovery | pass | pass | not run | — |
| Mixed authorisation (vendored, errata) | pass | pass | not run | 7702 control |
| Trust-gated workflow (11 cases) | pass | pass | not run | — |
| Proposer continuity | pass | pass | not run | — |
| Lifecycle costs | pass | pass (same gas) | not run | — |
