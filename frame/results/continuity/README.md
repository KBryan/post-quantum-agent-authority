# Authority continuity results

Recorded 2026-12-20 with `frame/continuity/` on EELS `devnets/hegota/0` `f3ca78c8` (unmodified), fork `Bogota`.
Analysis: [docs/research/pq-authority-continuity/](../../../docs/research/pq-authority-continuity/README.md).

| File | Content |
|---|---|
| `summary.json` | EELS commit, 23 fixtures, 174/174 expectations, fill summary |
| `expectations.json` | Every probe check: test, block, label, expected and observed outcome and return word |
| `blocks.json` | Every block: label, transactions, receipt gas, header gas, frame receipts (status, gas, state gas), data sizes |
| `costs.csv` | The `COST` blocks of `test_lifecycle_costs`, one transaction each |
| `selftest.json` | Each expectation inverted: 174/174 detected as a probe-storage mismatch |
| `geth-blocktest.json` | `evm blocktest` on `lightclient/go-ethereum` `52f72c8` (unmodified): 23/23 pass, state roots |
| `lastblockhash.json` | Each fixture's `lastblockhash` and `_info.hash` |
| `fixtures.sha256` | SHA-256 of the fixture files (26 MB, not committed; the files embed a source URL with line numbers) |
| `manifest/` | Per-test manifest written by the harness: block labels, probe slots, addresses |
| `eels-commit.txt` | EELS commit used |

Gas is devnet-0 gas (older EIP-8141 revision than `c1f411a6`) and is not comparable with
`frame/results/lean-account/`.

## Reproduce

See [reproduction.md](../../../docs/research/pq-authority-continuity/reproduction.md) §1–2.
