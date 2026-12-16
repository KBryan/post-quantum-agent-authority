# Architecture B gas study: raw results at `fb98f88`

Machine: 15 cores, 24 GiB, macOS 26.6.2.

Toolchain: Foundry `forge 1.10.1`, solc 0.8.30, `via_ir`, 10,000 optimizer runs, `evm_version = osaka`.

Mode: local, with the ENS stand-in (`contracts/test/utils/EnsStandIn.sol`). The fork mode was not run.

| File | Command (from `contracts/`) |
|---|---|
| (build) | `forge build --force`. A clean build is required: incremental artefacts once reported a 15,695-byte account where the clean build gives 16,624 |
| `forge-isolate.txt`, `arch-b-isolate.csv` | `ARCH_B_GAS=1 forge test --match-contract ArchBGasStudy --isolate -vv --gas-limit 9223372036854775807`. The CSV is the `ARCHB` lines of the output with a header added |
| `forge-no-isolate-control.txt` | The same command with `--no-isolate`. This is a control only: it excludes intrinsic gas, and state stays warm within each test |

A second `--isolate` run at the same commit gave identical `ARCHB` lines.

CSV columns:

| Column | Meaning |
|---|---|
| `mode` | `standin` or `fork` |
| `step` | The step, as in `docs/research/arch-b-gas-study.md` §1 |
| `index` | The pseudonym index; for R4, the batch size k |
| `gas_total_used` | `vm.lastCallGas().gasTotalUsed` |
| `gas_refunded` | The refund counter |

What an isolated `gasTotalUsed` includes:

- for a state-changing call, a transaction's gas: intrinsic gas, the calldata floor and cold state;
- for a view call, execution only, with cold state.

A probe established this (study §4.1).
