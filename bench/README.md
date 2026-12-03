# Gas benchmarks

All numbers are produced by code in this repo. Toolchain: Foundry `forge 1.10.1`, solc 0.8.30,
`via_ir`, optimizer 10,000 runs, `evm_version = osaka`.

## 1. Verification matrix (`verify-matrix.csv`)

```
cd contracts && forge test --match-contract GasBench -vv
```

Verification only (`LmsVerifier.verifySingleLevel` through an external harness call), L = 1,
32-byte message, 8 signatures per cell. The harness call includes ABI-decoding of the signature,
but not intrinsic or calldata gas. Synthetic keys (only the signing leaf is real) do exactly the
same verification work as full keys, which makes H20/H25 cells feasible.

## 2. End-to-end receipts on a mainnet fork (`fork-execute-receipts.csv`)

```
anvil --fork-url $RPC --fork-block-number 26535569 --port 8547
cd contracts && BENCH_PK=<anvil test key 0> \
  forge script script/BenchFork.s.sol --rpc-url http://127.0.0.1:8547 --broadcast --slow
```

- Fork: Ethereum mainnet block **26,535,569** (hardfork reported by anvil: `Bpo2`, i.e. Fusaka
  BPO2; block gas limit 60M). Taken on 2026-12-01.
- Each row is one real `execute` transaction from a master key: a 1-wei transfer to `0x…dEaD`,
  first use of the bitmap word (cold `SSTORE` 0→1), and a cold target.
- `eip7623_floor` is `21000 + 10·(zero_bytes + 4·nonzero_bytes)`. Every PQAA transaction is above
  the floor, so execution cost, not calldata, dominates.
- These receipts predate the gas check that `execute` now makes immediately before its call.
  Measured in-EVM on the same tests, that check adds about 500 gas per `execute`. The receipts
  were not re-recorded, because re-forking the block needs an archive RPC.
- **Reproducibility caveat:** re-forking a past block needs an archive RPC. The public endpoint
  used here only serves recent state. Any archive endpoint reproduces these numbers exactly.

## 3. Coordination flow (from `Erc8001IntegrationTest::test_gas_profile`, in-EVM, excluding intrinsic)

| Step | Gas |
|---|---|
| `proposeCoordination` with the PQ account's ERC-1271 standing approval | ≈ 266k (dominated by ERC-8001 storage) |
| `acceptCoordination` with ERC-1271 standing approval | ≈ 159k |
| `approveTyped` (PQ verify + leaf + scope proof + approval write) | ≈ 0.33–0.36 Mgas (see `execute` rows) |

Thanks to bind-then-verify, ERC-1271 checks cost a few `SLOAD`s. The PQ verification is paid
once, in `approveTyped`.
