# Gas benchmarks

All numbers are produced by code in this repo. Toolchain: Foundry `forge 1.10.1`, solc 0.8.30,
`via_ir`, optimizer 10,000 runs, `evm_version = osaka`.

## 1. Verification matrix (`verify-matrix.csv`)

```
cd contracts && forge test --match-contract GasBench -vv --gas-limit 9223372036854775807
```

(The raised `--gas-limit` is the test runner's per-test cap: the benchmark signs 640 times.)

Verification only: `LmsVerifier.verifySingleLevel`, L = 1, 32-byte message, 32 signatures per
cell. Gas is measured inside the harness call, around the library call only
(`LmsHarness.verifySingleLevelGas`). It excludes ABI decoding, the call, intrinsic and calldata
gas. Synthetic keys (only the signing leaf is real) do exactly the same verification work as full
keys, which makes H20/H25 cells feasible.

The cost of one signature is set by its chain-hash count: the sum over the `p` Winternitz digits
of `2^w − 1 − digit`, which depends on the message digest `Q`. Each row reports the count (mean and
maximum over the samples) and a least-squares fit `gas = fit_base_gas + fit_gas_per_hash × hashes`.
The fit predicts the cost of any signature from its hash count, which the signer knows before
signing. Every row fits about 287 gas per hash: 184 for the `STATICCALL` to the SHA-256
precompile (100 warm access, 84 for a 55-byte input) and the rest for the loop around it.

**Correction (2026-12-04).** Earlier versions of this file measured from the calling test
contract. That figure also charged the test contract's memory expansion when it ABI-encoded the
arguments, which grew with everything the test signer had allocated before, and inflated every row
(for example H25/W1: 591k measured from the caller against 327k inside the call). The
verifier has also since moved its digit, checksum, chain and Merkle loops to assembly
(`contracts/test/LmsDifferential.t.sol` checks it against the previous verifier, kept as
`contracts/test/utils/LmsVerifierReference.sol`). Measured inside the call, H5/W2 averaged 196k
before that rewrite and 93k after it.

## 1a. SHA-256/192 verification matrix (`verify-matrix-n24.csv`, test-only)

```
cd contracts && forge test --match-contract GasBenchN24 -vv --gas-limit 9223372036854775807
```

The method is that of §1, applied to the test-only `contracts/test/utils/LmsVerifierN24.sol`
(RFC 9858 `LMS_SHA256_M24_H*` × `LMOTS_SHA256_N24_W2/W4/W8`; W1 has no independent check and is
left out). Signatures come from the synthetic-key `LmsTestSignerN24`, and each must verify.
Every cell is 19–24% below the N32 row with the same height and W, and the cost per hash is the
same 286–287 gas. Context and the security trade-off: `docs/pq-scheme-evaluation.md` §6.1.
Nothing in `contracts/src` uses these parameter sets.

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
- **These receipts predate the assembly verifier** (2026-12-04), so their verification share is
  higher than today's. They have not been re-recorded yet: that needs an RPC (see below).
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
| `approveTyped` (PQ verify + leaf + scope proof + approval write) | ≈ 0.33–0.36 Mgas (see `execute` rows; measured before the assembly verifier) |

Thanks to bind-then-verify, ERC-1271 checks cost a few `SLOAD`s. The PQ verification is paid
once, in `approveTyped`.
