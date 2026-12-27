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

**Amsterdam changes nothing here** (2026-12-27): run with `--evm-version amsterdam`, all 20 rows, and the 15
of §1a, are identical to the Osaka ones. Verification hashes through a precompile and writes no state.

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

## 2. End-to-end receipts on a mainnet fork (`fork-receipts-osaka.csv`, `fork-receipts-amsterdam.csv`)

```
python3 bench/receipts.py mainnet --rpc $ARCHIVE_RPC    # writes both files
python3 bench/receipts.py sepolia --rpc $SEPOLIA_RPC    # checks anvil's prices against our Sepolia transactions
```

Taken on 2026-12-27 with the assembly verifier and the current `PQAuthorityAccount`. A second run gave
identical files. Amsterdam reaches mainnet on 2027-01-26; quote the Osaka figures only for dates before that.

- Fork: Ethereum mainnet block **26,535,569**, under Osaka rules (anvil `bpo2`) and Amsterdam rules
  (anvil `amsterdam`). The signatures are the same under both. It needs an archive RPC.
- `execute`: a 1-wei transfer from a master key to `0x…dEaD`. `approveTyped`: a master-key approval of a
  six-word message. An approval through an agent grant costs more: it also updates the grant's budget and
  writes a second new approval slot, about 98k more state gas under Amsterdam. That case is not in the files.
- **First and later use of a word.** The bitmap holds 256 leaves per word. The first signature in each word
  writes a new storage slot; the next 255 update it. The same signed call is measured both ways, by setting
  the word by hand. A new slot costs 17,100 gas more under Osaka and 97,920 more under Amsterdam.
- `calldata_floor`: `21000 + 10·(zero_bytes + 4·nonzero_bytes)` under Osaka (EIP-7623),
  `15000 + 64·bytes` under Amsterdam (EIP-2780 base, EIP-7976). A transaction pays at least the floor.

| H10 transaction | Osaka, first / later | Amsterdam, first / later |
|---|---|---|
| `execute`, W2 | 238,001 / 220,901 | 349,080 / 349,080 (floor) |
| `execute`, **W4** | 272,482 / 255,382 | **357,202 / 259,282** |
| `execute`, W8 | 1,277,568 / 1,260,468 | 1,362,288 / 1,264,368 |
| `approveTyped`, W4 | 310,250 / 293,150 | 480,290 / 382,370 |
| Deployment | 3.49M | 24.70M |

**Under Amsterdam, W2 pays the calldata floor on every `execute`**, so W4 is about 90k cheaper for 255 of
every 256 leaves at H10. Under Osaka W2 was the cheaper of the two.

**Are anvil's Amsterdam prices right?** Sepolia has run Amsterdam since 2026-10-06. Replaying our two
transactions of 2026-12-06 on a fork of the block before each gives exactly the gas Sepolia charged:

| Transaction | anvil, Osaka | anvil, Amsterdam | Sepolia |
|---|---|---|---|
| Deployment | 3,487,396 | 24,695,132 | 24,695,132 |
| `execute` (H10/W4) | 267,869 | 349,889 | 349,889 |

`fork-execute-receipts.csv` is the earlier record (2026-12-01, Osaka rules, before the assembly verifier and
the check `execute` makes before its call). It gave 328,664 for H10/W4, first use. It is kept for history only.

## 3. Coordination flow (`Erc8001IntegrationTest::test_gas_profile`)

```
cd contracts && forge test --match-test test_gas_profile -vv --evm-version <osaka|amsterdam>
```

| Step | Osaka | Amsterdam |
|---|---|---|
| `proposeCoordination` with the PQ account's ERC-1271 standing approval | ≈ 266k | ≈ 955k |
| `acceptCoordination` with ERC-1271 standing approval | ≈ 159k | ≈ 415k |

Three participants. Both steps are dominated by ERC-8001's own storage: a proposal writes eight new slots and
an acceptance three. `approveTyped` is in §2.

**Correction (2026-12-27).** This table was labelled "excluding intrinsic". That was wrong: Foundry 1.10.1
isolates calls by default, so each step is charged as its own transaction, intrinsic gas and refunds
included. With `--no-isolate` the two steps measure 219,500 and 99,876 under Osaka, and 913,360 and 354,136
under Amsterdam.

Thanks to bind-then-verify, ERC-1271 checks cost a few `SLOAD`s. The PQ verification is paid
once, in `approveTyped`.
