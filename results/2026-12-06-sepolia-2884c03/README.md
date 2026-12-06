# Sepolia deployment of the ERC-1271 account (2026-12-06)

The steps of [`scripts/sepolia/README.md`](../../scripts/sepolia/README.md), run on Sepolia
(chain 11155111) at commit `2884c03`. Testnet only; the contracts are not audited.

## Result

| | |
|---|---|
| Account (`PQAuthorityAccount`) | [`0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF`](https://sepolia.etherscan.io/address/0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF) |
| Deployment | [`0x56af8124…1ee663`](https://sepolia.etherscan.io/tx/0x56af812412ef4f6942e0123955a0652c5299970d7d8afecb91fc3a01751ee663), block 12,284,327, 24,695,132 gas |
| Deployer | `0xF29b60d327205BEE5dFDCC8c221f6af3f426d6B1` |
| Master key | LMS H10/W4, `keyId` `0x972eff6a…547bcb` (`key-public.json`), 1,024 leaves |
| Source verified | Etherscan ("Pass - Verified"); Sourcify: `exact_match` for creation and runtime code |
| Smoke `execute` | [`0xef3ea05f…905d7d`](https://sepolia.etherscan.io/tx/0xef3ea05f840554f795f3c5d292cc1459352ef77f4fd9f0cdc3010ab10e905d7d), leaf 0, 349,889 gas, 2,512-byte signature |

**Checks** (all run against Sepolia):
- **The deployed code matches the build.** The runtime code is 15,695 bytes, like the local
  build. It differs only in the compiler's 7 immutable slots, which hold the chain ID
  (`0xaa36a7`), the account's address and its EIP-712 domain hashes.
- **The account holds the right key.** `masterKeyId()` returns the LMS key's `keyId`.
- **The smoke test passed** (`smoke.json`):
  - the LMS-signed `execute` succeeded;
  - `isNonceUsed(keyId, 0)` became `true`;
  - a replay of the same request reverts with `NonceUsed()`, decoded from the revert data.
- **The key store matches the chain.** Afterwards, `pqaa status` shows `next = 1` on the
  primary and the witness, with 1,022 leaves remaining.

## Sepolia's pricing differs from the rehearsal

The first deployment ran out of gas: [`0xed3fed40…9d6670`](https://sepolia.etherscan.io/tx/0xed3fed40070a74ac6554886b435e2fc76f947afb7b48dc3a18a45ddb1b9d6670),
status 0, all 4,533,614 gas used (`deploy-attempt1-out-of-gas.json`). Forge set that limit
from its local simulation, which applies Osaka rules (`evm_version = "osaka"`).

| Deployment gas | |
|---|---|
| Local anvil rehearsal (Osaka) | 3,487,396 |
| Forge's estimate (local simulation) | 4,533,614 |
| Sepolia node's `eth_estimateGas` | 24,892,292 |
| Used on Sepolia | 24,695,132 |

Sepolia's blocks carry `blockAccessListHash` (EIP-7928), so Sepolia runs a fork after Osaka.
The jump in contract-creation cost is consistent with the state-creation repricing of EIP-8037;
this was not checked against a fork announcement. The second deployment used
`--skip-simulation`, so the node estimated the gas, and succeeded. The smoke `execute` also
costs more than in the rehearsal: 349,889 against 259k–276k.

The failed attempt cost about 0.000000005 ETH and used the deployer's nonce 0.

## Deviations from the runbook

- **The witness is on the same disk as the primary**, in a separate folder outside the
  checkout. No second disk was available. That does not meet A-MONO's failure-domain
  independence (`docs/authority-properties.md` §2). Acceptable for this testnet key; it must
  not be repeated for a key that matters.
- **Deployment used `--skip-simulation`**, for the reason above. The runbook now says so.

## Files

- `env.txt`: the commit, tool versions, the Sepolia client, and each transaction with its
  block, time, status and gas.
- `deploy-run-latest.json`: forge's record of the deployment.
- `deploy-attempt1-out-of-gas.json`: forge's record of the failed first attempt.
- `smoke.json`: the smoke test's output.
- `key-public.json`: the LMS key's public parameters. No private material.
