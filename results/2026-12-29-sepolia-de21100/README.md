# Sepolia redeployment of the ERC-1271 account (2026-12-29)

The account of [2026-12-06](../2026-12-06-sepolia-2884c03/README.md) has a `CALL_OVERHEAD` of 14,500, too low for calls with value
under Amsterdam, which Sepolia runs ([`ethereum-foundations.md`](../../docs/ethereum-foundations.md) §4). It cannot be upgraded, so the fixed
account was deployed beside it, at commit `de21100`. Testnet only; the contracts are not audited. The local date was 2026-12-29; the
transactions are of 2026-12-30 UTC.

## Result

| | |
|---|---|
| Account (`PQAuthorityAccount`) | [`0xD84Ed9ffE4116808706075fd7b781471EB2176A9`](https://sepolia.etherscan.io/address/0xD84Ed9ffE4116808706075fd7b781471EB2176A9) |
| Replaces | [`0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF`](https://sepolia.etherscan.io/address/0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF), which still exists and still works for calls without value |
| Deployment | [`0x5213781f…f83fcd`](https://sepolia.etherscan.io/tx/0x5213781f9220307405ca3cb5c1bb11b6f00e36584ca04bdf0201230713f83fcd), block 12,439,902, 24,695,132 gas |
| Deployer | `0xb1B147B42Ab3cCB007D5b131BeBD428121d04D5E`; it only pays the gas |
| Master key | The same LMS H10/W4 test key as before, `keyId` `0x972eff6a…547bcb` ([`key-public.json`](../2026-12-06-sepolia-2884c03/key-public.json)) |
| Source verified | Etherscan ("Pass - Verified"), submitted separately because Sourcify's forward was refused (its daily limit); Sourcify: `exact_match` for creation and runtime code |
| Smoke `execute` | [`0x3e2c6a1d…321586`](https://sepolia.etherscan.io/tx/0x3e2c6a1dc01fb0cde28e94c0e8c30a1858b6c841d1f19b9bb86ca5d97a321586), leaf 1, 324,110 gas, 2,512-byte signature |

**Checks** (all against Sepolia):
- **The fix is in place.** `CALL_OVERHEAD()` returns 20,000.
- **The deployed code matches the build.** The runtime code is 15,695 bytes and differs from the local build only in its 7 immutable slots.
- **The account holds the right key.** `masterKeyId()` returns the LMS key's `keyId`.
- **The smoke test passed** (`smoke.json`): the LMS-signed `execute` succeeded, leaf 1 became used, and a replay reverted.
- **The key store matches the chain.** `pqaa status` shows `next = 2` on the primary and the witness, with 1,021 leaves remaining.

## Limits

- The smoke test calls with no value, so it does not exercise the case the fix is for. The contract tests do, under Osaka and Amsterdam rules
  (`test_relayer_cannot_burn_leaf_with_value_delegated_eoa`).
- The two accounts share one LMS key. Each leaf is signed once, whichever account it is for, because both use the same key store.
- The witness is still on the same disk as the primary, as on 2026-12-06. This is acceptable only for this testnet key.

## Files

- `env.txt`: the commit, tool versions, and each transaction with its block, time, status and gas.
- `deploy-run-latest.json`: forge's record of the deployment.
- `smoke.json`: the smoke test's output.
