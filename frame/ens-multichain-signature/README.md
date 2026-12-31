# One ENS signature on five chains

Should the default account of EIP-8141 add the chain ID to the message that a key signs for `isValidSignature`
([ethereum/EIPs#13025](https://github.com/ethereum/EIPs/pull/13025))? This tests what that would do to an app that uses one
signature on several chains on purpose. ChinmayGopal931 found the case and
[reported it there](https://github.com/ethereum/EIPs/pull/13025#issuecomment-8252294413); this is an independent reproduction.

```sh
./run.sh    # needs Foundry and network access; sends no transaction
```

`setNameForAddrWithSignature` in the ENS
[L2ReverseRegistrar](https://github.com/ensdomains/ens-contracts/blob/staging/contracts/reverseRegistrar/L2ReverseRegistrar.sol) signs
a list of chains. The script calls the deployed contract, `0x0000000000D8e504002cC26E3Ec46D81971C1664`, with `eth_call` on each chain
and uses a state override to give the account its code. `results.log` is our output of 2026-12-31: 26 checks, all as expected.

| Signature | Base | OP | Arbitrum | Linea | Scroll |
|---|---|---|---|---|---|
| Account without code, one signature | ok | ok | ok | ok | ok |
| Message of #13025 (head `d41c0de8`), the same signature | ok | ok | ok | ok | ok |
| Message of #13025, wrong key | rejected | rejected | rejected | rejected | rejected |
| Chain ID added, signature made for Base | ok | **rejected** | **rejected** | **rejected** | **rejected** |
| Chain ID added, a signature for each chain | ok | ok | ok | ok | ok |

"Rejected" is ENS's `InvalidSignature()`. An RPC error counts as a failed check, not as a rejection.

## Limits

- `StandIn.sol` replaces the default code. It checks one fixed ECDSA key and has no Keystore, authenticator or proof frame. Only the
  signed message is that of the EIP; the script checks its format against the EIP's test case.
- ENS calls `isValidSignature` for an account with code and does not use `ecRecover` for it. The test says nothing about `vouch`.
- It shows that such an app exists, not how many there are. The opposite case, an app whose hash does not name its chain by
  mistake, is in [`../geth/eips-13025-vouch`](../geth/eips-13025-vouch) (Safe v1.1.1).
