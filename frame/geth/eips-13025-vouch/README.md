# Relayed `vouch` of EIPs#13025 in go-ethereum

Tests of the relayed `vouch(bytes32,bytes32,bytes)` call that [ethereum/EIPs#13025](https://github.com/ethereum/EIPs/pull/13025)
adds to the default account of EIP-8141, at head `c3455b40`. They run in go-ethereum's `hegota-devnet-1` branch
(commit `137e737c`) with a patch of ours. This is an experiment, not a client implementation.

```sh
./run.sh                               # clones geth, applies the patch, runs the tests; needs git and Go
./check_bytecode.py /path/to/solc      # optional: rebuilds the test contracts, needs solc 0.8.26
```

`results.log` is our output: 98 checks, all as expected.

## Results for the current format

The key signs `keccak256(0x1900 || account || selector || key || value)`. The message matches the EIP's test case.

| Question | Result |
|---|---|
| Vouch signed on chain 1, sent on chain 2, same key on both: accepted? | yes |
| Token pulled on chain 2 if its `permit` names the chain | no |
| Token pulled on chain 2 if its `permit` does not name the chain | **yes** |
| ERC-1271 signature accepted as a vouch (5 candidate hashes) | no |
| Vouch signature accepted by `isValidSignature` (same 5 hashes) | no |
| Vouch signed for another account of the same key | rejected |
| Relayer changes the value, or clears the vouch, with the original signature | rejected |

The cross-chain cases are the lines `chain 2, ...` in `results.log`, under `selector_key_value`. `TestRelayedVouch`
runs the same cases against three other designs. The two whose signed message has the chain ID, through the EIP-712
digest of [#12993](https://github.com/ethereum/EIPs/pull/12993), reject the replayed vouch.

## Reading the tests

- `core/vm/default_account.go` in the patch holds the default account and the four designs (`VouchRule`).
  `VouchData` is the format of #13025.
- `Test13025AsWritten` covers head `85b6c4a1`, which had no relayed `vouch`, with the vouch selector moved to `0x01`.
- The tokens are test contracts whose `permit` accepts only `ecRecover`. They differ only in whether the chain ID is
  in the signed domain. `Keystore` in `All.sol` is a test copy at a placeholder address.
- The cross-chain cases run a second chain with chain ID 2 and the same accounts.

## Limits

- Not tested: a static call to `vouch`, leanSPHINCS keys, exact gas, the mempool, a second client.
- Four of geth's own tests fail with the patch, since it replaces the older design in which the account stores its key:
  `TestFrameDefaultSetKey`, `TestFrameDefaultKeyIndicator`, `TestHegotaDevnet1DefaultAccountNativeVouch` and
  `TestHegotaDevnet1CounterfactualPQAccount`.

The patch modifies go-ethereum and is under its licence (LGPL-3.0).
