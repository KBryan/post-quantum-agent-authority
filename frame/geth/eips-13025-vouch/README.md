# Relayed `vouch` of EIPs#13025 in go-ethereum

Tests of the relayed `vouch(bytes32,bytes32,bytes)` call that [ethereum/EIPs#13025](https://github.com/ethereum/EIPs/pull/13025)
adds to the default account of EIP-8141, at head `083099fc`, with the `ecRecover` rule of
[ethereum/EIPs#13032](https://github.com/ethereum/EIPs/pull/13032) at head `ec981307`. They run in go-ethereum's `hegota-devnet-1` branch
(commit `137e737c`) with a patch of ours. This is an experiment, not a client implementation.

```sh
./run.sh                               # clones geth, applies the patch, runs the tests; needs git and Go
./check_bytecode.py /path/to/solc      # optional: rebuilds the test contracts, needs solc 0.8.26
```

`results.log` is our output: 338 checks, all as expected.

In this format the key of a vouch is the hash that a contract passes to `ecRecover`. The caller passes `v = 27`, `r = 0`,
`s = account` in place of a signature (a vouch input), so the account needs no ECDSA key. The version for the earlier format, in
which the key was `keccak256(hash || v || r || s)` and a real signature was needed, is at commit `2eccffd` (98 checks).

## Results for the current format

The account's key signs `keccak256(0x1900 || account || selector || key || value)`, as before. The message matches the EIP's test
case. It has no chain ID; the EIP says that the vouched hash must name its chain.

| Question | Result |
|---|---|
| Vouch signed on chain 1, sent on chain 2, same key on both: accepted? | yes |
| Token pulled on chain 2 if its `permit` names the chain | no |
| Token pulled on chain 2 if its `permit` does not name the chain | **yes** |
| ERC-1271 signature accepted as a vouch (5 candidate hashes) | no |
| Vouch signature accepted by `isValidSignature` (same 5 hashes) | no |
| Vouch signed for another account of the same key | rejected |
| Relayer changes the value, or clears the vouch, with the original signature | rejected |
| Real ECDSA signature of the account, with the hash vouched for | rejected |
| Vouch for the earlier key, `keccak256(hash \|\| v \|\| r \|\| s)`: `permit` passes | no |
| Eight inputs next to the vouch input (`v`, `r`, `s`, account or hash changed) | none returns the account |
| `vouch` in a static call | fails, vouches for nothing |
| Account that never had an ECDSA key: relayed vouch, `permit`, `transferFrom` | works |
| Contract that runs `VOUCH` for a hash its caller chooses: `permit` for its tokens | **passes** |

The cross-chain result does not depend on an ECDSA key any more. An account that never had one gives the same answers: if the
`permit` does not name its chain, the signed vouch from chain 1, which is public, is enough to pull the token on chain 2.

The contract case is the change that #13032 describes under Backwards Compatibility, not a fault of the patch.

The cross-chain cases are the lines `chain 2, ...` in `results.log`, under `selector_key_value`. `TestRelayedVouch`
runs the same cases against three other designs. The two whose signed message has the chain ID, through the EIP-712
digest of [#12993](https://github.com/ethereum/EIPs/pull/12993), reject the replayed vouch.

### With a deployed contract: Safe v1.1.1

`TestVouchSafe` runs the runtime code of two Safe singletons, read from Ethereum mainnet. Safe up to v1.2.0 leaves the chain ID
out of the hash that its owners sign, and passes that hash to `ecRecover`; v1.3.0 added the chain ID. The Safe's only owner is an
account that never had an ECDSA key. It vouches on chain 1 for one payment. Chain 2 then gets the same calls.

| Payment on chain 2, with the vouch from chain 1 | Safe v1.1.1 | Safe v1.3.0 |
|---|---|---|
| Vouch message of #13025 | **made** | refused, the hash differs |
| Vouch message with the chain ID, as #12993 | refused, no vouch | refused |
| For comparison: ECDSA signature of an EOA owner, as today | made | refused |

So the vouch keeps a replay that ECDSA owners of these Safes have today. It does not add one. A chain ID in the vouch message
would close it for accounts that vouch.

The replay needs a Safe at the same address on both chains, with the account as an owner, enough owners' approvals and the same
Safe nonce. On 2026-12-24 the v1.1.1 singleton (`0x34CfAC646f301356fAa8B21e94227e3583Fe3F5F`) had the same code on Ethereum, OP Mainnet,
Polygon, Arbitrum, Base and Avalanche, and on Gnosis with another metadata hash. We did not count the Safes that meet the conditions.

## Calls to a keyed account: gas

These tests check points of a [review comment](https://github.com/ethereum/EIPs/pull/13025#issuecomment-8056387068) on #13025.

Up to head `e4859302`, a call to a keyed account paid for access to its delegate, `DEFAULT_ACCOUNT`, which holds no code. Head
`083099fc` removed that charge. The tests run both rules; `ChargeKeyedDelegate` in the patch restores the old one.

`TestKeyedTransfer` sends 1 wei in an ordinary transaction. `TestKeyedCallGas` measures `CALL`, `STATICCALL`, `DELEGATECALL` and
`CALLCODE`, without value or input and with a cold delegate. All four give the same figures.

| Target | Gas limit a transfer needs, `e4859302` | `083099fc` | Extra gas of a call instruction, `e4859302` | `083099fc` |
|---|---|---|---|---|
| Account without code | 21,000 | 21,000 | 0 | 0 |
| Keyed account | 24,000 | **21,000** | 3,000 | **0** |
| `0xef0101` delegation to another address without code | 24,000 | 24,000 | 3,000 | 3,000 |
| `0xef0100` delegation to `DEFAULT_ACCOUNT` | 24,000 | 24,000 | 3,000 | 3,000 |

With `083099fc`, `DEFAULT_ACCOUNT` is not in the block access list after a call to a keyed account, as the EIP says. It is there
after a call to an account with the `0xef0100` delegation.

`TestLowGasSignature` asks `isValidSignature` about a valid signature with too little gas.

| Authenticator | As #13025 | If `keystore_call` halts its caller when the Keystore call halts |
|---|---|---|
| Cheap (ECDSA), 1,000 to 6,000 gas | `0xffffffff` | halts |
| Uses about 320,000 gas, called with 10,000 | `0xffffffff` | halts |
| The same, called with 30,000 to 300,000 | `0xffffffff` | **`0xffffffff`** |

The last row stays because the Keystore of EIP-8571 answers zero when the authenticator runs out of gas, and the 64th of the gas
that it keeps is then enough to return. A full fix needs a change there too. The second column is a switch in our patch
(`PropagateHalt`), off in all other tests. The expensive authenticator is a loop that then returns an id, not a real verifier.

## Reading the tests

- `core/vm/default_account.go` in the patch holds the default account and the four designs (`VouchRule`).
  `VouchData` is the format of #13025.
- `ecRecover` with the vouch input is in `core/vm/contracts.go`; `TestVouchInput` covers it. With geth's earlier rule in its
  place, seven of its checks fail.
- `Test13025AsWritten` covers head `85b6c4a1`, which had no relayed `vouch`, with the vouch selector moved to `0x01`.
- The tokens are test contracts whose `permit` accepts only `ecRecover`. They differ only in whether the chain ID is
  in the signed domain. `Keystore` in `All.sol` is a test copy at a placeholder address.
- The cross-chain cases run a second chain with chain ID 2 and the same accounts.

## Limits

- Not tested: leanSPHINCS keys, deployed tokens (we know of none whose `permit` leaves out the chain ID), exact gas, the mempool, a second client.
- Four of geth's own tests fail with the patch, since it replaces the older design in which the account stores its key:
  `TestFrameDefaultSetKey`, `TestFrameDefaultKeyIndicator`, `TestHegotaDevnet1DefaultAccountNativeVouch` and
  `TestHegotaDevnet1CounterfactualPQAccount`. Four more fail since the `ecRecover` change, because they vouch for a real signature:
  `TestEIP8565FrameTxVouch`, `TestEIP8151Vouch`, `TestEIP8565VouchBasics` and `TestEIP8565VouchContexts`.

The patch modifies go-ethereum and is under its licence (LGPL-3.0). The Safe code in it is under LGPL-3.0 too.
