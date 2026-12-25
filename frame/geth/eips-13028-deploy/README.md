# Accounts that deploy themselves through the public mempool

Tests of the deploy frame of [ethereum/EIPs#13028](https://github.com/ethereum/EIPs/pull/13028) (EIP-8141 at `ab15ef23`) and of the
version with calls to the Keystore in [ethereum/EIPs#13025](https://github.com/ethereum/EIPs/pull/13025) (head `e4859302`).

On 2026-12-24 no go-ethereum branch that we checked had this rule: the frame pool refuses every deploy frame. The rule here is our own
patch to that pool, on `hegota-devnet-1` at `137e737c`. This is an experiment, not a client implementation, and agreement
between clients is not tested.

```sh
./run.sh      # clones geth twice, applies the patches, runs the tests; needs git and Go
```

`geth-13028.patch` applies to `137e737c`. `geth-13025.patch` contains the first one and applies after
`../eips-13025-vouch/geth-137e737c.patch`. `Examples.sol` has the example authenticators of EIP-8571. `results.log` is our output.

## Results

| First transaction of a keyed account, one leanSPHINCS key | #13028 | #13025 |
|---|---|---|
| Smallest execution limits of the prefix that work (limit 100,000) | 63,700 | 83,921 |
| State gas of the prefix (limit 500,000) | 231,030 | 231,030 |
| Figures in the EIP | about 64,000; 231,030 | about 84,000; 231,030 |
| Pending, mined, imported, reorged out, pending again | yes | yes |
| Someone else sends the same salt and initcode first | the account exists, the transaction is dropped; sent again without the deploy frame, it is mined | nothing is created, the transaction stays pending and is mined |

`PqaaLeanAccount` with a 40-byte key (656 bytes of code, three slots) needs 1,297,440 state gas, so the public mempool refuses it
under both rules.

Random initcode and random authenticators: the pool admitted 2,009 and 2,251 of 4,000 transactions each. Each admitted one gave the
same result for every beneficiary, block and outside state that we tried. The generators do not reach the case below.

## The beneficiary of a block can still matter

EIP-3651 makes the beneficiary warm. The deploy frame pays for access to the factory, and the `VERIFY` frame pays for access to the
contract that the sender delegates to. If one of them is the beneficiary, 2,900 more gas is left. Code sees that through a call that
runs out of gas and is handled.

| Transaction | The EIP's rules | Block of that beneficiary |
|---|---|---|
| `VERIFY` code approves only if a call to a precompile runs out of gas (no deploy frame needed) | admitted | invalid |
| Initcode does the same and does not call the Keystore | admitted | invalid |

Only a proposer whose fee recipient is the factory or that delegate is affected, so the harm is small. #13025 already refuses such
halts inside the call to the Keystore, and in the deploy frame if the initcode calls the Keystore. Refusing them in both frames always
(`RefuseHalts` in the patch) closes both cases, and refused none of the ordinary transactions in these tests.

Also, #13028 does not say with which beneficiary a node simulates. With that of the head, as geth does, and the factory as that
beneficiary, the pool admits a deploy frame that is 2,900 gas short for all others. #13025 fixes this.

## Limits

- The canonical address and code of the Keystore are not fixed yet. We use `0x8571` and the reference code, built by us.
- geth's `TestFrameKeyedAccountRevalidation` fails with #13025, as before: it uses the key slots that the Keystore replaces.
- Not tested: gossip between nodes, load on the pool, forks, a falling block gas limit.
