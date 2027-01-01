# The commercial spending policy in Verum

`CommercePolicy.verum` is the mandate of [the ENS-native commerce experiment](../../../research/ens-native-commerce/README.md): what a purchasing
agent may commit and pay. It is the authoritative source. `generated/` is what `verumc` 0.1.22 made from it. Do not edit it. Research prototype, not audited.

```sh
cd contracts/verum/agent-commerce
verumc --sol --verum-only --no-smt-cache -o generated CommercePolicy.verum    # prove and generate again
verumc --test CommercePolicy.test.verum                                       # 12 native tests
../../../research/ens-native-commerce/run.sh verify                           # both proof and comparison, and each rule removed in turn
```

CI runs the Solidity tests on the committed output. It does not run the Verum compiler.

**What is proved, and what is only enforced or tested:** [financial-invariants.md](../../../research/ens-native-commerce/financial-invariants.md).

## Code size

Compiled with this repository's 10,000 optimizer runs, the generated contract has 26,004 bytes, over the 24,576 that EIP-170 allows. With one run it has 23,947.
`foundry.toml` therefore compiles `generated/` with one run. Foundry's tests deploy contracts that are too large without a warning, so
`test_everything_fits_on_a_chain` checks the size. There are about 600 bytes left: one more rule may not fit.

## What is not in Verum, and why

| Handwritten Solidity | Why |
|---|---|
| `CommerceDesk.sol`, the buyer | needs the functions of ERC-1271; see below |
| `CommercePolicyReference.sol` | an independent second version of the same rules, to compare with |
| `contracts/external/agent-commerce` | upstream references, unmodified |

### Missing: a view with a name of one's own

`CommerceDesk` is a party to ERC-8001 and ERC-8448. A contract can be one only through ERC-1271, whose function is `isValidSignature(bytes32,bytes)`. In Verum
0.1.22 a view belongs to a named group, and the group becomes part of the function's name. The smallest example:

```
verum 0.1
protocol main {
  setOptions({ connectors: [ETH] })
  participant Deployer { approved: Bytes(32) }
  api Owner by rule { stop: () -> () }
  view Wallet { isValidSignature: (Bytes(32), BytesDyn) -> Bytes(4) }
  at Deployer { let approved = reveal(interact.approved) }
  Deployer publishes approved {
    Wallet.isValidSignature = fn(h, s) { Bytes.fromHex("0x1626ba7e") }
    reduce (live = true)
      invariant balance() == 0, "no money"
      while live {
        on api Owner.stop() allowing true as k {
          k(())
          next false
        }
      }
  }
}
```

It verifies, and the contract has `Wallet_isValidSignature(bytes32,bytes)`, which has another selector than `isValidSignature(bytes32,bytes)` (`0x1626ba7e`). Without
the group's name, `view { … }` is a syntax error (RP0014).

- **Needed:** a view, and for other standards an API function, whose ABI name is exactly the declared one.
- **Effect here:** the contract that holds the money and calls the token is Solidity, so the proof covers the rules and not the calls. The tests cover the calls.
- **Recommendation to the compiler, separate from this work** ([verified-solidity#269](https://github.com/KBryan/verified-solidity/issues/269)): let a declaration give the external name, for example `view Wallet { f as "isValidSignature": … }`, and refuse two
  functions with one selector. Nothing in the compiler's repository was changed for this experiment.
