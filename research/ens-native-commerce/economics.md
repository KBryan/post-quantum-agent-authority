# Economics

Numbers: [results/tables.md](results/tables.md), from receipts on a local chain. Osaka unless stated.

## Measured gas

| | Plain accounts | Post-quantum accounts |
|---|---|---|
| **One amended order, Verum policy** | 2.45 million in 10 transactions | about 5.1 million in 12 |
| the same with the Solidity policy | 1.99 million | not measured |
| the same at Amsterdam prices, Verum | 7.25 million | about 10.4 million |

The post-quantum figures differ by a few percent between runs, because the work to check an LMS signature depends on the digest.

**Once**, or rarely:

| | Gas |
|---|---|
| A provider's name: create, address, hand over | 161,000 |
| its service record, 350 to 420 bytes of text | 310,000 to 355,000 |
| One endorsement | 85,000. From a post-quantum account 405,000 |
| Approve a merchant | 106,000 with the Verum policy, 44,000 with the Solidity one |
| Grant the agent's post-quantum key its five functions | 332,000 |
| Deploy the desk, and the Verum policy | 3.7 million, and 5.6 million (Solidity policy: 1.2 million) |

**For each order:** proposal 374,000, the provider's acceptance 105,000, execution and funding 678,000, the provider's agreement 37,000. **For each amendment:** proposal 563,000, acceptance 97,000,
application 137,000, reconciliation 184,000. **Settlement:** 60,000 for the submission and 210,000 for payment. Asking ERC-8107 alone costs 82,000, of which 21,000 is the intrinsic cost of a transaction.

## What costs most

1. **New storage.** Intents, acceptances, the order and the records of the mandate. That is why Amsterdam, which raises the price of new state, makes an order three times as expensive.
2. **Post-quantum signatures.** Each adds about 220,000 to 270,000 gas and 3,000 bytes. An account that accepts through ERC-1271 pays twice: once to approve, once to send the acceptance.
3. **Verum's generated code.** 455,000 gas more for each amended order than the Solidity policy, 23%.
4. **Two records of one order.** The mandate and the order contract each keep their own, and `reconcile` is the price of that.

## Illustrative fees

Assumptions, not measurements or forecasts: ETH at $3,000, 5 gwei on L1, 0.01 gwei for execution on an L2, 1 gwei for a blob's gas, one blob gas for each calldata byte, no compression.

| One amended order | L1 | L2 |
|---|---|---|
| plain accounts | $37 | $0.08 |
| post-quantum accounts | $77 | $0.27 |
| post-quantum accounts, Amsterdam | $156 | $0.42 |

On L1 this makes sense only for large orders. On an L2 the fee is small, and for post-quantum accounts a good part of it is the signature data. Change the constants at the top of `report.py` to try other prices.
