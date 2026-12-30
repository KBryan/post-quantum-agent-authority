# What an agent card payment costs

Measured on 2026-12-30 for [the agent spending card](../specs/agent-spending-card.md), with ETH at $1,576. **On layer 2 networks a payment costs
about a cent or less, so the card needs no change to be usable there.** Paying several invoices with one signature saves a lot in proportion, but
little in money.

| Network | Gas | Cost now | At the 30-day median | At the 30-day 95th percentile | Plain USDC transfer, now |
|---|---|---|---|---|---|
| Base | 339,138 | $0.0034 | $0.0029 | $0.0031 | $0.0004 |
| Optimism | 335,324 | $0.0008 | $0.0003 | $0.0004 | $0.0001 |
| Arbitrum | 333,705 | $0.011 | $0.011 | $0.011 | $0.0015 |
| Ethereum | 333,277 | $0.26 | $0.059 | $0.66 | $0.035 |

Each row is one `pay` through `PQAuthorityAccount`, signed with an H10/W4 key, in USDC, to a payee paid before. The first payment on a new
card to a new payee uses 385,400 gas on Base. Costs include the fee for publishing the transaction on layer 1, always at its price at the time of
measurement; only the network's own gas price varies between the columns.

## Several invoices, one signature

Most of a payment is fixed: the signature and the account's own checks. Two prototypes (`contracts/test/agent-card/AgentCardBatchPrototype.sol`)
spread it over several invoices. `payMany` pays any listed payees, with a transfer for each invoice. `payInvoices` pays one payee, with one transfer.
Both keep every rule of `pay` for each invoice, and refuse the whole batch if one invoice is bad.

| Invoices | Gas each, `payMany` (Base) | Gas each, `payInvoices` (Base) | Base | Optimism | Arbitrum | Ethereum |
|---|---|---|---|---|---|---|
| 1 | 345,362 | 345,060 | $0.0035 | $0.0008 | $0.012 | $0.26 |
| 2 | 183,566 | 185,886 | $0.0019 | $0.0004 | $0.0060 | $0.14 |
| 5 | 94,263 | 87,812 | $0.0009 | $0.0002 | $0.0030 | $0.070 |
| 10 | 61,756 | 55,832 | $0.0005 | $0.0001 | $0.0019 | $0.044 |
| 20 | 46,731 | 41,063 | $0.0004 | $0.0001 | $0.0013 | $0.032 |

The costs are for each invoice with `payInvoices`, now.

**The card can already do the cheapest version.** A shop can keep a tab, and the agent pays the sum with one `pay` and one reference. The fixed cost is
then shared by everything on the tab. The per-payment limit applies to the sum, and the chain does not record the separate invoices.

## What this suggests

- **Use a layer 2 network for small payments.** On Ethereum the card suits payments of tens of dollars or more, and only while gas is cheap.
- **Do not add batching to the card now.** It adds code to audit and a larger grant, to save about a cent or less for each invoice on a layer 2 network. A tab
  covers one shop with many small charges.
- **Keep W4 keys.** A W2 key uses less gas and more data. That changes the cost by -6% on Base, -8% on Arbitrum and +19% on Optimism.

## Limits

- **A layer 2 network is not post-quantum.** The card's payments need LMS signatures, but the network's operators, its bridge and USDC's own admin
  keys do not use them. Whoever breaks those keys does not need the card's.
- **Gas will rise when these networks adopt Amsterdam prices.** On Sepolia, which has them, the same payment uses 457,202 gas.
- **Prices move.** The 30-day figures are 120 evenly spaced blocks, which can miss short peaks. The layer 1 publishing fee was read once: at 100
  times that fee, a payment on Base would cost $0.024.
- The cost is what the relayer pays the network. A relayer's own charge is not included.
- One payee was used for every batch. `payMany` to payees that hold no USDC yet costs more.

## Method

`bench/agent_card_cost.py` sends nothing. Each network's own node simulates the whole sequence with `eth_simulateV1`: deploying the account and the
cards, the grants, then the payments, with real LMS signatures from throwaway keys and the network's real USDC contract. The card's USDC balance is
written into the simulated state. Every payment must succeed and emit its events. `pay` is the mean of 8 payments, a batch of 3; the gas of
one payment varies by about 10% with its signature. The publishing fee comes from the network's fee contract, for the actual transaction.

**Control.** On Sepolia the script simulates payments that the [live demo](../results/2026-12-30-sepolia-agent-card-a2ac10a/README.md) made for real:

| | Simulated | Live demo |
|---|---|---|
| First payment | 845,234 | 840,953 |
| Later payments, mean | 457,202 | 451,221 |
| Later payments, range | 440,654 to 470,864 | 436,388 to 470,852 |

`bench/agent-card-cost.json` has every figure.
