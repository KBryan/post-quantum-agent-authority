# Can the freeze win the race against a thief?

Studied on 2026-12-30 for [the agent spending card](../specs/agent-spending-card.md). **Not within one period.** A thief with the agent's key can take
all that is left of the period limit in one transaction, before anyone notices. The freeze stops the next periods. So the period limit sets the
loss, and a short period does more than a fast or expensive freeze.

## One transaction takes the period limit

Anyone may submit signed requests to the account. A thief can sign ten payments of 5 offline and have a small contract submit them all in one
transaction (`test_race_one_transaction_takes_the_period_limit`: 2.9 million gas at Osaka prices, 4.2 million at Amsterdam). The money only goes to
listed payees, so the thief gains only by working with one of them. A rogue agent can still waste it.

Around the end of a period, two such transactions a second apart take two limits. A freeze that lands between them saves the second.

## What the response time costs

A thief who empties every period reached before the freeze takes exactly one limit for each (`testFuzz_loss_is_one_limit_for_each_period_reached`).
The response time runs from the first theft to the freeze, and is mostly the time to notice. The two settings allow about the same in a week:

| Response time | 50 per 7 days: average | worst | 8 per day: average | worst |
|---|---|---|---|---|
| 1 minute | 50.0 | 100 | 8.0 | 16 |
| 1 hour | 50.3 | 100 | 8.3 | 16 |
| 8 hours | 52.4 | 100 | 10.7 | 16 |
| 1 day | 57.1 | 100 | 16.0 | 16 |
| 3 days | 71.4 | 100 | 32.0 | 32 |

The average is over a random moment of theft. The worst case is a theft just before a period ends. Both stop at the card's total of 200.

## A higher fee helps only on some networks

If the freeze and a payment wait at the same time, only their order counts: exactly the payments before the freeze are paid
(`testFuzz_race_only_the_order_counts`). `bench/tx_order.py` read how recent blocks order transactions from different senders, when one pays at least
twice the other's priority fee. At 50% the fee does not matter:

| Network | Blocks | Pairs at most 20 places apart | Higher fee first | All pairs | Higher fee first |
|---|---|---|---|---|---|
| Base | 60 | 20,523 | 100% | 38,411 | 100% |
| Optimism | 60 | 35,893 | 57% | 78,830 | 55% |
| Arbitrum | 60 | 1,489 | 77% | 1,567 | 78% |
| Ethereum | 60 | 183,416 | 62% | 1,804,523 | 69% |

On Base the higher fee always came first. On the others it often did not, so a fee cannot be relied on. This describes transactions that landed; it
does not show how long a transaction waits, or what a block builder working with the thief would do.

## The thief cannot stop the freeze

- **Wasting it.** The thief sees the signed freeze and submits it first with too little gas. Either the whole transaction fails and the freeze can be
  sent again, or the card is frozen (fuzzed from 21,000 to 3 million gas).
- **Disarming it.** The agent's key cannot revoke the freeze grant, and cannot use up the freeze key's leaves.
- **Delaying it.** Whoever orders the network's transactions can leave the freeze out. On a layer 2 network that is usually one company. This is
  not tested.

## What this suggests

1. **Use a short period.** The demo's limits are now 8 per day (owner, 2026-12-30). The same weekly budget as a daily limit cuts the loss from 50 to 8 when the freeze lands within the hour. It needs no change to the
   contract, only other settings. The price is that the agent cannot spend a week's budget in one day.
2. **Sign the freeze in advance.** One made with the card works until the card expires, in any order, whoever sends it
   (`test_race_freeze_signed_in_advance`). A watcher can hold it without holding a key. Whoever has it can freeze the card for good, but can take nothing.
3. **Let a program watch** ([the watcher](agent-card-watcher.md)). It compares each `Paid` event with the agent's own list of payments and sends the freeze at the first one it does not
   know. A person who looks once a day is too slow for a daily limit.
4. **Set the freeze's priority fee high anyway.** It costs little, and on Base it decides the order.

## Limits

- The order in the tests is set by the test. No thief and freeze were raced on a public network.
- The fee table covers 60 blocks for each network on one day, and Arbitrum's had only 380 transactions in total.
- The tests cover both card versions, at Osaka and Amsterdam prices.
