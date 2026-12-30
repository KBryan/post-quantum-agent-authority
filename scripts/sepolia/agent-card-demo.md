# Agent spending card: the Sepolia demo

A thief and a rogue agent try to drain an agent's spending card on a public chain ([spec](../../specs/agent-spending-card.md)).
**Sepolia only**, with a worthless test token. The contracts are not audited.

**Status, 2026-12-30:** run on Sepolia with the first limits, 50 per 7 days, every step as expected
([record](../../results/2026-12-30-sepolia-agent-card-a2ac10a/README.md)). The version below has the current limits, 8 per day. It is rehearsed with
throwaway keys on a local fork of Sepolia, not run on Sepolia itself.

| Part | What happens | Expected |
|---|---|---|
| Set up | The owner grants `pay` to the agent's key and `freeze` to another, and funds the card with 200 | succeeds |
| Normal use | The agent pays the shop 2 | succeeds |
| Thief with the agent's key | Pays itself; pays the shop 200 at once | the card refuses |
| | Closes the card; moves the account's own tokens; replays the first payment | the account refuses |
| Rogue agent | Pays the first invoice again | the card refuses |
| | Pays the shop 5, twice | one succeeds (7 of the day's 8 spent), the second is refused |
| Freeze | The freeze key freezes the card, then the agent pays the 1 still left | the card refuses |
| Close | The owner closes the card | 193 come back |

At the end the shop has 7, the thief 0 and the card 0. The script stops if any step, refusal reason or balance differs.

A refusal by the card is a real transaction whose inner call fails. A refusal by the account would revert the whole transaction, so the
script checks those three with `eth_call` and sends nothing.

## Run it

It needs the tools, the deployer account and the account's master key from [`README.md`](README.md), and Python 3. The deployment and the demo
used about 14 million gas in the rehearsal. The demo uses 4 leaves of the master key.

```sh
(cd rust && cargo build --release --locked)
scripts/sepolia/agent-card-demo.sh [keystore account]      # default pqaa-sepolia-2, which only pays for gas
```

It asks once for the keystore's password, deploys the token and the card, runs `agent_card_demo.py`, and writes the record to
`~/pqaa-sepolia/card-demo-<time>/agent-card-demo.json`. The password is kept in a file that only you can read, deleted when the script ends.

If it stops half way, run it again: it deploys a new token and card, because the demo refuses a used card. The leaves it used stay used.
The agent's and the freeze key have their witness on the same disk, which is acceptable only for a demo.

Then record the run under `results/`, as in step 7 of `README.md`.
