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

## The guard demo

`scripts/sepolia/agent-card-demo.sh pqaa-sepolia-2 guard` runs the card with its [approver](../../docs/agent-card-approver.md) and
[watcher](../../docs/agent-card-watcher.md). **Status, 2026-12-30:** run on Sepolia, every step as expected ([record](../../results/2026-12-30-sepolia-agent-card-guard-e3d6f5a/README.md)).

| Part | What happens | Expected |
|---|---|---|
| Normal use | The agent asks to pay 1, and the rules approve it. It asks to pay 3, and the owner approves it | both paid; the watcher does nothing |
| Tricked agent | It asks to pay 2, gets no approval, and pays anyway | the watcher freezes the card by itself |
| After | The agent asks to pay 1, is approved, and pays | the card refuses: frozen |
| Close | The owner closes the card | 194 come back |

The record says how many blocks and seconds the freeze took. The watcher reads two endpoints: `ETH_RPC_URL` and `GUARD_RPC2`. It pays from a new wallet that
the script funds with 0.02 ETH, or more if gas is expensive; what is left stays in the run's `keys` folder. The run uses 4 leaves of the master key.

Here the agent and the owner are the same user, so the approver runs with `--allow-same-user`. This demo does not show their separation.

## A card that stays open

`live` prepares a card for daily use with worthless tokens: it stays open for 30 days, watched by [the services](../../docs/agent-card-service.md) on your Mac.
**Status, 2026-12-30:** one card was opened on Sepolia, with a separate user for the agent on a Mac. Its services and payments are not tried there yet; they
were rehearsed on a local fork of Sepolia, with one user in both roles.

```sh
sudo sysadminctl -addUser cardagent -fullName "Card agent" -password -      # once
scripts/sepolia/agent-card-demo.sh pqaa-sepolia-2 live cardagent
```

It asks for the keystore's password, and `sudo` asks for your login password. It then
1. lets `cardagent` make its own key and gas wallet in its home, so that you never hold them;
2. deploys the token and the card, and grants `pay` to that key and `freeze` to another;
3. signs the freeze, gives the watcher and the agent 0.02 ETH each, or more if gas is expensive, and fills your directory `~/pqaa-sepolia/card-live-<time>/owner`;
4. funds the card with 200, and prints the commands to start the services, check the agent's user, and pay.

To see the watcher act, let the agent pay with `--without-asking`. The freeze is final, so do it last.

To take the rest back: `scripts/sepolia/agent-card-demo.sh pqaa-sepolia-2 close ~/pqaa-sepolia/card-live-<time>`, then `card_service.py uninstall`.
`live` uses 3 leaves of the master key and `close` uses 1.
