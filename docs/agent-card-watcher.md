# The agent card watcher

`scripts/card_watcher.py` watches one [agent spending card](../specs/agent-spending-card.md) and freezes it at the first payment nobody recorded.
The freeze cannot save what is left of the current period's limit ([why](agent-card-freeze-race.md)); it saves the periods after it.

**Status, 2026-12-30.** Tested on local chains, and run once on Sepolia, where it froze the card in the block after the bad payment
([record](../results/2026-12-30-sepolia-agent-card-guard-e3d6f5a/README.md)). Not audited.

## What it holds

A freeze signed in advance, and a wallet with a little ETH for gas. It holds no key of the account. Whoever steals both can freeze the card for good and
spend the gas money. They cannot move the card's tokens.

## When it freezes

It reads the chain every 2 seconds and compares it with a ledger, a file with one line for each payment:

```json
{"leaf": 7, "payee": "0x…", "amount": 1000000, "ref": "0x…"}
```

It freezes the card if
- the agent's key was used with a leaf that is not in the ledger, even if the card refused the payment; or
- the card paid something whose payee, amount and reference are not in the ledger.

**The line must be written, and on disk, before the payment is sent.** Otherwise a good payment freezes the card, and a freeze is final. A line that cannot be
read counts as missing.

**Who writes the ledger decides what is caught.** If the agent writes it, the watcher catches a thief who has the key, but not an agent that was
tricked: that agent records its bad payments too. To catch both, let [the approval step](agent-card-approver.md) write it, out of the agent's reach.

## Run it

```sh
# Once, where the freeze key is. It uses one leaf.
python3 scripts/card_watcher.py sign --rpc "$RPC" --card <card> --grant <freeze grant> --key-dir <freeze key> --out freeze.json

# On the watching machine, with freeze.json and the gas wallet.
python3 scripts/card_watcher.py watch --rpc "$RPC" --rpc "$OTHER_RPC" --card <card> --agent-grant <agent's grant> \
  --ledger payments.jsonl --freeze freeze.json --from-block <the card's deployment block> \
  --sender <keystore account or file> --password-file <file>
```

- **Start.** It refuses to start if the signed freeze would not work, or if the wallet has too little for gas. It reads all payments since `--from-block`,
  so it also notices a theft that happened while it was off.
- **Output.** One JSON object for each line. `CANNOT-FREEZE`, `endpoint-failed` and `alarm` need a person. It checks every 5 minutes that it could
  still freeze.
- **Fees.** It offers at least 10 times the usual priority fee, and doubles it every 12 seconds until the card is frozen.
- **End.** It stops when the card is frozen or has expired. Use a gas wallet for this alone: the freeze replaces any transaction waiting there.

**Use at least two endpoints from different providers.** On Sepolia one refused the watcher at the moment of the alarm. One that is down, hangs, hides payments or gives wrong answers does not stop the others. But an
endpoint that invents a payment makes it freeze the card. That loses no tokens: the owner closes the card and makes a new one.

## Tests

```sh
(cd contracts && forge build) && (cd rust && cargo build --release --locked)
python3 scripts/tests/test_card_watcher.py          # about a minute; CARD_EVM=amsterdam for the later gas prices
```

18 tests run the real program against a local chain, with the real contracts and LMS keys. They pass at Osaka and Amsterdam prices. Removing each of 12
safety features in turn made a test fail each time. On a chain with a block each second, the card was frozen 1.9 to 2.0 seconds after the block with the
unknown payment (6 runs).

## Limits

- It must be running. [The Mac setup](agent-card-service.md) starts it again when it stops. [The mails](agent-card-notify.md) tell the owner when it falls silent.
- It cannot act if every endpoint fails or lies, or if the network leaves the freeze out.
- Local chains include transactions at once. How long a freeze waits on a busy public network is not measured.
- It works with `AgentCard.sol`, not the Verum version, whose functions have other names.
