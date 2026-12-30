# The agent card approval step

`scripts/card_approver.py` decides which payments of an [agent spending card](../specs/agent-spending-card.md) are expected, and writes the ledger that
[the watcher](agent-card-watcher.md) reads. The agent asks before it pays. If it pays without approval, or pays something else, the watcher freezes the
card.

**Status, 2026-12-30.** Tested on local chains, and run once on Sepolia ([record](../results/2026-12-30-sepolia-agent-card-guard-e3d6f5a/README.md)). Not audited.

## How a payment goes

1. The agent picks its next leaf and asks: payee, amount, reference, and an optional note.
2. The approver answers. `approved` means the payment is in the ledger, on disk. `pending` means a person must decide. `rejected` is final.
3. The agent signs and sends the payment only if it is approved.

The approver does not hold the agent's key and cannot stop a payment. What enforces the answer is the card's limits and the watcher.

## The rules

The owner writes `rules.json`. Amounts are in the token's smallest unit, so with 6 decimals `1000000` is 1.

```json
{"decimals": 6,
 "payees": {"0x…": {"name": "Shop", "max": 5000000, "auto": 1000000, "autoPerDay": 2000000}}}
```

| Payment | Answer |
|---|---|
| Payee not in the rules, or amount over `max` | rejected |
| Reference already approved with another amount, or leaf already approved for another payment | rejected |
| Same payment again, also with a new leaf | approved: the card pays a reference only once |
| Up to `auto`, while the payee's last 24 hours stay within `autoPerDay` | approved |
| Everything else | waits for a person |

Without `auto` and `autoPerDay`, every payment waits for a person. A rules file with a mistake, or one that others can write, rejects everything.

**A tricked agent can still get what `auto` allows.** Set `autoPerDay` to what you can afford to lose each day for each payee.

## Run it

**The agent must run as another user than the approver, without `sudo`.** Otherwise it could edit the ledger. The approver rejects a request from its own user.

```sh
# The owner. The directory must be the owner's alone; the socket must be somewhere the agent can reach.
mkdir -m 700 ~/card && $EDITOR ~/card/rules.json
python3 scripts/card_approver.py serve   --dir ~/card --socket /path/both/can/reach/card.sock
python3 scripts/card_approver.py pending --dir ~/card
python3 scripts/card_approver.py approve --dir ~/card <ID>          # or: reject

# The agent. Exit code 0: approved, 3: waiting, 1: rejected.
python3 scripts/card_approver.py ask --socket /path/both/can/reach/card.sock --leaf 7 --payee 0x… --amount 1000000 --ref 0x… --wait 600
```

Run the watcher as the owner's user too, with `--ledger ~/card/ledger.jsonl`.

`pending` shows the payee's name from the rules, the amount and the reference. **The note is the agent's own words**: a tricked agent may write anything there.
Check the payment against something else, such as the invoice.

## Tests

`python3 scripts/tests/test_card_approver.py` runs 17 tests. Two use the real contracts, LMS keys and the watcher on a local chain: approved payments go
through, and a payment that was not approved, or differs from what was, freezes the card. One needs `sudo` and runs only in CI: an agent with its own user gets
an answer, but cannot read or change the owner's files. Removing each of 17 checks in turn made a test fail each time.

## Limits

- It checks a payment against the owner's rules, not against the real invoice.
- An approval does not expire.
- An agent can stop the approver from answering by flooding it. Then nothing is approved.
- If it is off, the agent must wait. A payment sent without an answer freezes the card.
- Nobody is told that a request waits: look at `pending`, or run it from a script that sends a message.
