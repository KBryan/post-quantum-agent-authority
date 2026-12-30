# The agent's payment program

`scripts/card_pay.py` is what an agent runs to pay from an [agent card](../specs/agent-spending-card.md). It asks [the approver](agent-card-approver.md),
and signs only after a yes.

**Status, 2026-12-30.** Tested on local chains only. Not audited.

```sh
card_pay.py pay --dir DIR --payee 0x… --amount 1000000 --ref "invoice 17" --note "August hosting"
```

| Answer | Exit code | Meaning |
|---|---|---|
| `paid` | 0 | The card paid, now or before. `tx` is the transaction, if this program sent it |
| `pending` | 3 | A person must decide. Run the same command later, or add `--wait 600` |
| `refused` | 1 | By the approver, the card or the account, with the reason if it is known |
| `failed` | 1 | Something did not answer. Run the same command again |

**The same command can always be run again.** The card pays each reference once per payee. An interrupted payment goes on with the same leaf and the same
message, until that message expires after 30 minutes.

- The amount is in the token's smallest unit.
- A reference that is not 32 bytes of hex is hashed with SHA-256.
- It asks the card first, so a payment that the card would refuse uses no leaf.
- `DIR` belongs to the agent's user alone. `init` makes the key and the gas wallet there, and the owner's set-up adds `pay.json`.

**This program does not protect the owner.** An agent that is tricked, or a thief with its key, does not have to use it. The card's limits, the approver's ledger and
the watcher are the protection. `--without-asking` acts like such an agent, to test the watcher: the card is then frozen for good.

## Tests

`python3 scripts/tests/test_card_pay.py` runs 10 tests with a real approver, card and keys on a local chain, one of them with the watcher.

## Limits

- The key has 1,024 leaves, so about as many payments.
- It believes its one RPC endpoint about what the card says.
