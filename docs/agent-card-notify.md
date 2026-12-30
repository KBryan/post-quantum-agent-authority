# Mails about the agent card

`scripts/card_notify.py` emails the owner of an [agent card](../specs/agent-spending-card.md). It reads the requests that wait in
[the approver's](agent-card-approver.md) directory, and what [the watcher](agent-card-watcher.md) prints. It holds no key.

**Status, 2026-12-30.** Tested with a mail server on the same machine only. Not audited, and not tried with a real mail provider.

| Mail | When |
|---|---|
| A payment waits for you | At once, then at most one mail in 5 minutes, with all new requests |
| ALARM: a payment nobody approved | At once |
| The card is frozen | At once |
| THE CARD IS STILL NOT FROZEN | 2 minutes after an alarm without a freeze |
| The watcher could not freeze the card | When its own check fails, such as no money for gas |
| The watcher is silent | 11 minutes after its last sign of life; it gives one every 5 minutes |
| Daily report | Once a day, also when all is well |

**If the daily report stops coming, look at the machine.** Then this program, the machine or its connection has stopped, and nothing else will tell you.

## Set it up

`email.json`, with the settings of your mail provider:

```json
{"host": "smtp.example.org", "port": 465, "security": "tls", "user": "me@example.org", "passwordFile": "~/card/mail-password",
 "from": "me@example.org", "to": ["me@example.org"]}
```

Use `"security": "starttls"` for port 587. Many providers want an app password instead of your normal one. For a private mail server,
`caFile` names the only certificate authority to trust. Both files must be readable by you alone:

```sh
chmod 600 ~/card/email.json ~/card/mail-password
python3 scripts/card_notify.py test --email ~/card/email.json

# The watcher's output goes to a file.
python3 scripts/card_watcher.py watch … >> ~/card/watcher.jsonl
python3 scripts/card_notify.py run --email ~/card/email.json --dir ~/card --watcher-log ~/card/watcher.jsonl
```

Run it as the approver's user, never as the agent's.

## What it does not trust

- **Mail.** Nobody can approve or reject by email, and no mail has a link. A mail that asks you to click is not from this program.
- **The agent.** Its note on a request is left out of the mail, because it could be a lie or hold a link.
- **The connection.** It sends the password only over TLS with a valid certificate.

Your mail provider sees the shop's name, the amounts and the references.

## Tests

`python3 scripts/tests/test_card_notify.py` runs 13 tests with a mail server on the same machine. One uses a real card, theft and watcher on a local
chain. A mail that the server refuses is tried again until it is taken, and a restart does not repeat old mails. Removing each of 17
features in turn made a test fail each time.

## Limits

- A mail can be late, or land in the spam folder. The freeze does not wait for it.
- It does not notice that the approver has stopped. Then the agent gets no answer, and pays nothing.
- If a mail goes out just before a crash, it can come twice.
