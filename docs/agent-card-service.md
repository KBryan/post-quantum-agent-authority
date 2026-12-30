# Keep an agent card's programs running on a Mac

`scripts/card_service.py` runs [the approver](agent-card-approver.md), [the watcher](agent-card-watcher.md) and [the mails](agent-card-notify.md)
as services of your login. macOS starts them when you log in, and again when one stops. The watcher stays stopped once the card is frozen or
has expired.

**Status, 2026-12-30.** Tested on one Mac with a local chain. The check of the agent's user is tested on Linux only. Not audited.

## 1. Give the agent its own user

This is what keeps a tricked agent away from the ledger and the keys. The user must not be an administrator:

```sh
sudo sysadminctl -addUser cardagent -fullName "Card agent" -password -
```

Run the agent as `cardagent`, and keep the agent's signing key in that user's home. Everything else stays with you.

## 2. Fill your directory

`~/card`, readable by you alone (`chmod 700`), holds `rules.json`, `freeze.json`, the mail settings `email.json` (optional), and `card.json`:

```json
{"card": "0x…", "agentGrant": 1, "fromBlock": 12444154,
 "rpc": ["https://first.example", "https://second.example"],
 "sender": "~/card/keys/gas", "passwordFile": "~/card/keys/gas-password",
 "private": ["~/pqaa-master"]}
```

- `sender` is the wallet that pays for the freeze: a keystore file, or the name of one in `~/.foundry/keystores`.
- `private` lists other places that the agent's user must not read, such as the master key and its witness.
- `name` (default `main`) tells several cards apart. `shared` (default `/Users/Shared/agent-card`) is the folder that the agent's user can reach.

## 3. Start, and check

```sh
python3 scripts/card_service.py install --dir ~/card
python3 scripts/card_service.py status --dir ~/card
python3 scripts/card_service.py check-agent --dir ~/card --user cardagent
```

`check-agent` asks for your `sudo` password. As the agent's user, it tries to read and change your files, and it must fail each time. It then sends the
approver a request that is refused, to see that the agent can ask. **Do not fund the card before it says "is kept out, and can ask".**

The agent asks with its own copy of the program:

```sh
python3 /Users/Shared/agent-card/card_approver.py ask --socket /Users/Shared/agent-card/main.sock …
```

`uninstall` stops all three and keeps your directory. Run `install` again after you change `card.json` or update the programs: the services run copies in
`~/card/bin`.

## Tests

`python3 scripts/tests/test_card_service.py`. With `CARD_LAUNCHD=true`, on a Mac, it starts real services under a test name, kills each one, and lets a
thief pay: each comes back, and the watcher freezes the card and stays stopped. With `CARD_SUDO=true`, which CI uses, it runs `check-agent` against
another user, with good and with bad permissions. CI has no Mac, so it does not run the first.

## Limits

- **Nothing runs until you log in.** After a restart of the Mac, the card is not watched before that.
- The Mac stays awake while the watcher runs, but **a closed laptop still sleeps**. Then nothing is watched and no mail comes. Use a Mac that stays open and on power.
- `check-agent` looks at the files it knows of. It cannot find a copy of a key that you left elsewhere.
- The logs in your directory grow without limit, slowly.
