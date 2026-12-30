#!/usr/bin/env python3
"""The agent card with its approver and watcher on a live chain (scripts/sepolia/agent-card-demo.md).

The agent asks the approver before it pays. A small payment is approved by the rules and a larger one by the owner, and the watcher
leaves both alone. Then a tricked agent pays without approval, and the watcher must freeze the card on its own. The record says how long
that took. Settings are those of agent_card_demo.py, plus GUARD_RPC2, a second endpoint for the watcher.

Here the agent and the owner are one user, so the approver runs with --allow-same-user. In real use they must be two.
"""
import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time

import agent_card_demo as d

SCRIPTS = d.ROOT / "scripts"
WATCHER, APPROVER = ([sys.executable, str(SCRIPTS / n)] for n in ("card_watcher.py", "card_approver.py"))
PATIENCE = 600  # seconds to wait for the freeze


def events(path):
    out = []
    for line in path.read_text().splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:  # still being written
            pass
    return out


def wait_for(event, path, process, seconds):
    end = time.time() + seconds
    while time.time() < end:
        for e in events(path):
            if e["event"] == event:
                return e
        if process.poll():
            d.die(f"{path.stem} stopped: {path.with_suffix('.err').read_text().strip()[-300:]}")
        time.sleep(0.5)
    d.die(f"{path.stem}: no `{event}` after {seconds} s")


def timestamp(block):
    p = d.call("block", block, "--field", "timestamp")
    return int(p.stdout.split()[0])


def main(processes, sockets):
    owner, start = d.check()
    shop, thief = d.payee("shop"), d.payee("thief")
    from_block = int(d.cast("block-number"))
    d.DEMO.mkdir(parents=True, exist_ok=True)
    agent, freezer = d.new_key("agent", "H10"), d.new_key("freezer", "H5")
    d.say("Set up")
    d.grant(owner, agent, d.PAY)
    d.grant(owner, freezer, d.FREEZE)
    d.act("owner funds the card with 200", owner, d.TOKEN, d.cast("calldata", "transfer(address,uint256)", d.CARD, 200 * d.ONE))

    # The approver: up to 1 passes by itself, 2 a day. More waits for the owner.
    own = d.DEMO / "owner"
    own.mkdir(mode=0o700)
    (own / "rules.json").write_text(json.dumps({"decimals": 6, "payees": {shop: {
        "name": "Shop", "max": 5 * d.ONE, "auto": d.ONE, "autoPerDay": 2 * d.ONE}}}))
    (own / "ledger.jsonl").touch(mode=0o600)
    socket = str(pathlib.Path(sockets) / "s")

    def begin(name, cmd):
        log = d.DEMO / f"{name}.jsonl"
        with open(log, "w") as out, open(log.with_suffix(".err"), "w") as err:
            p = subprocess.Popen([str(c) for c in cmd], stdout=out, stderr=err)
        processes.append(p)
        return log, p

    alog, aproc = begin("approver", [*APPROVER, "serve", "--dir", own, "--socket", socket, "--allow-same-user"])
    wait_for("serving", alog, aproc, 20)

    # The watcher: a freeze signed now, and a wallet of its own.
    rpcs = [x for u in (os.environ["ETH_RPC_URL"], d.env("GUARD_RPC2")) for x in ("--rpc", u)]
    d.run([*WATCHER, "sign", *rpcs[:2], "--card", d.CARD, "--grant", freezer.grant, "--key-dir", freezer.dir, "--out", d.DEMO / "freeze.json"])
    word = secrets.token_hex(16)
    (d.DEMO / "gas-password").write_text(word)
    d.run(["cast", "wallet", "new", d.DEMO, "gas", "--unsafe-password", word])
    gas = d.cast("wallet", "address", "--keystore", d.DEMO / "gas", "--password-file", d.DEMO / "gas-password")
    money = max(2 * 10**16, 60 * int(d.cast("gas-price")) * 2_000_000)  # the watcher wants 20 freezes at the current price
    r = json.loads(d.cast("send", gas, "--value", money, *d.SENDER, "--nonce", d.tx_nonce[0], "--json"))
    d.tx_nonce[0] += 1
    d.record("owner gives the watcher gas money", r)
    time.sleep(12)  # one more block, so that both endpoints have the money
    wlog, wproc = begin("watcher", [*WATCHER, "watch", *rpcs, "--card", d.CARD, "--agent-grant", agent.grant, "--ledger", own / "ledger.jsonl",
                                    "--freeze", d.DEMO / "freeze.json", "--from-block", from_block, "--sender", d.DEMO / "gas",
                                    "--password-file", d.DEMO / "gas-password"])
    wait_for("watching", wlog, wproc, 60)

    def ask(leaf, amount, ref, want):
        p = d.run([*APPROVER, "ask", "--socket", socket, "--leaf", leaf, "--payee", shop, "--amount", amount, "--ref", ref], ok=False)
        answer = json.loads(p.stdout)
        if answer["status"] != want:
            d.die(f"the approver should have said {want}: {answer}")
        d.steps.append(dict(step=f"agent asks to pay the shop {amount // d.ONE}", result=want))
        d.say(f"  agent asks to pay the shop {amount // d.ONE}: {want}")
        return answer

    def pay(what, units, name, before, refused=None):
        ref = "0x" + name.encode().hex().ljust(64, "0")
        d.act(what, agent, d.CARD, d.cast("calldata", d.PAY, shop, units * d.ONE, ref), refused, lambda leaf: before(leaf, units * d.ONE, ref))

    def owner_approves(leaf, amount, ref):
        i = ask(leaf, amount, ref, "pending")["id"]
        d.run([*APPROVER, "approve", "--dir", own, i])
        ask(leaf, amount, ref, "approved")

    d.say("Normal use")
    pay("agent pays the shop 1", 1, "inv-1", lambda *a: ask(*a, "approved"))
    pay("agent pays the shop 3, approved by the owner", 3, "inv-2", owner_approves)
    time.sleep(30)  # enough for the watcher to look at both many times
    if wproc.poll() is not None or [e for e in events(wlog) if e["event"] == "alarm"]:
        d.die(f"the watcher reacted to a good payment: {events(wlog)[-3:]}")
    d.say("  the watcher leaves both alone")

    d.say("The agent is tricked")
    pay("agent pays the shop 2 without approval", 2, "bad-1", lambda *a: ask(*a, "pending"))
    bad = d.steps[-1]
    wait_for("frozen", wlog, wproc, PATIENCE)
    log = events(wlog)
    alarm = next(e for e in log if e["event"] == "alarm")
    if alarm["tx"] != bad["tx"]:
        d.die(f"the alarm was about another transaction: {alarm}")
    sent = list(dict.fromkeys(e["tx"] for e in log if e["event"] == "freeze-sent"))
    for tx in sent:
        p = d.run(["cast", "receipt", tx, "--json", "--async"], ok=False)
        r = json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip().startswith("{") else None
        if r and r["status"] == "0x1" and any(x["address"].lower() == d.CARD.lower() for x in r["logs"]):
            break
    else:
        d.die(f"the card is frozen, but by none of the watcher's transactions: {sent}")
    d.record("the watcher freezes the card", r, result="succeeded")
    blocks = d.steps[-1]["block"] - bad["block"]
    seconds = timestamp(d.steps[-1]["block"]) - timestamp(bad["block"])
    d.say(f"  {blocks} blocks and {seconds} s after the bad payment")
    pay("agent pays the shop 1 more", 1, "bad-2", lambda *a: ask(*a, "approved"), "CardFrozen()")

    d.say("The owner takes the rest back")
    d.act("owner closes the card", owner, d.CARD, d.selector(d.CLOSE))
    end = dict(shop=d.balance(shop), thief=d.balance(thief), card=d.balance(d.CARD), account=d.balance(d.ACCOUNT) - start)
    if end != dict(shop=6 * d.ONE, thief=0, card=0, account=-6 * d.ONE):
        d.die(f"unexpected balances: {end}")
    total = sum(s.get("gasUsed", 0) for s in d.steps)
    d.say(f"Done: the watcher froze the card {blocks} blocks ({seconds} s) after the bad payment. The owner has the rest. {total:,} gas.")
    print(json.dumps(dict(chainId=d.CHAIN, account=d.ACCOUNT, card=d.CARD, token=d.TOKEN, masterKeyId=owner.id, agentKeyId=agent.id,
                          freezeKeyId=freezer.id, watcherWallet=gas, freezeAfter=dict(blocks=blocks, seconds=seconds), freezesSent=len(sent),
                          steps=d.steps, watcherLog=log, tokenUnits=end, totalGasUsed=total), indent=1))


if __name__ == "__main__":
    os.environ.setdefault("GUARD_RPC2", "https://sepolia.gateway.tenderly.co")
    d.init()
    running = []
    with tempfile.TemporaryDirectory(dir="/tmp") as t:  # a socket's path must be short
        try:
            main(running, t)
        finally:
            for x in running:
                x.kill()
                x.wait()
