#!/usr/bin/env python3
"""A card on Sepolia that stays open (scripts/sepolia/agent-card-demo.md). Run by agent-card-demo.sh.

Without an argument: grants `pay` to the key that the agent's user made and `freeze` to a new key, funds the card, signs the freeze, gives
the watcher and the agent gas money, and fills the owner's directory for scripts/card_service.py. With `close`: the owner takes the rest back.

Settings are those of agent_card_demo.py, plus
  PQAA_AGENT, PQAA_AGENT_DIR   what card_pay.py init printed, and the agent's directory
  GUARD_RPC2                   the watcher's second endpoint
  PQAA_CARD_NAME, PQAA_SHARED  the services' name and the folder that both users reach
"""
import json
import os
import pathlib
import secrets
import sys
import types

import agent_card_demo as d


def give_gas(what, to):
    """Enough for 20 transactions at the current price, and no less than 0.02 ETH."""
    money = max(2 * 10**16, 60 * int(d.cast("gas-price")) * 2_000_000)
    r = json.loads(d.cast("send", to, "--value", money, *d.SENDER, "--nonce", d.tx_nonce[0], "--json"))
    d.tx_nonce[0] += 1
    if r["status"] != "0x1":
        d.die(f"{what}: transaction {r['transactionHash']} reverted")
    d.record(what, r)


def report(owner, **more):
    print(json.dumps(dict(chainId=d.CHAIN, account=d.ACCOUNT, card=d.CARD, token=d.TOKEN, masterKeyId=owner.id, **more, steps=d.steps,
                          totalGasUsed=sum(s.get("gasUsed", 0) for s in d.steps)), indent=1))


def start():
    owner, _ = d.check()
    x = json.loads(d.env("PQAA_AGENT"))
    agent = types.SimpleNamespace(id=x["keyId"], grant=0)
    from_block, shop = int(d.cast("block-number")), d.payee("shop")
    d.DEMO.mkdir(parents=True, exist_ok=True)
    out = d.DEMO.parent.resolve()
    freezer = d.new_key("freezer", "H5")
    d.say("Set up")
    d.grant(owner, agent, d.PAY)
    d.grant(owner, freezer, d.FREEZE)

    own = out / "owner"
    own.mkdir(mode=0o700)
    rpc = os.environ["ETH_RPC_URL"]
    d.run([sys.executable, d.ROOT / "scripts/card_watcher.py", "sign", "--rpc", rpc, "--card", d.CARD, "--grant", freezer.grant, "--key-dir",
           freezer.dir, "--out", own / "freeze.json"])
    word = secrets.token_hex(16)
    (own / "gas-password").write_text(word)
    d.run(["cast", "wallet", "new", own, "gas", "--unsafe-password", word])
    gas = d.cast("wallet", "address", "--keystore", own / "gas", "--password-file", own / "gas-password")
    give_gas("owner gives the watcher gas money", gas)
    give_gas("owner gives the agent gas money", x["wallet"])

    name = os.environ.get("PQAA_CARD_NAME") or "main"
    shared = pathlib.Path(os.environ.get("PQAA_SHARED") or "/Users/Shared/agent-card")
    # Up to 1 passes by itself, 2 a day. More waits for the owner.
    (own / "rules.json").write_text(json.dumps({"decimals": 6, "payees": {shop: {
        "name": "Shop", "max": 5 * d.ONE, "auto": d.ONE, "autoPerDay": 2 * d.ONE}}}, indent=1))
    private = [out, pathlib.Path(d.env("PQAA_KEY_DIR")).resolve(), pathlib.Path("~/pqaa-sepolia").expanduser(),
               pathlib.Path("~/.foundry/keystores").expanduser()]
    (own / "card.json").write_text(json.dumps(dict(
        name=name, card=d.CARD, agentGrant=agent.grant, fromBlock=from_block, rpc=[rpc, d.env("GUARD_RPC2")], sender=str(own / "gas"),
        passwordFile=str(own / "gas-password"), shared=str(shared), private=[str(p) for p in private if p.exists()]), indent=1))
    (out / "pay.json").write_text(json.dumps(dict(
        rpc=rpc, chainId=d.CHAIN, account=d.ACCOUNT, card=d.CARD, grant=agent.grant, socket=str(shared / f"{name}.sock")), indent=1))

    # The money comes last, when everything that protects it is ready to start.
    d.act("owner funds the card with 200", owner, d.TOKEN, d.cast("calldata", "transfer(address,uint256)", d.CARD, 200 * d.ONE))
    report(owner, agentKeyId=agent.id, freezeKeyId=freezer.id, agentWallet=x["wallet"], watcherWallet=gas, shop=shop,
           expiry=d.number(d.CARD, "expiry()(uint256)"))


def close():
    owner = d.Key(d.env("PQAA_KEY_DIR"))
    if d.cast("call", d.ACCOUNT, "masterKeyId()(bytes32)") != owner.id:
        d.die("PQAA_KEY_DIR is not the account's master key")
    left, before = d.balance(d.CARD), d.balance(d.ACCOUNT)
    if not left:
        d.die("the card is empty: nothing to take back")
    who = os.environ["PQAA_SENDER"] if d.true("PQAA_SENDER_UNLOCKED") else d.cast("wallet", "address", *d.SENDER)
    d.tx_nonce.append(int(d.cast("nonce", who, "--block", "pending")))
    d.act("owner closes the card", owner, d.CARD, d.selector(d.CLOSE))
    if d.balance(d.CARD) or d.balance(d.ACCOUNT) != before + left:
        d.die("the card is closed, but the balances are not as expected")
    d.say(f"Done: {left / d.ONE} came back. Stop the services with card_service.py uninstall.")
    report(owner, tokenUnits=dict(returned=left))


if __name__ == "__main__":
    os.environ.setdefault("GUARD_RPC2", "https://sepolia.gateway.tenderly.co")
    d.init()
    close() if sys.argv[1:] == ["close"] else start()
