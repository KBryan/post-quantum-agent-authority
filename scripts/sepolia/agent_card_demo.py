#!/usr/bin/env python3
"""The agent spending card, attacked on a live chain (scripts/sepolia/agent-card-demo.md).

The owner funds a card and gives one key a grant to pay and another a grant to freeze. The agent pays once. Then a
thief with the agent's key, and an agent gone rogue, try to drain the card. The freeze key stops them, and the owner
takes the rest back. Every signature is a real LMS signature from `pqaa`. Prints one JSON record on stdout.

A refusal inside the card is a transaction whose inner call fails. A refusal by the account reverts the whole
transaction, so it is checked with eth_call, which costs nothing. Each refusal must be for the expected reason.

  ETH_RPC_URL    RPC endpoint (read by cast)
  PQAA_ACCOUNT, PQAA_CARD, PQAA_TOKEN
  PQAA_KEY_DIR   the account's master key: uses 4 of its leaves
  PQAA_DEMO_DIR  a new directory outside the checkout, for the agent's and the freeze key
  PQAA_SENDER    the foundry keystore account that pays for gas; PQAA_SENDER_PASSWORD_FILE is optional
  PQAA_BIN       the pqaa binary (default: rust/target/release/pqaa)
  PQAA_REHEARSAL, PQAA_SENDER_UNLOCKED   true: for a local anvil chain (31337) only
"""
import json
import os
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
SEPOLIA, ANVIL = 11155111, 31337
CALL_GAS = 800_000  # a first payment writes several new storage slots, which cost far more at Amsterdam prices
TX_GAS = 2_500_000  # fixed, so that sending never depends on an estimate from a node that lags behind
GAS_BUDGET = 15_000_000  # the rehearsals used up to 8.9 million
ONE = 10**6
EXECUTE = "execute((uint256,uint256,address,uint256,bytes,uint256,uint64),(bytes,bytes,bytes32[][]))"
GRANT = ("grant((uint256,uint256,bytes32,bytes32,uint256,uint256,uint32,uint64,uint64,uint64),"
         "(bytes,bytes,bytes32[][]))")
PAY, FREEZE, CLOSE = "pay(address,uint256,bytes32)", "freeze()", "close()"


def die(msg):
    sys.exit(f"agent_card_demo.py: {msg}")


def say(msg):
    print(msg, file=sys.stderr, flush=True)


def run(cmd, ok=True):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if ok and p.returncode:
        die(f"{' '.join(map(str, cmd[:2]))} failed: {(p.stderr or p.stdout).strip()[:600]}")
    return p


def cast(*a):
    return run(["cast", *a]).stdout.strip()


def env(name):
    return os.environ.get(name) or die(f"{name} is not set")


def true(name):
    return os.environ.get(name) == "true"


def call(*cmd):
    """A read at the block of our last transaction. A public endpoint may answer from a node that does not have that block
    yet: any failure that is not a revert is tried again, so an old state is never taken for the answer."""
    block = max((s["block"] for s in steps if "block" in s), default=None)
    tag = "latest" if block is None else hex(block) if cmd[0] == "rpc" else str(block)
    cmd = [c.replace("BLOCK", tag) for c in map(str, cmd)]
    for _ in range(20):
        p = run(["cast", *cmd], ok=False)
        if p.returncode == 0 or "revert" in (p.stdout + p.stderr).lower():
            return p
        time.sleep(2)
    die(f"the node does not answer at block {tag}: {p.stderr.strip()[:300]}")


def number(to, sig, *args):
    p = call("call", to, sig, *args, "--block", "BLOCK")
    if p.returncode:
        die(f"{sig} reverted: {p.stderr.strip()[:300]}")
    return int(p.stdout.split()[0])


def selector(sig):
    return cast("sig", sig)


def keccak(hexdata):
    return cast("keccak", hexdata)


class Key:
    def __init__(self, directory, grant=0):
        self.dir, self.grant = directory, grant
        p = json.loads(run([BIN, "pubkey", "--dir", directory]).stdout)
        self.id, self.public = p["keyId"], p["publicKey"]

    def sign(self, op, fields, before=None):
        """Reserve the next leaf, sign the request with it, and return (leaf, auth tuple). `before(leaf)` runs before signing."""
        leaf = json.loads(run([BIN, "reserve", "--dir", self.dir]).stdout)["leaf"]
        if before:
            before(leaf)
        args = [x for k, v in fields.items() for x in ("--" + k, v)]
        digest = json.loads(run([BIN, "digest", op, "--chain-id", CHAIN, "--account", ACCOUNT, "--grant-id", self.grant,
                                 "--nonce", leaf, *args]).stdout)["digest"]
        s = json.loads(run([BIN, "sign", "--dir", self.dir, "--leaf", leaf, "--digest", digest]).stdout)
        # A grant's scope is one item, so the item is the root and its proof is empty.
        return leaf, f"({self.public},{s['signature']},{'[[]]' if self.grant else '[]'})"


def deadline():
    return int(cast("block", "latest", "--field", "timestamp")) + 1800


def send(sig, *args):
    r = json.loads(cast("send", ACCOUNT, sig, *args, *SENDER, "--gas-limit", TX_GAS, "--nonce", tx_nonce[0], "--json"))
    tx_nonce[0] += 1
    if r["status"] != "0x1":
        die(f"transaction {r['transactionHash']} reverted")
    return r


def record(what, r, **more):
    gas = int(r["gasUsed"], 16)
    steps.append(dict(step=what, tx=r["transactionHash"], block=int(r["blockNumber"], 16), gasUsed=gas, **more))
    say(f"  {what}: {more.get('result', 'done')}, {gas:,} gas, {r['transactionHash']}")


def execute(key, target, data, before=None):
    """The signed execute request, ready to send or to try."""
    d = deadline()
    leaf, auth = key.sign("execute", {"target": target, "value": 0, "data": data, "call-gas": CALL_GAS, "deadline": d},
                          before)
    return f"({key.grant},{leaf},{target},0,{data},{CALL_GAS},{d})", auth


def reason(data):
    """Why the card refuses this call from the account now, as an error selector; None if it does not."""
    p = call("rpc", "eth_call", json.dumps({"from": ACCOUNT, "to": CARD, "data": data}), "BLOCK")
    return None if p.returncode == 0 else p.stdout + p.stderr


def act(what, key, target, data, refused=None, before=None):
    """Send a signed call. `refused` names the card's error if the call must fail."""
    if target == CARD:
        why = reason(data)
        if refused is None and why is not None:
            die(f"{what}: the card would refuse it: {why.strip()[:300]}")
        if refused is not None and (why is None or selector(refused)[2:] not in why):
            die(f"{what}: expected {refused}, got {why}")
    req = execute(key, target, data, before)
    r = send(EXECUTE, *req)
    events = [x for x in r["logs"] if x["address"].lower() == ACCOUNT.lower() and x["topics"][0] == EXECUTED]
    if len(events) != 1:
        die(f"{what}: {len(events)} Executed events")
    success = int(events[0]["data"][-64:], 16) == 1
    if success != (refused is None):
        die(f"{what}: the inner call {'succeeded' if success else 'failed'}: {r['transactionHash']}")
    record(what, r, result="succeeded" if success else f"refused: {refused}")
    return req


def blocked(what, req, error):
    """The account itself refuses the request. Checked with eth_call: nothing is sent."""
    p = call("call", ACCOUNT, EXECUTE, *req, "--from", "0x000000000000000000000000000000000000dEaD", "--block", "BLOCK")
    out = p.stdout + p.stderr
    if p.returncode == 0 or (selector(error)[2:] not in out and error[:-2] not in out):
        die(f"{what}: expected {error}, got {out.strip()[:300]}")
    steps.append(dict(step=what, result=f"refused: {error}", checkedWith="eth_call"))
    say(f"  {what}: refused, {error}")


def grant(owner, key, sig):
    item = cast("abi-encode", "f(bytes32,address,bytes4)", keccak("0x" + b"pqaa.scope.call".hex()), CARD, selector(sig))
    root = keccak(keccak(item))
    d, now, until = deadline(), int(cast("block", "latest", "--field", "timestamp")), number(CARD, "expiry()(uint256)")
    leaf, auth = owner.sign("grant", {
        "delegate-key-id": key.id, "scope-root": root, "max-value-per-call": 0, "value-budget": 0, "max-uses": 1000,
        "valid-after": now, "valid-until": until, "deadline": d})
    r = send(GRANT, f"(0,{leaf},{key.id},{root},0,0,1000,{now},{until},{d})", auth)
    log = [x for x in r["logs"] if x["topics"][0] == GRANTED]
    key.grant = int(log[0]["topics"][1], 16)
    record(f"owner grants {sig.split('(')[0]}", r, grantId=key.grant)


def new_key(name, lms):
    d = DEMO / name
    run([BIN, "keygen", "--dir", d, "--witness", DEMO / (name + "-witness"), "--lms", lms, "--ots", "W4"])
    return Key(d)


def check():
    """Everything that can be wrong is checked before the first leaf is used. Returns the owner's key and the account's balance."""
    if CHAIN != SEPOLIA and not (true("PQAA_REHEARSAL") and CHAIN == ANVIL):
        die(f"chain {CHAIN} is not Sepolia")
    if ROOT in DEMO.resolve().parents:
        die("PQAA_DEMO_DIR is inside the checkout")
    if DEMO.exists() and any(DEMO.iterdir()):
        die("PQAA_DEMO_DIR is not empty: use a new one for each run")

    owner = Key(env("PQAA_KEY_DIR"))
    if cast("call", ACCOUNT, "masterKeyId()(bytes32)") != owner.id:
        die("PQAA_KEY_DIR is not the account's master key")
    if cast("call", CARD, "account()(address)").lower() != ACCOUNT.lower():
        die("the card belongs to another account")
    if cast("call", CARD, "token()(address)").lower() != TOKEN.lower():
        die("the card holds another token")
    if number(CARD, "total()(uint256)") or cast("call", CARD, "frozen()(bool)") != "false" or balance(CARD):
        die("the card was used before: deploy a new one")
    start = balance(ACCOUNT)
    if start < 200 * ONE:
        die("the account has fewer than 200 tokens")
    who = os.environ["PQAA_SENDER"] if true("PQAA_SENDER_UNLOCKED") else cast("wallet", "address", *SENDER)
    cost = GAS_BUDGET * int(cast("gas-price"))
    if int(cast("balance", who)) < cost:
        die(f"{who} may need up to {cost / 1e18:.4f} ETH for gas")

    tx_nonce.append(int(cast("nonce", who, "--block", "pending")))
    return owner, start


def main():
    owner, start = check()
    shop, thief = payee("shop"), payee("thief")
    if any(balance(a) for a in (shop, thief)):
        die("a demo address already holds this token")
    pay = lambda to, amount, ref: cast("calldata", PAY, to, amount, "0x" + ref.encode().hex().ljust(64, "0"))

    DEMO.mkdir(parents=True, exist_ok=True)
    agent, freezer = new_key("agent", "H10"), new_key("freezer", "H5")
    say("Set up")
    grant(owner, agent, PAY)
    grant(owner, freezer, FREEZE)
    act("owner funds the card with 200", owner, TOKEN, cast("calldata", "transfer(address,uint256)", CARD, 200 * ONE))

    say("Normal use")
    first = act("agent pays the shop 2", agent, CARD, pay(shop, 2 * ONE, "inv-1"))

    say("A thief has the agent's key")
    act("pays itself", agent, CARD, pay(thief, 5 * ONE, "x-1"), "NotPayee()")
    act("pays the shop 200 at once", agent, CARD, pay(shop, 200 * ONE, "x-2"), "BadAmount()")
    blocked("closes the card", execute(agent, CARD, selector(CLOSE)), "OutOfScope()")
    blocked("takes the account's own tokens",
            execute(agent, TOKEN, cast("calldata", "transfer(address,uint256)", thief, ONE)), "OutOfScope()")
    blocked("replays the first payment", first, "NonceUsed()")

    say("The agent goes rogue")
    act("pays the first invoice again", agent, CARD, pay(shop, 2 * ONE, "inv-1"), "AlreadyPaid()")
    act("drains 5", agent, CARD, pay(shop, 5 * ONE, "d-0"))
    act("drains 5 more", agent, CARD, pay(shop, 5 * ONE, "d-1"), "PeriodLimit()")

    say("The freeze key stops it")
    last = pay(shop, ONE, "d-2")
    if reason(last) is not None:
        die("the last payment must be possible before the freeze, or its refusal shows nothing")
    act("freeze", freezer, CARD, selector(FREEZE))
    act("agent pays the 1 that was left", agent, CARD, last, "CardFrozen()")

    say("The owner takes the rest back")
    act("owner closes the card", owner, CARD, selector(CLOSE))

    end = dict(shop=balance(shop), thief=balance(thief), card=balance(CARD), account=balance(ACCOUNT) - start)
    if end != dict(shop=7 * ONE, thief=0, card=0, account=-7 * ONE):
        die(f"unexpected balances: {end}")
    total = sum(s.get("gasUsed", 0) for s in steps)
    say(f"Done: the shop got 7 of 200, the thief 0, the owner has the rest. {total:,} gas.")
    print(json.dumps(dict(chainId=CHAIN, account=ACCOUNT, card=CARD, token=TOKEN, masterKeyId=owner.id, agentKeyId=agent.id,
                          freezeKeyId=freezer.id, steps=steps, tokenUnits=end, totalGasUsed=total), indent=1))


def balance(a):
    return number(TOKEN, "balanceOf(address)(uint256)", a)


def payee(name):
    return "0x" + keccak("0x" + b"pqaa.demo.".hex() + name.encode().hex())[-40:]


def init():
    global BIN, ACCOUNT, CARD, TOKEN, DEMO, CHAIN, SENDER, EXECUTED, GRANTED, steps, tx_nonce
    env("ETH_RPC_URL")
    BIN = os.environ.get("PQAA_BIN") or str(ROOT / "rust/target/release/pqaa")
    ACCOUNT, CARD, TOKEN = env("PQAA_ACCOUNT"), env("PQAA_CARD"), env("PQAA_TOKEN")
    DEMO = pathlib.Path(env("PQAA_DEMO_DIR"))
    CHAIN = int(cast("chain-id"))
    if true("PQAA_SENDER_UNLOCKED"):
        SENDER = ["--unlocked", "--from", env("PQAA_SENDER")]
    else:
        SENDER = ["--account", env("PQAA_SENDER")]
        if os.environ.get("PQAA_SENDER_PASSWORD_FILE"):
            SENDER += ["--password-file", os.environ["PQAA_SENDER_PASSWORD_FILE"]]
    EXECUTED = keccak("0x" + b"Executed(uint256,address,uint256,bool)".hex())
    GRANTED = keccak("0x" + b"GrantCreated(uint256,uint256,bytes32,bytes32)".hex())
    steps, tx_nonce = [], []


if __name__ == "__main__":
    init()
    main()
