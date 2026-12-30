#!/usr/bin/env python3
"""Watches an agent spending card, and freezes it at the first payment nobody recorded (docs/agent-card-watcher.md).

  card_watcher.py sign  --rpc URL --card 0x.. --grant ID --key-dir DIR --out freeze.json
  card_watcher.py watch --rpc URL [--rpc URL]... --card 0x.. --agent-grant ID --ledger payments.jsonl --freeze freeze.json
                        --from-block N --sender KEYSTORE_ACCOUNT --password-file FILE

`sign` uses the freeze key once, to sign a freeze that works until the card or the grant expires. `watch` holds that file and a
wallet for gas, but no key of the account. Needs `cast`; `sign` also needs `pqaa` (PQAA_BIN).
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = os.environ.get("PQAA_BIN") or str(ROOT / "rust/target/release/pqaa")
EXECUTE = "execute((uint256,uint256,address,uint256,bytes,uint256,uint64),(bytes,bytes,bytes32[][]))"
CALL_GAS = 800_000  # what the freeze itself may use; it needs about 120,000 at Amsterdam prices
TX_GAS = 2_000_000
OVERLAP = 200  # blocks read again each time, in case an endpoint gave its newest logs late or the chain changed


def say(event, **more):
    print(json.dumps(dict(time=int(time.time()), event=event, **more)), flush=True)


def die(msg):
    sys.exit(f"card_watcher.py: {msg}")


def run(*cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=60)
    if p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd[:2]))}: {(p.stderr or p.stdout).strip()[:300]}")
    return p.stdout.strip()


def cast(*a):
    return run("cast", *a)


class Reverted(Exception):
    pass


class Declined(Exception):
    """The endpoint works, but did not do this: for example, it already has the transaction."""


class Node:
    """One RPC endpoint."""

    def __init__(self, url):
        self.url, self.next = url, None
        self.skip_until = 0
        self.max_fee = self.tip = 0  # of the last freeze sent here

    def rpc(self, method, *params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        req = urllib.request.Request(self.url, body, {"content-type": "application/json", "user-agent": "card-watcher"})
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.load(r)
        if out.get("error"):
            text = json.dumps(out["error"])
            raise (Reverted if "revert" in text.lower() else Declined)(text[:300])
        return out["result"]

    def call(self, to, data, sender=None):
        tx = dict(to=to, data=data, **({"from": sender, "gas": hex(TX_GAS)} if sender else {}))
        return self.rpc("eth_call", tx, "latest")

    def number(self, to, sig):
        return int(self.call(to, SEL[sig]), 16)

    def logs(self, addresses, topics):
        """New logs since the last call, plus the overlap."""
        head, out = int(self.rpc("eth_blockNumber"), 16), []
        start, size = self.next, 2000
        while start <= head:
            end = min(start + size - 1, head)
            try:
                out += self.rpc("eth_getLogs", {"address": addresses, "topics": [topics], "fromBlock": hex(start),
                                                "toBlock": hex(end)})
            except Reverted:
                raise
            except Exception:
                if size == 1:
                    raise
                size = max(1, size // 4)  # endpoints limit the range differently
                continue
            start = end + 1
        self.next = max(self.first, head + 1 - OVERLAP)
        return out


def ask(nodes, f):
    """f(node) from every node that answers, all at once. A revert is an answer: None. A node that fails is left out for the next
    30 seconds, so that a hanging one does not slow every step, unless no other is left."""

    def one(n):
        try:
            return [f(n)]
        except Reverted:
            return [None]
        except Declined as e:
            say("endpoint-declined", endpoint=nodes.index(n), error=str(e)[:200])
            return []
        except Exception as e:
            n.skip_until = time.time() + 30
            say("endpoint-failed", endpoint=nodes.index(n), error=str(e)[:200].replace(n.url, "<endpoint>"))
            return []

    use = [n for n in nodes if n.skip_until < time.time()] or nodes
    with concurrent.futures.ThreadPoolExecutor(len(use)) as ex:
        return [x for got in ex.map(one, use) for x in got]


SEL = {}


def load_selectors():
    for s in ("frozen()", "expiry()", "account()", "freeze()"):
        SEL[s] = cast("sig", s)


# ─────────────────────────── sign ───────────────────────────


def sign_execute(key_dir, chain, account, grant, target, data, call_gas, deadline):
    """A signed `execute`, as calldata, with the leaf it uses."""
    pq = lambda *a: json.loads(run(BIN, *a))
    public = pq("pubkey", "--dir", key_dir)["publicKey"]
    leaf = pq("reserve", "--dir", key_dir)["leaf"]
    digest = pq("digest", "execute", "--chain-id", chain, "--account", account, "--grant-id", grant, "--nonce", leaf, "--target",
                target, "--value", 0, "--data", data, "--call-gas", call_gas, "--deadline", deadline)["digest"]
    s = pq("sign", "--dir", key_dir, "--leaf", leaf, "--digest", digest)["signature"]
    return leaf, cast("calldata", EXECUTE, f"({grant},{leaf},{target},0,{data},{call_gas},{deadline})", f"({public},{s},[[]])")


def sign(a):
    node = Node(a.rpc[0])
    out = pathlib.Path(a.out)
    if out.exists():
        die(f"{out} exists")
    account = "0x" + node.call(a.card, SEL["account()"])[-40:]
    chain, deadline = int(node.rpc("eth_chainId"), 16), node.number(a.card, "expiry()") - 1
    leaf, data = sign_execute(a.key_dir, chain, account, a.grant, a.card, SEL["freeze()"], CALL_GAS, deadline)
    with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(dict(chainId=chain, account=account, card=a.card, leaf=leaf, deadline=deadline, calldata=data), f, indent=1)
    if not works(node, account, data, None):
        die(f"signed with leaf {leaf}, but the account would refuse it: is grant {a.grant} for freeze() and live?")
    say("signed", file=str(out), leaf=leaf, deadline=deadline)


def works(node, account, data, sender):
    """Would this freeze work now?"""
    try:
        return int(node.call(account, data, sender or "0x000000000000000000000000000000000000dEaD")[2:66], 16) == 1
    except Reverted:
        return False


# ─────────────────────────── watch ───────────────────────────


def ledger(path):
    """The recorded payments: their leaves, and (payee, amount, ref). A line that cannot be read records nothing."""
    leaves, payments = set(), set()
    try:
        lines = pathlib.Path(path).read_text().splitlines()
    except OSError as e:
        say("ledger-unreadable", error=str(e))
        return leaves, payments
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            x = json.loads(line)
            leaf, pay = int(x["leaf"]), (int(x["payee"], 16), int(x["amount"]), int(x["ref"], 16))
        except (ValueError, KeyError, TypeError):
            say("ledger-line-unreadable", line=i + 1)
            continue
        leaves.add(leaf)
        payments.add(pay)
    return leaves, payments


class Watcher:
    def __init__(self, a):
        self.a = a
        self.nodes = [Node(u) for u in a.rpc]
        for n in self.nodes:
            n.first = n.next = a.from_block
        f = json.loads(pathlib.Path(a.freeze).read_text())
        self.account, self.data, self.chain = f["account"], f["calldata"], f["chainId"]
        if f["card"].lower() != a.card.lower():
            die("the freeze is for another card")
        self.wallet = ["--keystore" if "/" in a.sender else "--account", a.sender, "--password-file", a.password_file]
        self.sender = cast("wallet", "address", *self.wallet)
        self.authorised = cast("keccak", "0x" + b"Authorised(bytes32,uint256,uint256,bytes32)".hex())
        self.paid = cast("keccak", "0x" + b"Paid(address,uint256,bytes32)".hex())
        self.expiry = None

    def frozen(self):
        """True only if every endpoint that answers says so: one wrong endpoint must not end the watch."""
        got = ask(self.nodes, lambda n: n.number(self.a.card, "frozen()") == 1)
        return bool(got) and all(got)

    def check(self):
        """Is the watcher able to freeze? Returns what is wrong."""
        chains = ask(self.nodes, lambda n: int(n.rpc("eth_chainId"), 16))
        if not chains:
            return "no endpoint answers"
        if any(c != self.chain for c in chains):
            return f"an endpoint is not on chain {self.chain}"
        if not all(ask(self.nodes, lambda n: works(n, self.account, self.data, self.sender))):
            return "the account refuses the signed freeze: used, expired or revoked"
        price = max(ask(self.nodes, lambda n: int(n.rpc("eth_gasPrice"), 16)) or [0])
        money = min(ask(self.nodes, lambda n: int(n.rpc("eth_getBalance", self.sender, "latest"), 16)) or [0])
        if money < 20 * price * TX_GAS:
            return f"{self.sender} has too little for gas: {money} wei, wants {20 * price * TX_GAS}"

    def unknown(self):
        """The first use of the agent's key that the ledger does not explain, seen by any endpoint."""
        # Logs first, then the ledger: a payment is recorded before it is sent, so its record is always visible here.
        logs = [x for got in ask(self.nodes, lambda n: n.logs([self.account, self.a.card], [self.authorised, self.paid])) or []
                for x in got or []]
        leaves, payments = ledger(self.a.ledger)
        for x in logs:
            try:
                why = self.explain(x, leaves, payments)
            except (KeyError, IndexError, ValueError, TypeError, AttributeError) as e:
                say("log-unreadable", error=repr(e)[:200])
                continue
            if why:
                return why

    def explain(self, x, leaves, payments):
        """What is wrong with this log, if anything."""
        t, address = x["topics"], x["address"].lower()
        if address == self.a.card.lower() and t[0] == self.paid:
            pay = (int(t[1], 16), int(x["data"], 16), int(t[2], 16))
            if pay not in payments:
                return dict(why="unknown payment", payee="0x" + t[1][-40:], amount=pay[1], ref=t[2], tx=x["transactionHash"])
        elif address == self.account.lower() and t[0] == self.authorised and int(t[3], 16) == self.a.agent_grant:
            if int(t[2], 16) not in leaves:
                return dict(why="unknown use of the agent's key", leaf=int(t[2], 16), tx=x["transactionHash"])

    def send(self, n):
        """Send the freeze to one endpoint with a high fee, or replace the last one sent there with a higher fee. Only this endpoint's own
        answers are used, so a wrong one cannot spoil what the others get."""
        base = int(n.rpc("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
        tip = int(n.rpc("eth_maxPriorityFeePerGas"), 16)
        money = int(n.rpc("eth_getBalance", self.sender, "latest"), 16)
        nonce = int(n.rpc("eth_getTransactionCount", self.sender, "latest"), 16)
        # Nodes replace a waiting transaction only if both fees rise by at least a tenth.
        n.tip = max(10 * tip, 2 * n.tip, 10**6)
        n.max_fee = min(max(4 * base + n.tip, 5 * n.max_fee // 4), money // TX_GAS)
        n.tip = min(n.tip, n.max_fee)
        raw = cast("mktx", self.account, self.data, *self.wallet, "--chain", self.chain, "--nonce", nonce, "--gas-limit", TX_GAS,
                   "--gas-price", n.max_fee, "--priority-gas-price", n.tip, "--rpc-url", n.url)
        tx = n.rpc("eth_sendRawTransaction", raw)
        say("freeze-sent", endpoint=self.nodes.index(n), tx=tx, nonce=nonce, tipWei=n.tip, maxFeeWei=n.max_fee)

    def freeze(self):
        """Never gives up: ends only when the card is frozen."""
        while True:
            if self.frozen():
                return say("frozen")
            ask(self.nodes, self.send)
            until = time.time() + self.a.resend
            while time.time() < until:
                time.sleep(0.5)
                if self.frozen():
                    return say("frozen")

    def watch(self):
        if self.frozen():
            return say("frozen")
        wrong = self.check()
        if wrong:
            die(f"not watching: {wrong}")
        self.expiry = max(x for x in ask(self.nodes, lambda n: n.number(self.a.card, "expiry()")) if x)
        say("watching", card=self.a.card, sender=self.sender, endpoints=len(self.nodes))
        checked = time.time()
        while True:
            alarm = self.unknown()
            if alarm:
                say("alarm", **alarm)
                return self.freeze()
            if time.time() > self.expiry:
                return say("expired")
            if time.time() - checked > self.a.check_every:
                if self.frozen():
                    return say("frozen")
                checked, wrong = time.time(), self.check()
                say(*(("ok",) if not wrong else ("CANNOT-FREEZE",)), **({"problem": wrong} if wrong else {}))
            time.sleep(self.a.interval)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s, w = sub.add_parser("sign"), sub.add_parser("watch")
    for x in (s, w):
        x.add_argument("--rpc", action="append", required=True)
        x.add_argument("--card", required=True)
    s.add_argument("--grant", type=int, required=True)
    s.add_argument("--key-dir", required=True)
    s.add_argument("--out", required=True)
    w.add_argument("--agent-grant", type=int, required=True)
    w.add_argument("--ledger", required=True)
    w.add_argument("--freeze", required=True)
    w.add_argument("--from-block", type=int, required=True, help="the card's deployment block")
    w.add_argument("--sender", required=True, help="a foundry keystore account, or the path of a keystore file")
    w.add_argument("--password-file", required=True)
    w.add_argument("--interval", type=float, default=2, help="seconds between looks")
    w.add_argument("--resend", type=float, default=12, help="seconds before a higher fee")
    w.add_argument("--check-every", type=float, default=300, help="seconds between checks that the freeze still works")
    a = p.parse_args()
    load_selectors()
    sign(a) if a.cmd == "sign" else Watcher(a).watch()


if __name__ == "__main__":
    main()
