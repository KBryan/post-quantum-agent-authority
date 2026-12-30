#!/usr/bin/env python3
"""The agent's side of an agent card: ask, sign and pay (docs/agent-card-pay.md). Runs as the agent's user.

  card_pay.py init --dir DIR                                make the agent's key and gas wallet, and print what the owner needs
  card_pay.py pay  --dir DIR --payee A --amount N --ref R [--note TEXT] [--wait S]

DIR holds pay.json, which the owner's set-up writes. The amount is in the token's smallest unit. REF names the invoice, and the card pays
each one once. Nothing is signed before the approver has said yes. Run the same command again after a wait or a failure: it goes on where it
stopped, and cannot pay twice.

Exit codes: 0 paid, 1 refused or failed, 3 waiting for a person.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import sys
import time

CALL_GAS, TX_GAS = 800_000, 2_500_000
EXECUTE = "execute((uint256,uint256,address,uint256,bytes,uint256,uint64),(bytes,bytes,bytes32[][]))"
REASONS = ("CardFrozen()", "CardExpired()", "NotPayee()", "BadAmount()", "AlreadyPaid()", "PeriodLimit()", "TotalLimit()")
LIFE = 1800  # seconds that a signed payment is valid


def out(status, **more):
    print(json.dumps(dict(status=status, **more)), flush=True)
    sys.exit(dict(paid=0, pending=3).get(status, 1))


def run(*cmd, ok=True):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if ok and p.returncode:
        out("failed", reason=f"{pathlib.Path(str(cmd[0])).name} {cmd[1]}: {(p.stderr or p.stdout).strip()[:300]}")
    return p


class Agent:
    def __init__(self, path):
        self.dir = pathlib.Path(path).expanduser().resolve()
        st = self.dir.stat()
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            sys.exit(f"card_pay.py: {self.dir} must be yours alone (chmod 700)")
        own = self.dir / "bin"
        self.cast_bin, self.pqaa_bin = (own / n if (own / n).exists() else n for n in ("cast", "pqaa"))
        self.key, self.gas, self.password = self.dir / "key", self.dir / "gas", self.dir / "gas-password"

    def cast(self, *a, ok=True):
        return run(self.cast_bin, *a, ok=ok)

    def pqaa(self, *a):
        return json.loads(run(self.pqaa_bin, *a).stdout)

    def init(self):
        if self.key.exists():
            sys.exit("card_pay.py: there is a key here already")
        k = self.pqaa("keygen", "--dir", self.key, "--witness", self.dir / "key-witness", "--lms", "H10", "--ots", "W4")
        word = secrets.token_hex(16)
        self.password.touch(mode=0o600)
        self.password.write_text(word)
        self.cast("wallet", "new", self.dir, "gas", "--unsafe-password", word)
        wallet = self.cast("wallet", "address", "--keystore", self.gas, "--password-file", self.password).stdout.strip()
        print(json.dumps(dict(keyId=k["keyId"], publicKey=k["publicKey"], wallet=wallet)))

    def refusal(self, data):
        """Why the card would refuse this payment now, or None."""
        p = self.cast("call", self.c["card"], "--data", data, "--from", self.c["account"], "--rpc-url", self.c["rpc"], ok=False)
        if p.returncode == 0:
            return None
        text = p.stdout + p.stderr
        for r in REASONS:
            if r[:-2] in text or self.cast("sig", r).stdout.strip()[2:] in text:
                return r[:-2]
        out("failed", reason=f"the card cannot be asked: {text.strip()[:300]}")

    def ask(self, r):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(self.c["socket"])
            s.sendall(json.dumps(r).encode() + b"\n")
            return json.loads(s.makefile().readline())

    def pay(self, a):
        payee, ref = a.payee.lower(), a.ref.lower()
        if not re.fullmatch(r"0x[0-9a-f]{40}", payee) or a.amount <= 0:
            sys.exit("card_pay.py: the payee or the amount is wrong")
        if not re.fullmatch(r"0x[0-9a-f]{64}", ref):
            ref = "0x" + hashlib.sha256(a.ref.encode()).hexdigest()  # a readable invoice number
        self.c = json.loads((self.dir / "pay.json").read_text())
        self.public = self.pqaa("pubkey", "--dir", self.key)["publicKey"]
        with open(self.dir / "lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.locked(payee, a.amount, ref, a)

    def locked(self, payee, amount, ref, a):
        folder = self.dir / "payments"
        folder.mkdir(exist_ok=True)
        f = folder / hashlib.sha256(f"{payee} {ref}".encode()).hexdigest()[:16]
        s = json.loads(f.read_text()) if f.exists() else {}

        def save():
            t = f.with_suffix(".new")
            with open(t, "w") as x:
                x.write(json.dumps(s))
                x.flush()
                os.fsync(x.fileno())
            t.replace(f)

        data = self.cast("calldata", "pay(address,uint256,bytes32)", payee, amount, ref).stdout.strip()
        why = self.refusal(data)
        if why == "AlreadyPaid":
            out("paid", ref=ref, tx=s.get("tx"), note="this invoice was paid before")
        if why:
            out("refused", by="card", reason=why, ref=ref)

        # A leaf signs one message only. If its message has expired or was for another amount, take a new one.
        now = int(self.cast("block", "latest", "--field", "timestamp", "--rpc-url", self.c["rpc"]).stdout.split()[0])
        if not s or s["amount"] != amount or s.get("deadline", now + LIFE) < now + 60:
            s = dict(payee=payee, amount=amount, ref=ref, leaf=self.pqaa("reserve", "--dir", self.key)["leaf"])
            save()

        if a.without_asking:
            print("NOT ASKING: the watcher should freeze the card", file=sys.stderr)
        else:
            end = time.time() + a.wait
            while True:
                try:
                    answer = self.ask(dict(leaf=s["leaf"], payee=payee, amount=amount, ref=ref, note=a.note))
                except (OSError, ValueError) as e:
                    out("failed", reason=f"the approver does not answer: {type(e).__name__}", ref=ref)
                if answer["status"] != "pending" or time.time() >= end:
                    break
                time.sleep(1)
            if answer["status"] == "pending":
                out("pending", id=answer["id"], ref=ref)
            if answer["status"] != "approved":
                out("refused", by="approver", reason=answer.get("reason"), ref=ref)

        if "deadline" not in s:
            s["deadline"] = now + LIFE
            save()
        c = self.c
        digest = self.pqaa("digest", "execute", "--chain-id", c["chainId"], "--account", c["account"], "--grant-id", c["grant"], "--nonce", s["leaf"],
                           "--target", c["card"], "--value", 0, "--data", data, "--call-gas", CALL_GAS, "--deadline", s["deadline"])["digest"]
        signature = self.pqaa("sign", "--dir", self.key, "--leaf", s["leaf"], "--digest", digest)["signature"]
        p = self.cast("send", c["account"], EXECUTE, f"({c['grant']},{s['leaf']},{c['card']},0,{data},{CALL_GAS},{s['deadline']})",
                      f"({self.public},{signature},[[]])", "--gas-limit", TX_GAS, "--keystore", self.gas, "--password-file", self.password,
                      "--rpc-url", c["rpc"], "--json")
        r = json.loads(p.stdout)
        s["tx"] = r["transactionHash"]
        save()
        # The account's transaction succeeds even if the card refuses. Only the card's own event shows that it paid.
        if r["status"] == "0x1" and any(x["address"].lower() == c["card"].lower() for x in r["logs"]):
            out("paid", tx=s["tx"], block=int(r["blockNumber"], 16), ref=ref)
        out("refused", by="card" if r["status"] == "0x1" else "account", tx=s["tx"], ref=ref)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    i, y = sub.add_parser("init"), sub.add_parser("pay")
    for x in (i, y):
        x.add_argument("--dir", required=True)
    y.add_argument("--payee", required=True)
    y.add_argument("--amount", type=int, required=True)
    y.add_argument("--ref", required=True, help="32 bytes of hex, or any text, which is hashed")
    y.add_argument("--note", default="")
    y.add_argument("--wait", type=float, default=0, help="seconds to wait for a person")
    y.add_argument("--without-asking", action="store_true", help="for tests: act like a tricked agent, so that the watcher freezes the card")
    a = p.parse_args()
    os.umask(0o077)
    agent = Agent(a.dir)
    agent.init() if a.cmd == "init" else agent.pay(a)


if __name__ == "__main__":
    main()
