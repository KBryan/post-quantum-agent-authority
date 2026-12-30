#!/usr/bin/env python3
"""Decides which agent card payments are expected, and records them in the ledger the watcher reads (docs/agent-card-approver.md).

The owner, as a user the agent cannot act as:
  card_approver.py serve   --dir DIR --socket PATH       answer the agent
  card_approver.py pending --dir DIR                     what waits for a person
  card_approver.py approve --dir DIR ID
  card_approver.py reject  --dir DIR ID

The agent, before it signs a payment:
  card_approver.py ask --socket PATH --leaf N --payee 0x.. --amount N --ref 0x.. [--note TEXT] [--wait SECONDS]

DIR belongs to the owner and holds rules.json, ledger.jsonl and the waiting requests.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import re
import socket
import socketserver
import struct
import sys
import time

MAX_REQUEST, MAX_PENDING, DAY = 4096, 50, 86400


class Refused(Exception):
    pass


def die(msg):
    sys.exit(f"card_approver.py: {msg}")


def whole(x, name):
    if type(x) is not int or not 0 <= x < 2**256:
        raise Refused(f"{name} is not a whole number")
    return x


def hexed(x, size, name):
    if type(x) is not str or not re.fullmatch(r"0x[0-9a-fA-F]{%d}" % (2 * size), x):
        raise Refused(f"{name} is not {size} bytes of hex")
    return x.lower()


def parse(raw):
    """The agent's request, checked. Nothing else of it is kept."""
    try:
        x = json.loads(raw)
    except (ValueError, RecursionError):
        raise Refused("not JSON")
    if type(x) is not dict or not {"leaf", "payee", "amount", "ref"} <= set(x) <= {"leaf", "payee", "amount", "ref", "note"}:
        raise Refused("wants leaf, payee, amount, ref, and optionally note")
    r = dict(leaf=whole(x["leaf"], "leaf"), payee=hexed(x["payee"], 20, "payee"), amount=whole(x["amount"], "amount"),
             ref=hexed(x["ref"], 32, "ref"))
    if r["amount"] == 0:
        raise Refused("amount is zero")
    note = x.get("note", "")
    if type(note) is not str or len(note) > 200:
        raise Refused("note is longer than 200 characters")
    # A person reads the note in a terminal: keep only plain characters, so that it cannot hide or fake a line.
    return r, "".join(c if " " <= c <= "~" else "?" for c in note)


def units(amount, decimals):
    """An amount as a person reads it."""
    whole_, part = divmod(amount, 10**decimals)
    return f"{whole_}.{part:0{decimals}}" if decimals else str(whole_)


class Store:
    """The owner's directory. Every decision holds one lock and starts from the files, so nothing is lost if a process stops."""

    def __init__(self, path):
        self.dir = pathlib.Path(path)
        self.ledger, self.rules_file = self.dir / "ledger.jsonl", self.dir / "rules.json"
        st = self.dir.stat()
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            die(f"{self.dir} must belong to you, and nobody else may write to it")
        for d in ("pending", "rejected"):
            (self.dir / d).mkdir(mode=0o700, exist_ok=True)

    @contextlib.contextmanager
    def lock(self):
        with open(self.dir / "lock", "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def rules(self):
        """The payees, by address. Any doubt about the file refuses every request."""
        try:
            st = self.rules_file.stat()
            if st.st_uid != os.getuid() or st.st_mode & 0o022:
                raise Refused("others can write rules.json")
            x = json.loads(self.rules_file.read_text())
            out = {}
            for address, p in x["payees"].items():
                if set(p) - {"name", "max", "auto", "autoPerDay"}:
                    raise Refused(f"unknown setting for {address}")
                a = hexed(address, 20, "payee")
                if a in out:
                    raise Refused(f"{address} is listed twice")
                out[a] = dict(name=str(p["name"]), max=whole(p["max"], "max"), auto=whole(p.get("auto", 0), "auto"),
                              autoPerDay=whole(p.get("autoPerDay", 0), "autoPerDay"))
            return out, whole(x.get("decimals", 0), "decimals")
        except Refused as e:
            raise Refused(f"rules.json: {e}")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise Refused(f"rules.json cannot be used: {type(e).__name__}")

    def entries(self):
        try:
            lines = self.ledger.read_text().splitlines()
        except FileNotFoundError:
            return []
        out = []
        for line in lines:
            with contextlib.suppress(ValueError):
                x = json.loads(line)
                if type(x) is dict and {"leaf", "payee", "amount", "ref", "time", "by"} <= set(x):
                    out.append(x)
        return out

    def record(self, r, by):
        """Append to the ledger, and return only when it is on disk."""
        new = not self.ledger.exists()
        with open(os.open(self.ledger, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644), "rb+") as f:
            size = f.seek(0, os.SEEK_END)
            if size:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":  # a line cut short by a crash must not swallow this one
                    f.write(b"\n")
            f.write(json.dumps(dict(r, time=int(time.time()), by=by)).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())
        if new:
            d = os.open(self.dir, os.O_RDONLY)
            os.fsync(d)
            os.close(d)

    def ask(self, raw):
        """Decide one request of the agent. The same request again gives the current answer."""
        try:
            r, note = parse(raw)
            with self.lock():
                return self.decide(r, note)
        except Refused as e:
            return dict(status="rejected", reason=str(e))

    def decide(self, r, note):
        rules, _ = self.rules()
        p = rules.get(r["payee"])
        if p is None:
            raise Refused("the payee is not in the rules")
        if r["amount"] > p["max"]:
            raise Refused("over the most that this payee may get at once")
        entries = self.entries()
        same = [x for x in entries if (x["payee"], x["ref"]) == (r["payee"], r["ref"])]
        if any(x["amount"] != r["amount"] for x in same):
            raise Refused("this reference was approved with another amount")
        if any(x["leaf"] == r["leaf"] for x in same):
            return dict(status="approved")
        if any(x["leaf"] == r["leaf"] for x in entries):
            raise Refused("this leaf was approved for another payment")
        if same:  # approved before, now with a new leaf: the card pays a reference only once
            self.record(r, "again")
            return dict(status="approved")
        spent = sum(x["amount"] for x in entries if x["by"] == "rule" and x["payee"] == r["payee"] and x["time"] > time.time() - DAY)
        if r["amount"] <= p["auto"] and spent + r["amount"] <= p["autoPerDay"]:
            self.record(r, "rule")
            return dict(status="approved")
        return self.wait(r, note)

    def wait(self, r, note):
        i = hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest()[:12]
        if (self.dir / "rejected" / i).exists():
            raise Refused("a person rejected it")
        f = self.dir / "pending" / i
        if not f.exists():
            if len(self.pending()) >= MAX_PENDING:
                raise Refused("too many requests are waiting")
            t = f.with_name("." + i)
            t.write_text(json.dumps(dict(request=r, note=note, time=int(time.time()))))
            t.replace(f)
        return dict(status="pending", id=i)

    def pending(self):
        return sorted(x for x in (self.dir / "pending").iterdir() if not x.name.startswith("."))

    def person(self, i, approve):
        """A person's decision about a waiting request."""
        if not re.fullmatch(r"[0-9a-f]{12}", i):
            die("not an ID")
        with self.lock():
            f = self.dir / "pending" / i
            if not f.exists():
                die(f"nothing waits with ID {i}")
            r = json.loads(f.read_text())["request"]
            if approve:
                try:
                    now = self.decide(r, "")  # the rules and the ledger may have changed since
                except Refused as e:
                    die(f"cannot be approved any more: {e}")
                if now["status"] == "pending":
                    self.record(r, "person")
            else:
                (self.dir / "rejected" / i).write_text(f.read_text())
            f.unlink()

    def show(self):
        rules, decimals = self.rules()
        for f in self.pending():
            x = json.loads(f.read_text())
            r = x["request"]
            amount = units(r["amount"], decimals)
            name = rules.get(r["payee"], dict(name="NOT IN THE RULES"))["name"]
            print(f"{f.name}  {amount} to {name} ({r['payee']})\n    reference {r['ref']}, asked {int(time.time()) - x['time']} s ago")
            if x["note"]:
                print(f"    the agent says: {x['note']}")


def peer_uid(s):
    """The user on the other end of a Unix socket."""
    if sys.platform == "darwin":
        return struct.unpack_from("II", s.getsockopt(0, 1, 76))[1]  # LOCAL_PEERCRED: version, uid
    return struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def serve(store, path, same_user):
    class Handler(socketserver.StreamRequestHandler):
        timeout = 5

        def handle(self):
            try:
                if peer_uid(self.request) == os.getuid() and not same_user:
                    answer = dict(status="rejected", reason="the agent runs as the owner's user, so it could edit the ledger itself")
                else:
                    raw = self.rfile.readline(MAX_REQUEST + 1)
                    answer = store.ask(raw) if len(raw) <= MAX_REQUEST else dict(status="rejected", reason="too long")
                self.wfile.write(json.dumps(answer).encode() + b"\n")
            except OSError:  # gone, or too slow; an approval is already on disk and is given again when asked
                pass

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
        request_queue_size = 128

    try:
        store.rules()
    except Refused as e:
        die(str(e))
    if store.dir.resolve() in pathlib.Path(path).resolve().parents:
        die("keep the socket outside the owner's directory")
    if pathlib.Path(path).is_socket():
        os.unlink(path)  # left by an earlier run
    with Server(path, Handler) as s:
        os.chmod(path, 0o666)  # who may reach it is decided by its folder; the peer's user is checked above
        print(json.dumps(dict(event="serving", socket=path)), flush=True)
        s.serve_forever()


def ask(a):
    r = dict(leaf=a.leaf, payee=a.payee, amount=a.amount, ref=a.ref, note=a.note)
    end = time.time() + a.wait
    while True:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(a.socket)
            s.sendall(json.dumps(r).encode() + b"\n")
            answer = json.loads(s.makefile().readline())
        if answer["status"] != "pending" or time.time() >= end:
            print(json.dumps(answer))
            return sys.exit(dict(approved=0, pending=3).get(answer["status"], 1))
        time.sleep(1)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = {n: sub.add_parser(n) for n in ("serve", "pending", "approve", "reject", "ask")}
    for n in ("serve", "pending", "approve", "reject"):
        c[n].add_argument("--dir", required=True)
    for n in ("approve", "reject"):
        c[n].add_argument("id")
    for n in ("serve", "ask"):
        c[n].add_argument("--socket", required=True)
    c["serve"].add_argument("--allow-same-user", action="store_true", help="for tests only: the agent could then edit the ledger")
    c["ask"].add_argument("--leaf", type=int, required=True)
    c["ask"].add_argument("--payee", required=True)
    c["ask"].add_argument("--amount", type=int, required=True)
    c["ask"].add_argument("--ref", required=True)
    c["ask"].add_argument("--note", default="")
    c["ask"].add_argument("--wait", type=float, default=0, help="seconds to wait for a person")
    a = p.parse_args()
    if a.cmd == "ask":
        return ask(a)
    os.umask(0o077)
    store = Store(a.dir)
    if a.cmd == "serve":
        serve(store, a.socket, a.allow_same_user)
    elif a.cmd == "pending":
        store.show()
    else:
        store.person(a.id, a.cmd == "approve")


if __name__ == "__main__":
    main()
