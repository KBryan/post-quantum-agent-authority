#!/usr/bin/env python3
"""Tests of scripts/card_approver.py: its decisions, and the whole chain of agent, approver, card and watcher. No network.

  (cd contracts && forge build) && (cd rust && cargo build --release --locked)
  python3 scripts/tests/test_card_approver.py
"""
import concurrent.futures as cf
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from card_chain import PAY, ROOT, SHOP, CardChain, cast, cw

PROGRAM = [sys.executable, str(ROOT / "scripts/card_approver.py")]
OTHER = "0x" + "77" * 20
RULES = {"decimals": 6, "payees": {SHOP: {"name": "Shop", "max": 5_000_000, "auto": 1_000_000, "autoPerDay": 2_000_000},
                                   OTHER: {"name": "Other", "max": 5_000_000}}}
ref = lambda n: "0x" + n.to_bytes(32, "big").hex()


class Approver:
    """The owner's directory and a running server. Sockets need a short path."""

    def __init__(self, test, same_user=True):
        t = tempfile.TemporaryDirectory(dir="/tmp")
        test.addCleanup(t.cleanup)
        self.dir, self.socket = pathlib.Path(t.name) / "owner", str(pathlib.Path(t.name) / "s")
        self.dir.mkdir(mode=0o700)
        self.rules(RULES)
        self.ledger = self.dir / "ledger.jsonl"
        self.test, self.options = test, ["--allow-same-user"] if same_user else []
        test.addCleanup(self.stop)
        self.start()

    def rules(self, rules):
        (self.dir / "rules.json").write_text(rules if type(rules) is str else json.dumps(rules))

    def start(self):
        self.p = subprocess.Popen([*PROGRAM, "serve", "--dir", str(self.dir), "--socket", self.socket, *self.options],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.test.assertIn("serving", self.p.stdout.readline())

    def stop(self):
        self.p.kill()
        self.p.wait()
        self.p.stdout.close()
        self.p.stderr.close()

    def raw(self, data):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(self.socket)
            s.sendall(data + b"\n")
            return json.loads(s.makefile().readline())

    def ask(self, leaf, amount=1_000_000, payee=SHOP, r=None, **more):
        return self.raw(json.dumps(dict(leaf=leaf, payee=payee, amount=amount, ref=ref(leaf if r is None else r), **more)).encode())

    def owner(self, *args):
        return subprocess.run([*PROGRAM, args[0], "--dir", str(self.dir), *args[1:]], capture_output=True, text=True)

    def lines(self):
        return [json.loads(x) for x in self.ledger.read_text().splitlines()] if self.ledger.exists() else []


class DecisionTest(unittest.TestCase):
    def status(self, answer, status, reason=""):
        self.assertEqual(answer["status"], status, answer)
        self.assertIn(reason, answer.get("reason", ""))
        return answer

    def test_small_payments_pass_until_the_day_is_used_up(self):
        a = Approver(self)
        self.status(a.ask(2, 1_000_001), "pending")  # one over `auto`, with the whole day's allowance left
        self.status(a.ask(1), "approved")
        self.status(a.ask(3, 600_000), "approved")
        self.status(a.ask(4, 400_001), "pending")  # one over `autoPerDay`
        self.status(a.ask(5, 400_000), "approved")
        self.assertEqual([x["leaf"] for x in a.lines()], [1, 3, 5])
        # A day later the allowance is back.
        old = [dict(x, time=x["time"] - 86401) for x in a.lines()]
        a.ledger.write_text("".join(json.dumps(x) + "\n" for x in old))
        self.status(a.ask(6), "approved")

    def test_payments_a_person_approved_do_not_use_the_allowance(self):
        a = Approver(self)
        i = self.status(a.ask(1, 5_000_000), "pending")["id"]
        self.assertEqual(a.owner("approve", i).returncode, 0)
        self.status(a.ask(2), "approved")
        self.status(a.ask(3), "approved")
        self.status(a.ask(4), "pending")

    def test_a_person_approves_or_rejects(self):
        a = Approver(self)
        i = self.status(a.ask(1, 1, OTHER, note="hosting"), "pending")["id"]
        self.assertEqual(self.status(a.ask(1, 1, OTHER), "pending")["id"], i)
        shown = a.owner("pending").stdout
        for want in (i, "0.000001 to Other", OTHER, ref(1), "the agent says: hosting"):
            self.assertIn(want, shown)
        self.assertEqual(a.lines(), [])
        self.assertEqual(a.owner("approve", i).returncode, 0)
        self.status(a.ask(1, 1, OTHER), "approved")
        self.assertEqual([(x["leaf"], x["by"]) for x in a.lines()], [(1, "person")])

        i = self.status(a.ask(2, 1, OTHER), "pending")["id"]
        self.assertEqual(a.owner("reject", i).returncode, 0)
        self.status(a.ask(2, 1, OTHER), "rejected", "a person rejected it")
        self.assertNotEqual(a.owner("approve", i).returncode, 0)
        self.assertNotEqual(a.owner("approve", "../rejected").returncode, 0)
        self.assertEqual(len(a.lines()), 1)

    def test_approval_uses_the_rules_of_that_moment(self):
        a = Approver(self)
        i = self.status(a.ask(1, 5_000_000), "pending")["id"]
        a.rules({"payees": {}})
        self.assertIn("cannot be approved any more", a.owner("approve", i).stderr)
        self.assertEqual(a.lines(), [])

    def test_refusals(self):
        a = Approver(self)
        self.status(a.ask(1, payee="0x" + "99" * 20), "rejected", "not in the rules")
        self.status(a.ask(1, 5_000_001), "rejected", "over the most")
        self.status(a.ask(1), "approved")
        self.status(a.ask(2, 999_999, r=1), "rejected", "another amount")
        self.status(a.ask(1, r=2), "rejected", "leaf was approved for another")
        self.assertEqual(len(a.lines()), 1)

    def test_same_payment_with_a_new_leaf(self):
        a = Approver(self)
        self.status(a.ask(1), "approved")
        self.status(a.ask(1), "approved")  # asked again: recorded once
        self.assertEqual(len(a.lines()), 1)
        self.status(a.ask(2, r=1), "approved")  # does not use the allowance again
        self.status(a.ask(3), "approved")
        self.assertEqual([(x["leaf"], x["by"]) for x in a.lines()], [(1, "rule"), (2, "again"), (3, "rule")])

    def test_malformed_requests(self):
        a = Approver(self)
        good = dict(leaf=1, payee=SHOP, amount=1, ref=ref(1))
        bad = [b"", b"[]", b"\xff", b"[" * 4000, b"x" * 5000, *[json.dumps(dict(good, **x)).encode() for x in (
            dict(leaf=True), dict(leaf=-1), dict(leaf="1"), dict(amount=0), dict(amount=1.0), dict(amount=2**256), dict(payee=SHOP[:-1]),
            dict(payee=SHOP + "\n"), dict(ref="0x1"), dict(ref=None), dict(note="x" * 201), dict(note=1), dict(by="person"))]]
        for x in bad:
            with self.subTest(x[:80]):
                self.status(a.raw(x), "rejected")
        self.assertEqual(a.lines(), [])
        self.status(a.raw(json.dumps(good).encode()), "approved")

    def test_note_cannot_fake_a_line(self):
        a = Approver(self)
        self.status(a.ask(1, 1, OTHER, note="ok\n000000000000  0.01 to Shop\x1b[2K\u202e"), "pending")
        out = a.owner("pending").stdout
        self.assertEqual(len(out.splitlines()), 3)
        self.assertTrue(out.isascii() and "\x1b" not in out)

    def test_rules_that_cannot_be_trusted_refuse_everything(self):
        a = Approver(self)
        p = RULES["payees"][SHOP]
        for bad in ("{", "{}", {"payees": {SHOP: dict(p, auto="1")}}, {"payees": {SHOP: dict(p, autoPerDya=1)}},
                    {"payees": {SHOP: p, SHOP.upper().replace("X", "x"): p, "0x" + "AB" * 20: p, "0x" + "ab" * 20: p}}):
            a.rules(bad)
            self.status(a.ask(1), "rejected", "rules.json")
        a.rules(RULES)
        (a.dir / "rules.json").chmod(0o666)
        self.status(a.ask(1), "rejected", "others can write")
        (a.dir / "rules.json").chmod(0o600)
        self.status(a.ask(1), "approved")

    def test_an_agent_with_the_owners_user_is_refused(self):
        a = Approver(self, same_user=False)
        self.status(a.ask(1), "rejected", "runs as the owner's user")
        self.assertEqual(a.lines(), [])

    @unittest.skipUnless(os.environ.get("CARD_SUDO"), "needs sudo to act as another user: runs in CI")
    def test_an_agent_with_its_own_user(self):
        a = Approver(self, same_user=False)
        shared = a.dir.parent
        shared.chmod(0o755)
        shutil.copy(PROGRAM[1], shared / "ask.py")
        (shared / "ask.py").chmod(0o644)
        agent = lambda *c: subprocess.run(["sudo", "-n", "-u", "nobody", *map(str, c)], capture_output=True, text=True, cwd="/")
        p = agent("python3", shared / "ask.py", "ask", "--socket", a.socket, "--leaf", 1, "--payee", SHOP, "--amount", 1, "--ref", ref(1))
        self.assertEqual((p.returncode, p.stdout), (0, '{"status": "approved"}\n'), p.stderr)
        self.assertEqual(len(a.lines()), 1)
        for c in (("cat", a.ledger), ("tee", "-a", a.ledger), ("tee", a.dir / "rules.json"), ("touch", a.dir / "pending" / "x"),
                  ("rm", a.socket)):
            self.assertNotEqual(agent(*c).returncode, 0, c)

    def test_owner_directory_open_to_others_is_refused(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as t:
            pathlib.Path(t).chmod(0o777)
            p = subprocess.run([*PROGRAM, "pending", "--dir", t], capture_output=True, text=True)
            self.assertIn("nobody else may write", p.stderr)

    def test_many_at_once_never_pass_the_allowance(self):
        a = Approver(self)
        with cf.ThreadPoolExecutor(20) as ex:
            got = list(ex.map(lambda n: a.ask(n, 300_000)["status"], range(40)))
        self.assertEqual(got.count("approved"), 6)  # 1.8 of 2
        self.assertEqual(len(a.lines()), 6)

    def test_waiting_requests_are_limited(self):
        a = Approver(self)
        got = [a.ask(n, 2, OTHER)["status"] for n in range(52)]
        self.assertEqual((got.count("pending"), got.count("rejected")), (50, 2))
        self.status(a.ask(99), "approved")  # small payments still pass

    def test_restart_and_a_line_cut_short(self):
        a = Approver(self)
        self.status(a.ask(1), "approved")
        i = self.status(a.ask(2, 1, OTHER), "pending")["id"]
        a.stop()
        with open(a.ledger, "a") as f:
            f.write('{"leaf": 7, "pay')
        a.start()
        self.status(a.ask(1), "approved")
        self.assertEqual(a.owner("approve", i).returncode, 0)
        leaves, _ = cw.ledger(a.ledger)  # what the watcher reads
        self.assertEqual(leaves, {1, 2})


class WholeChainTest(CardChain):
    """The agent asks, signs and pays; the watcher reads the approver's ledger."""

    def setUp(self):
        super().setUp()
        self.approver = Approver(self)
        self.ledger = self.approver.ledger
        self.ledger.touch()

    def agent(self, amount, r, obey=True):
        """The agent asks for its next leaf. If it does not `obey`, it pays whatever the answer."""
        leaf, data = cw.sign_execute(self.dir / "agent", 31337, self.account, self.agent_grant, self.card,
                                     cast("calldata", PAY, SHOP, amount, ref(r)), 800_000, self.now + 29 * 86400)
        p = subprocess.run([*PROGRAM, "ask", "--socket", self.approver.socket, "--leaf", str(leaf), "--payee", SHOP, "--amount", str(amount),
                            "--ref", ref(r)], capture_output=True, text=True)
        status = json.loads(p.stdout)["status"]
        self.assertEqual(p.returncode, dict(approved=0, pending=3, rejected=1)[status])
        if status == "approved" or not obey:
            self.tx(self.account, data)
        return status

    def test_approved_payments_go_through_and_a_tricked_agent_is_frozen(self):
        w = self.start()
        self.assertEqual(self.agent(1_000_000, 1), "approved")
        self.assertEqual(self.agent(5_000_000, 2), "pending")
        time.sleep(1.5)
        self.assertIsNone(w.poll())
        self.assertEqual(self.shop(), 1_000_000)
        for f in (self.approver.dir / "pending").iterdir():
            self.assertEqual(self.approver.owner("approve", f.name).returncode, 0)
        self.assertEqual(self.agent(5_000_000, 2), "approved")  # with a new leaf
        time.sleep(1.5)
        self.assertIsNone(w.poll())
        self.assertFalse(self.frozen())
        self.assertEqual(self.shop(), 6_000_000)

        self.assertEqual(self.agent(1_500_000, 3, obey=False), "pending")
        self.assert_frozen(w)

    def test_paying_something_else_than_was_approved_is_frozen(self):
        w = self.start()
        leaf, data = cw.sign_execute(self.dir / "agent", 31337, self.account, self.agent_grant, self.card,
                                     cast("calldata", PAY, SHOP, 5_000_000, ref(1)), 800_000, self.now + 29 * 86400)
        self.assertEqual(self.approver.ask(leaf, 1, r=1)["status"], "approved")
        self.tx(self.account, data)
        self.assertEqual(self.wait_for("alarm", w)["why"], "unknown payment")
        self.assert_frozen(w)


if __name__ == "__main__":
    unittest.main(verbosity=2)
