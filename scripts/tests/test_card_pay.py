#!/usr/bin/env python3
"""Tests of scripts/card_pay.py with a real approver, card and keys on a local anvil chain.

  (cd contracts && forge build) && (cd rust && cargo build --release --locked)
  python3 scripts/tests/test_card_pay.py
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from card_chain import ROOT, SHOP, THIEF, CardChain, cast, cw

PROGRAM, APPROVER = ([sys.executable, str(ROOT / "scripts" / n)] for n in ("card_pay.py", "card_approver.py"))
M = 1_000_000


class PayTest(CardChain):
    def setUp(self):
        super().setUp()
        t = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(t.cleanup)
        top = pathlib.Path(t.name).resolve()
        self.owner, self.a = top / "owner", top / "agent"
        self.owner.mkdir(mode=0o700)
        self.a.mkdir(mode=0o700)
        (self.owner / "rules.json").write_text(json.dumps({"payees": {SHOP: {"name": "Shop", "max": 5 * M, "auto": M, "autoPerDay": 2 * M},
                                                                      THIEF: {"name": "Not on the card", "max": 5 * M, "auto": M, "autoPerDay": M}}}))
        self.p = subprocess.Popen([*APPROVER, "serve", "--dir", str(self.owner), "--socket", str(top / "s"), "--allow-same-user"],
                                  stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.p.stdout.close)
        self.addCleanup(self.p.wait)
        self.addCleanup(self.p.kill)
        self.p.stdout.readline()
        # The chain's agent key is used by each test in turn: its leaves go on, and are never used twice.
        (self.a / "bin").mkdir()
        (self.a / "bin/pqaa").symlink_to(cw.BIN)
        (self.a / "key").symlink_to(self.dir / "agent")
        shutil.copyfile(self.keystore / "gas", self.a / "gas")
        shutil.copyfile(self.password, self.a / "gas-password")
        self.settings = dict(rpc=self.url, chainId=31337, account=self.account, card=self.card, grant=self.agent_grant, socket=str(top / "s"))
        self.configure()

    def configure(self, **more):
        (self.a / "pay.json").write_text(json.dumps(dict(self.settings, **more)))

    def go(self, amount, ref, *more, payee=SHOP, want="paid"):
        p = subprocess.run([*PROGRAM, "pay", "--dir", str(self.a), "--payee", payee, "--amount", str(amount), "--ref", ref, *more],
                           capture_output=True, text=True)
        x = json.loads(p.stdout) if p.stdout else self.fail(p.stderr)
        self.assertEqual((x["status"], p.returncode), (want, dict(paid=0, pending=3).get(want, 1)), x)
        return x

    def next_leaf(self):
        return json.loads(cw.run(cw.BIN, "status", "--dir", self.dir / "agent"))["next"]

    def ledger_leaves(self):
        f = self.owner / "ledger.jsonl"
        return [json.loads(x)["leaf"] for x in f.read_text().splitlines()] if f.exists() else []

    def approve(self, i):
        subprocess.run([*APPROVER, "approve", "--dir", str(self.owner), i], check=True)

    def test_small_payment_and_again(self):
        x = self.go(M, "inv-1")
        self.assertEqual(self.shop(), M)
        leaf = self.next_leaf()
        self.assertEqual(self.go(M, "inv-1")["tx"], x["tx"])  # paid before: nothing is signed or sent
        self.assertEqual((self.shop(), self.next_leaf()), (M, leaf))

    def test_waits_for_a_person_and_goes_on_with_the_same_leaf(self):
        leaf = self.next_leaf()
        i = self.go(3 * M, "inv-1", want="pending")["id"]
        self.assertEqual(self.go(3 * M, "inv-1", want="pending")["id"], i)
        self.assertEqual((self.shop(), self.next_leaf()), (0, leaf + 1))
        self.approve(i)
        self.go(3 * M, "inv-1")
        self.assertEqual((self.shop(), self.next_leaf(), self.ledger_leaves()), (3 * M, leaf + 1, [leaf]))

    def test_wait_option(self):
        def later():
            while not (x := list((self.owner / "pending").glob("[0-9a-f]*"))):
                time.sleep(0.1)
            self.approve(x[0].name)

        t = threading.Thread(target=later)
        t.start()
        self.go(3 * M, "inv-1", "--wait", "20")
        t.join()

    def test_nothing_is_signed_without_approval(self):
        self.go(6 * M, "a", want="refused")
        i = self.go(3 * M, "b", want="pending")["id"]
        subprocess.run([*APPROVER, "reject", "--dir", str(self.owner), i], check=True)
        self.assertEqual(self.go(3 * M, "b", want="refused")["by"], "approver")
        self.p.kill()
        self.p.wait()
        self.assertIn("approver", self.go(M, "c", want="failed")["reason"])
        for f in (self.a / "payments").iterdir():
            self.assertNotIn("deadline", json.loads(f.read_text()))  # set just before signing
        self.assertEqual((self.shop(), self.ledger_leaves()), (0, []))

    def test_the_card_is_asked_before_a_leaf_is_used(self):
        leaf = self.next_leaf()
        self.assertEqual(self.go(M, "a", payee=THIEF, want="refused")["reason"], "NotPayee")
        self.assertEqual(self.go(9 * M, "a", want="refused")["reason"], "BadAmount")
        self.assertEqual(self.next_leaf(), leaf)

    def test_failed_sending_is_repeated_with_the_same_message(self):
        # Approved and signed, but there is no gas money to send it.
        self.node.rpc("anvil_setBalance", self.gas, "0x0")
        leaf = self.next_leaf()
        self.go(M, "inv-1", want="failed")
        self.node.rpc("anvil_setBalance", self.gas, hex(10**18))
        self.go(M, "inv-1")
        self.assertEqual((self.shop(), self.next_leaf(), self.ledger_leaves()), (M, leaf + 1, [leaf]))

    def test_expired_message_takes_a_new_leaf(self):
        self.node.rpc("anvil_setBalance", self.gas, "0x0")
        leaf = self.next_leaf()
        self.go(M, "inv-1", want="failed")
        self.node.rpc("anvil_setBalance", self.gas, hex(10**18))
        self.node.rpc("evm_increaseTime", 1800)
        self.node.rpc("evm_mine")
        self.go(M, "inv-1")
        self.assertEqual((self.shop(), self.ledger_leaves()), (M, [leaf, leaf + 1]))  # both approved, one paid

    def test_watcher_leaves_it_alone_until_it_does_not_ask(self):
        self.ledger = self.owner / "ledger.jsonl"
        self.ledger.touch()
        w = self.start()
        self.go(M, "inv-1")
        self.approve(self.go(3 * M, "inv-2", want="pending")["id"])
        self.go(3 * M, "inv-2")
        time.sleep(2)
        self.assertFalse(self.frozen())
        self.go(M, "bad", "--without-asking")
        self.assert_frozen(w)
        self.assertEqual(self.go(M, "inv-3", want="refused")["reason"], "CardFrozen")

    def test_card_that_refuses_after_the_approval(self):
        """The account's transaction succeeds, but nothing was paid."""
        def later():
            while not (x := list((self.owner / "pending").glob("[0-9a-f]*"))):
                time.sleep(0.1)
            self.node.rpc("anvil_impersonateAccount", self.account)
            self.node.rpc("anvil_setBalance", self.account, hex(10**18))
            h = self.node.rpc("eth_sendTransaction", {"from": self.account, "to": self.card, "data": cast("sig", "freeze()"), "gas": "0x100000"})
            while not self.node.rpc("eth_getTransactionReceipt", h):
                time.sleep(0.1)
            self.approve(x[0].name)

        t = threading.Thread(target=later)
        t.start()
        x = self.go(3 * M, "inv-1", "--wait", "20", want="refused")
        t.join()
        self.assertEqual((x["by"], self.shop(), "tx" in x), ("card", 0, True))

    def test_init(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t) / "a"
            d.mkdir(mode=0o700)
            (d / "bin").mkdir()
            (d / "bin/pqaa").symlink_to(cw.BIN)
            init = lambda: subprocess.run([*PROGRAM, "init", "--dir", str(d)], capture_output=True, text=True)
            x = json.loads(init().stdout)
            self.assertEqual(x["wallet"], cast("wallet", "address", "--keystore", d / "gas", "--password-file", d / "gas-password"))
            self.assertEqual(x["keyId"], json.loads(cw.run(cw.BIN, "pubkey", "--dir", d / "key"))["keyId"])
            self.assertEqual([f.name for f in d.rglob("*") if f.is_file() and not f.is_symlink() and f.stat().st_mode & 0o077], ["key.json"])  # public
            self.assertIn("already", init().stderr)
            d.chmod(0o755)
            self.assertIn("yours alone", init().stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
