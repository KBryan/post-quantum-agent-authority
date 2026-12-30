#!/usr/bin/env python3
"""End-to-end tests of scripts/card_watcher.py on a local chain, with real contracts and LMS keys. No network.

  (cd contracts && forge build) && (cd rust && cargo build --release --locked)
  python3 scripts/tests/test_card_watcher.py
"""
import http.server
import json
import threading
import time
import unittest
import urllib.request

from card_chain import DAY, LIMIT, SHOP, THIEF, CardChain, cw


class Proxy:
    """An endpoint that passes requests on, except for what `lie(request)` answers. It can be dead: 500 to everything."""

    def __init__(self, target, lie=lambda r: None, dead=False, hang=threading.Event()):
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(h):
                body = h.rfile.read(int(h.headers["content-length"]))
                if dead:
                    return h.send_error(500)
                if hang.is_set():
                    time.sleep(20)
                    return
                r = json.loads(body)
                fake = lie(r) if isinstance(r, dict) else None
                if fake is None:
                    out = urllib.request.urlopen(
                        urllib.request.Request(target, body, {"content-type": "application/json"}), timeout=10).read()
                else:
                    out = json.dumps(dict(jsonrpc="2.0", id=r["id"], result=fake["result"])).encode()
                h.send_response(200)
                h.send_header("content-type", "application/json")
                h.send_header("content-length", str(len(out)))
                h.end_headers()
                h.wfile.write(out)

            def log_message(h, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class CardWatcherTest(CardChain):
    # ── no false alarm ──

    def test_recorded_payments_do_not_freeze(self):
        self.pay()  # before the watcher starts
        w = self.start(check_every=1)
        for _ in range(3):
            self.pay()
        self.pay(amount=6_000_000)  # recorded, but over the limit: the card refuses it
        self.wait_for("ok", w)
        time.sleep(2)
        self.assertIsNone(w.poll())
        self.assertFalse(self.frozen())
        self.assertNotIn("alarm", [e["event"] for e in self.events])
        self.assertEqual(self.shop(), 4_000_000)

    # ── thieves ──

    def test_unrecorded_payment_freezes_and_saves_the_next_day(self):
        w = self.start()
        self.pay()
        for amount in (5_000_000, 2_000_000):  # the thief takes the rest of the day's limit
            self.pay(amount, record=False, wait=False)
        self.assert_frozen(w)
        self.node.rpc("evm_increaseTime", DAY)
        self.pay(5_000_000, record=False)
        self.assertLessEqual(self.shop(), LIMIT)

    def test_refused_attempt_freezes(self):
        w = self.start()
        self.pay(payee=THIEF, record=False)
        self.assertEqual(self.wait_for("alarm", w)["why"], "unknown use of the agent's key")
        self.assert_frozen(w)
        self.assertEqual(self.shop(), 0)

    def test_payment_that_differs_from_its_record_freezes(self):
        for recorded in (dict(amount=1), dict(payee=THIEF), dict(ref="0x99")):
            with self.subTest(recorded):
                self.setUp()
                w = self.start()
                self.pay(recorded=recorded)
                self.assertEqual(self.wait_for("alarm", w)["why"], "unknown payment")
                self.assert_frozen(w)
                self.tearDown()
        self.snap = self.node.rpc("evm_snapshot")
        self.watchers = []

    def test_theft_while_the_watcher_was_off(self):
        self.pay(record=False)
        self.assert_frozen(self.start())

    def test_unreadable_record_counts_as_none(self):
        self.ledger.write_text('{"leaf": 0, "payee"\n[]\n')
        w = self.start()
        self.assertFalse(self.frozen())
        self.pay(record=False)
        self.assert_frozen(w)

    # ── endpoints ──

    def test_one_endpoint_dead_and_one_hiding_logs(self):
        dead = Proxy(self.url, dead=True)
        hides = Proxy(self.url, lambda r: {"result": []} if r["method"] == "eth_getLogs" else None)
        self.addCleanup(dead.close)
        self.addCleanup(hides.close)
        w = self.start(dead.url, hides.url, self.url)
        self.pay(record=False)
        self.assert_frozen(w)

    def test_endpoint_that_says_frozen_does_not_end_the_watch(self):
        lies = Proxy(self.url, lambda r: {"result": "0x" + "1".zfill(64)}
                     if r["method"] == "eth_call" and r["params"][0]["data"] == cw.SEL["frozen()"] else None)
        self.addCleanup(lies.close)
        w = self.start(lies.url, self.url, check_every=1)
        self.wait_for("ok", w)
        self.pay(record=False)
        self.assert_frozen(w)

    def test_endpoint_that_starts_to_hang(self):
        hang = threading.Event()
        slow = Proxy(self.url, hang=hang)
        self.addCleanup(slow.close)
        w = self.start(slow.url, self.url)
        hang.set()
        start = time.time()
        self.pay(record=False)
        self.assert_frozen(w)
        self.assertLess(time.time() - start, 15)

    def test_wrong_answers_from_one_endpoint_do_not_spoil_the_freeze(self):
        wrong = {"eth_getTransactionCount": "0xffffff", "eth_getLogs": [{"address": None}, {}, 7]}
        lies = Proxy(self.url, lambda r: {"result": wrong[r["method"]]} if r["method"] in wrong else None)
        self.addCleanup(lies.close)
        w = self.start(lies.url, self.url)
        self.pay(record=False)
        self.assert_frozen(w)
        self.assertIn("log-unreadable", [e["event"] for e in self.events])

    def test_endpoint_that_has_the_freeze_already_is_not_left_out(self):
        w = self.start(self.url, self.url)  # both give the same node, which declines the second copy
        self.pay(record=False)
        self.assert_frozen(w)
        self.assertNotIn("endpoint-failed", [e["event"] for e in self.events])
        self.assertIn("endpoint-declined", [e["event"] for e in self.events])

    # ── sending the freeze ──

    def test_stuck_freeze_is_sent_again_with_a_higher_fee(self):
        w = self.start(resend=2)
        self.pay(record=False)
        self.node.rpc("evm_setIntervalMining", 0)
        end = time.time() + 40
        while len(sent := [e for e in list(self.events) if e["event"] == "freeze-sent"]) < 3:
            self.assertLess(time.time(), end, self.events)
            time.sleep(0.1)
        self.assertEqual(len({e["nonce"] for e in sent}), 1)
        for a, b in zip(sent, sent[1:]):
            self.assertGreaterEqual(b["tipWei"] * 10, a["tipWei"] * 11)
            self.assertGreaterEqual(b["maxFeeWei"] * 10, a["maxFeeWei"] * 11)
        self.node.rpc("evm_setIntervalMining", 1)
        self.assert_frozen(w)

    def test_someone_else_submits_the_same_freeze_first(self):
        w = self.start()
        self.tx(self.account, json.loads(self.freeze.read_text())["calldata"])
        self.pay(record=False)
        self.assert_frozen(w)

    # ── refusing to start, or warning, when it could not freeze ──

    def refuses(self, reason):
        w = self.start(expect=None)
        self.assertNotEqual(w.wait(30), 0)
        self.assertIn(reason, w.stderr.read())

    def test_refuses_without_gas_money(self):
        self.node.rpc("anvil_setBalance", self.gas, "0x1")
        self.refuses("too little for gas")

    def test_refuses_a_broken_freeze(self):
        self.assertEqual(self.sign_freeze().returncode, 0)
        good = self.freeze.read_text()
        f = json.loads(good)
        f["calldata"] = f["calldata"].replace(cw.SEL["freeze()"][2:], cw.SEL["expiry()"][2:])  # not what was signed
        self.freeze.write_text(json.dumps(f))
        self.refuses("refuses the signed freeze")
        self.freeze.write_text(json.dumps(dict(json.loads(good), card=THIEF)))
        self.refuses("another card")

    def test_warns_when_the_gas_money_goes(self):
        w = self.start(check_every=1)
        self.node.rpc("anvil_setBalance", self.gas, "0x1")
        self.assertIn("too little", self.wait_for("CANNOT-FREEZE", w)["problem"])
        self.assertIsNone(w.poll())

    def test_sign_refuses_a_grant_that_cannot_freeze(self):
        p = self.sign_freeze(grant=self.agent_grant)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("would refuse it", p.stderr)

    def test_freeze_file_is_private(self):
        self.assertEqual(self.sign_freeze().returncode, 0)
        self.assertEqual(self.freeze.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(self.sign_freeze().returncode, 0)  # never overwritten


if __name__ == "__main__":
    unittest.main(verbosity=2)
