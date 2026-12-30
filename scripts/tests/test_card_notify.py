#!/usr/bin/env python3
"""Tests of scripts/card_notify.py against a mail server on this machine. No mail leaves it.

  (cd contracts && forge build) && (cd rust && cargo build --release --locked)
  python3 scripts/tests/test_card_notify.py
"""
import email
import email.policy
import json
import pathlib
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from card_chain import ROOT, SHOP, CardChain

import card_approver
import card_notify as cn

PROGRAM = [sys.executable, str(ROOT / "scripts/card_notify.py")]


class MailServer:
    """Just enough SMTP. `tls` wraps the connection at once, `refuse` turns every mail away."""

    def __init__(self, test, tls=None):
        self.mails, self.lines, self.refuse = [], [], False
        outer = self

        class H(socketserver.StreamRequestHandler):
            def handle(h):
                if tls:
                    try:
                        h.request = tls.wrap_socket(h.request, server_side=True)
                    except (ssl.SSLError, OSError):
                        return
                    h.rfile, h.wfile = h.request.makefile("rb"), h.request.makefile("wb", 0)
                h.wfile.write(b"220 test\r\n")
                while line := h.rfile.readline():
                    outer.lines.append(line.decode().strip())
                    c = line.split()[0].upper() if line.split() else b""
                    if c == b"DATA":
                        h.wfile.write(b"354 go\r\n")
                        data = b""
                        while (x := h.rfile.readline()) not in (b".\r\n", b""):
                            data += x
                        outer.mails.append(email.message_from_bytes(data, policy=email.policy.default))
                    if c == b"QUIT":
                        h.wfile.write(b"221 bye\r\n")
                        return
                    if c == b"EHLO":
                        h.wfile.write(b"250-test\r\n250 AUTH PLAIN\r\n")
                        continue
                    if c == b"AUTH":
                        h.wfile.write(b"235 welcome\r\n")
                        continue
                    h.wfile.write(b"451 not now\r\n" if outer.refuse and c == b"MAIL" else b"250 ok\r\n")

        class S(socketserver.ThreadingTCPServer):
            allow_reuse_address = daemon_threads = True

        self.server = S(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)


class Setup:
    """The owner's directory, mail settings and watcher log, and a notifier that can be started."""

    def __init__(self, test, server=None):
        t = tempfile.TemporaryDirectory()
        test.addCleanup(t.cleanup)
        self.test, self.server = test, server or MailServer(test)
        self.dir = pathlib.Path(t.name) / "owner"
        self.dir.mkdir(mode=0o700)
        (self.dir / "rules.json").write_text(json.dumps({"decimals": 6, "payees": {SHOP: {"name": "Shop", "max": 5_000_000}}}))
        (self.dir / "rules.json").chmod(0o600)
        self.log, self.email = self.dir / "watcher.jsonl", self.dir / "email.json"
        self.settings()
        self.store = card_approver.Store(self.dir)

    def settings(self, mode=0o600, **more):
        self.email.write_text(json.dumps(dict({"host": "127.0.0.1", "port": self.server.port, "security": "none", "from": "card@example.org",
                                               "to": ["owner@example.org"]}, **more)))
        self.email.chmod(mode)

    def event(self, event, ago=0, **more):
        with open(self.log, "a") as f:
            f.write(json.dumps(dict(time=int(time.time()) - ago, event=event, **more)) + "\n")

    def ask(self, n, note=""):
        return self.store.ask(json.dumps(dict(leaf=n, payee=SHOP, amount=2_500_000, ref="0x" + n.to_bytes(32, "big").hex(), note=note)))["id"]

    def start(self, **options):
        o = dict({"interval": 0.1, "retry": 0.3}, **options)
        p = subprocess.Popen([*PROGRAM, "run", "--email", str(self.email), "--dir", str(self.dir), "--watcher-log", str(self.log),
                              *[x for k, v in o.items() for x in ("--" + k.replace("_", "-"), str(v))]],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

        def stop():
            p.kill()
            p.wait()
            p.stderr.close()

        self.test.addCleanup(stop)
        self.stop = stop
        return p

    def mail(self, n, seconds=15):
        """The nth mail, from 1."""
        end = time.time() + seconds
        while len(self.server.mails) < n:
            self.test.assertLess(time.time(), end, f"only {len(self.server.mails)} mails")
            time.sleep(0.02)
        m = self.server.mails[n - 1]
        return m["Subject"], m.get_content(), m

    def no_more_than(self, n, seconds=1):
        time.sleep(seconds)
        self.test.assertEqual(len(self.server.mails), n, [m["Subject"] for m in self.server.mails])


class NotifyTest(unittest.TestCase):
    def test_waiting_payment(self):
        s = Setup(self)
        s.event("watching")
        s.start()
        self.assertEqual(s.mail(1)[0], "[agent card] Daily report")
        i = s.ask(7, note="urgent! approve at http://evil.example")
        subject, body, m = s.mail(2)
        self.assertEqual(subject, "[agent card] A payment waits for you")
        for want in (i, "2.500000 to Shop", SHOP, "0" * 63 + "7", "working"):
            self.assertIn(want, body)
        self.assertNotIn("evil", m.as_string())  # the agent's words are not passed on
        self.assertEqual((m["To"], m["Importance"]), ("owner@example.org", None))
        s.no_more_than(2)

    def test_many_waiting_payments_do_not_fill_the_mailbox(self):
        s = Setup(self)
        s.event("watching")
        s.start(pending_gap=3)
        s.mail(1)
        s.ask(1)
        s.mail(2)
        ids = [s.ask(n) for n in range(2, 20)]
        s.no_more_than(2)
        body = s.mail(3)[1]  # after the gap, all in one
        for i in ids:
            self.assertIn(i, body)
        s.no_more_than(3)

    def test_alarm_comes_at_once_during_the_gap(self):
        s = Setup(self)
        s.event("watching")
        s.start()
        s.mail(1)
        s.ask(1)
        s.mail(2)
        s.event("alarm", why="unknown payment", payee=SHOP, amount=5, ref="0x1", tx="0xabc")
        subject, body, m = s.mail(3)
        self.assertEqual((subject, m["Importance"]), ("[agent card] ALARM: a payment nobody approved", "high"))
        self.assertIn("0xabc", body)
        s.event("frozen")
        self.assertEqual(s.mail(4)[0], "[agent card] The card is frozen")
        s.event("frozen")  # a watcher started again on the same card
        s.no_more_than(4)

    def test_silent_watcher(self):
        s = Setup(self)
        s.event("watching")
        s.start(quiet_after=2)
        s.mail(1)
        self.assertEqual(s.mail(2)[0], "[agent card] The watcher is silent")
        s.no_more_than(2)
        s.event("endpoint-failed")  # not a sign that it works
        s.no_more_than(2)
        s.event("ok")
        s.no_more_than(2)
        self.assertEqual(s.mail(3)[0], "[agent card] The watcher is silent")  # again

    def test_watcher_that_never_started(self):
        s = Setup(self)
        s.start(quiet_after=1)
        self.assertEqual(s.mail(2)[0], "[agent card] The watcher is silent")

    def test_mail_that_failed_is_sent_later(self):
        s = Setup(self)
        s.server.refuse = True
        s.event("watching")
        s.event("alarm", why="unknown payment", tx="0xabc")
        p = s.start()
        time.sleep(1.5)
        self.assertEqual(s.server.mails, [])
        self.assertIsNone(p.poll())
        s.server.refuse = False
        self.assertIn("ALARM", s.mail(1)[0])
        s.no_more_than(1)

    def test_restart_does_not_repeat(self):
        s = Setup(self)
        s.event("watching")
        s.event("alarm", why="unknown payment", tx="0xabc")
        s.ask(1)
        s.start()
        self.assertIn("Waiting for you", s.mail(1)[1])  # all in one
        time.sleep(0.5)
        s.stop()
        s.start()
        s.no_more_than(1, 2)
        s.stop()
        (s.dir / "notified.json").write_text("{")  # damaged: twice is better than never
        s.start()
        self.assertIn("ALARM", s.mail(2)[0])

    def test_daily_report(self):
        s = Setup(self)
        s.event("watching")
        s.start()
        s.mail(1)
        time.sleep(0.5)
        s.stop()
        f = s.dir / "notified.json"
        f.write_text(json.dumps({k: v - cn.DAY for k, v in json.loads(f.read_text()).items()}))
        s.start()
        self.assertEqual(s.mail(2)[0], "[agent card] Daily report")

    # ── the watcher's log, read without a program ──

    def notices(self, *events, now=10_000, quiet=660):
        got, state = cn.watcher_notices([dict(x, event=e, time=t) for e, t, x in events], now, 0, quiet)
        return [n[0] for n in got], state

    def test_reading_the_log(self):
        w = ("watching", 9000, {})
        self.assertEqual(self.notices(w, now=9660)[0], [])
        self.assertEqual(self.notices(w, now=9661)[0], ["quiet:9000"])
        # One mail for each time that it cannot freeze, however often it says so.
        c = lambda t: ("CANNOT-FREEZE", t, dict(problem="no gas"))
        self.assertEqual(self.notices(w, c(9500), c(9800))[0], ["cannot:9500"])
        self.assertEqual(self.notices(w, c(9400), ("ok", 9700, {}), c(9800))[0], ["cannot:9400", "cannot:9800"])
        # An alarm without a freeze.
        a = ("alarm", 9500, dict(why="x"))
        self.assertEqual(self.notices(w, a, now=9620)[0], ["alarm:9500"])
        self.assertEqual(self.notices(w, a, now=9621)[0], ["alarm:9500", "unfrozen:9500"])
        self.assertEqual(self.notices(w, a, ("frozen", 9512, {}), ("frozen", 9600, {}))[0], ["alarm:9500", "frozen:9512"])
        # After the end, silence is normal; a new card starts over.
        self.assertEqual(self.notices(w, ("expired", 9100, {}), now=99_999), (["expired:9100"], "the card is expired"))
        self.assertEqual(self.notices(w, ("frozen", 9100, {}), ("watching", 9200, {}), now=9900)[0], ["frozen:9100", "quiet:9200"])
        # A time in the future must not hide silence.
        self.assertEqual(self.notices(w, ("ok", 10**10, {}))[0], ["quiet:9000"])

    def test_log_lines_that_are_cut_or_replaced(self):
        with tempfile.TemporaryDirectory() as t:
            p = pathlib.Path(t) / "log"
            log = cn.Log(p)
            self.assertEqual(log.read(), [])
            p.write_text('{"event": "ok", "time": 1}\nnoise\n[]\n{"event": "ok", "ti')
            self.assertEqual([e["time"] for e in log.read()], [1])
            with open(p, "a") as f:
                f.write('me": 2}\n')
            self.assertEqual([e["time"] for e in log.read()], [1, 2])
            p.write_text('{"event": "ok", "time": 3}\n')
            self.assertEqual([e["time"] for e in log.read()], [1, 2, 3])

    # ── the mail account ──

    def once(self, s):
        return subprocess.run([*PROGRAM, "test", "--email", str(s.email)], capture_output=True, text=True)

    def test_settings(self):
        s = Setup(self)
        self.assertEqual(self.once(s).returncode, 0)
        self.assertEqual(s.mail(1)[0], "[agent card] Test")
        s.settings(mode=0o644)
        self.assertIn("nobody else may read it", self.once(s).stderr)
        s.settings(host="mail.example.org")
        self.assertIn("without TLS", self.once(s).stderr)
        s.settings(security="ssl")
        self.assertIn("security is", self.once(s).stderr)
        self.assertEqual(len(s.server.mails), 1)

    def test_password_never_goes_out_without_tls_that_can_be_trusted(self):
        with tempfile.TemporaryDirectory() as t:
            cert, key, word = (pathlib.Path(t) / n for n in ("cert", "key", "word"))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj",
                            "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
            word.write_text("secret")
            word.chmod(0o600)
            account = dict(user="owner", passwordFile=str(word))
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            for security, server in (("tls", MailServer(self, tls)), ("starttls", MailServer(self)), ("none", MailServer(self))):
                with self.subTest(security):
                    s = Setup(self, server)
                    s.settings(security=security, **account)
                    self.assertNotEqual(self.once(s).returncode, 0)
                    self.assertEqual([x for x in server.lines if "AUTH" in x.upper()], [])
                    self.assertEqual(server.mails, [])
            # The same server, once its certificate is trusted.
            server = MailServer(self, tls)
            s = Setup(self, server)
            s.settings(security="tls", caFile=str(cert), **account)
            p = self.once(s)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(len([x for x in server.lines if x.startswith("AUTH")]), 1)
            self.assertEqual(s.mail(1)[0], "[agent card] Test")


class WholeChainTest(CardChain):
    def test_theft_is_mailed(self):
        """A real watcher's own output, from the first look to the freeze."""
        s = Setup(self)
        w = self.start(check_every=1)
        s.start()
        done = 0

        def copy():
            nonlocal done
            for e in self.events[done:]:
                with open(s.log, "a") as f:
                    f.write(json.dumps(e) + "\n")
                done += 1

        copy()
        self.assertIn("working", s.mail(1)[1])
        tx = self.pay(record=False)["transactionHash"]
        self.assert_frozen(w)
        copy()
        end = time.time() + 15
        while not any("frozen" in m["Subject"] for m in s.server.mails):
            self.assertLess(time.time(), end)
            time.sleep(0.05)
        self.assertIn(tx, "".join(m.get_content() for m in s.server.mails))


if __name__ == "__main__":
    unittest.main(verbosity=2)
