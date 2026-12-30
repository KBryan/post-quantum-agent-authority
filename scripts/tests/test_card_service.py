#!/usr/bin/env python3
"""Tests of scripts/card_service.py.

  python3 scripts/tests/test_card_service.py

Those that start real services need a Mac, a login and CARD_LAUNCHD=true, plus the builds that card_chain.py needs. They use service names of
their own and a temporary folder, so nothing starts again at the next login. Those that act as another user need CARD_SUDO=true.
"""
import json
import os
import pathlib
import plistlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from card_chain import ROOT, SHOP, CardChain

import card_service as cs

PROGRAM = [sys.executable, str(ROOT / "scripts/card_service.py")]


def folder(test, **card):
    """An owner's directory that can be installed, and a shared folder beside it."""
    t = tempfile.TemporaryDirectory(dir="/tmp")
    test.addCleanup(t.cleanup)
    top = pathlib.Path(t.name).resolve()
    d = top / "owner"
    d.mkdir(mode=0o700)
    (d / "rules.json").write_text(json.dumps({"decimals": 6, "payees": {SHOP: {"name": "Shop", "max": 5_000_000}}}))
    (d / "freeze.json").write_text("{}")
    (d / "word").write_text("x")
    (d / "word").chmod(0o600)
    (d / "rules.json").chmod(0o600)
    (d / "card.json").write_text(json.dumps(dict({
        "name": f"test-{os.getpid()}", "rpc": ["http://127.0.0.1:1"], "card": SHOP, "agentGrant": 1, "fromBlock": 0, "sender": str(d / "gas"),
        "passwordFile": str(d / "word"), "shared": str(top / "shared")}, **card)))
    return d


class SettingsTest(unittest.TestCase):
    def test_definitions(self):
        d = folder(self, rpc=["http://a", "http://b"])
        s = cs.Service(d)
        self.assertEqual(s.parts(), ["approver", "watcher"])
        (d / "email.json").write_text("{}")
        s = cs.Service(d)
        self.assertEqual(s.parts(), ["approver", "watcher", "notifier"])
        for part in s.parts():
            x = plistlib.loads(plistlib.dumps(s.definition(part, pathlib.Path("/opt/x/cast"))))
            self.assertTrue(x["RunAtLoad"])
            self.assertEqual(x["Umask"], 0o077)
            self.assertEqual(x["KeepAlive"], {"SuccessfulExit": False} if part == "watcher" else True)
            self.assertNotIn("--allow-same-user", x["ProgramArguments"])
            self.assertFalse([a for a in x["ProgramArguments"] if str(ROOT) in a], "must run the copies")
        self.assertEqual([str(a) for a in s.command("watcher")].count("--rpc"), 2)

    def test_settings_that_are_refused(self):
        for bad in (dict(name="../x"), dict(card="0x1"), dict(rpc=[]), dict(agentGrant="x")):
            with self.subTest(bad), self.assertRaises(SystemExit):
                cs.Service(folder(self, **bad))
        d = folder(self)
        d.chmod(0o777)
        with self.assertRaises(SystemExit):
            cs.Service(d)


@unittest.skipUnless(os.environ.get("CARD_SUDO"), "needs sudo to act as another user: runs in CI")
class AgentUserTest(unittest.TestCase):
    def test_check_agent(self):
        d = folder(self)
        s = cs.Service(d)
        d.parent.chmod(0o755)
        (d / "gas").write_text("{}")
        (d / "ledger.jsonl").touch(mode=0o600)
        s.shared.mkdir()
        s.shared.chmod(0o755)
        shutil.copyfile(ROOT / "scripts/card_approver.py", s.shared / "card_approver.py")
        (s.shared / "card_approver.py").chmod(0o644)
        check = lambda user="nobody": subprocess.run([*PROGRAM, "check-agent", "--dir", str(d), "--user", user], capture_output=True, text=True)

        self.assertIn("does not answer", check().stdout)  # the approver is off
        p = subprocess.Popen([sys.executable, str(ROOT / "scripts/card_approver.py"), "serve", "--dir", str(d), "--socket", str(s.socket)],
                             stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        p.stdout.readline()
        got = check()
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertIn("is kept out, and can ask", got.stdout)
        self.assertEqual((d / "ledger.jsonl").read_text(), "")

        s.shared.chmod(0o777)
        self.assertIn(f"can change {s.shared}\n", check().stdout)
        s.shared.chmod(0o755)
        d.chmod(0o755)
        (d / "word").chmod(0o644)
        got = check()
        self.assertEqual(got.returncode, 1)
        self.assertIn(f"can read {d / 'word'}\n", got.stdout)
        self.assertNotIn(f"can read {d / 'ledger.jsonl'}\n", got.stdout)
        d.chmod(0o700)
        self.assertIn("is you, or root", check("root").stderr)
        self.assertIn("does the user exist", check("no-such-user").stderr)


@unittest.skipUnless(os.environ.get("CARD_LAUNCHD") and sys.platform == "darwin", "starts real services: needs a Mac and CARD_LAUNCHD=true")
class LaunchdTest(CardChain):
    def service(self, cmd, d, code=0):
        p = subprocess.run([*PROGRAM, cmd, "--dir", str(d)], capture_output=True, text=True,
                           env=dict(os.environ, CARD_LAUNCH_AGENTS=str(d.parent / "agents")))
        self.assertEqual(p.returncode, code, p.stdout + p.stderr)
        return p.stdout

    def until(self, what, seconds=40):
        end = time.time() + seconds
        while not (x := what()):
            self.assertLess(time.time(), end)
            time.sleep(0.2)
        return x

    def test_all_three_run_come_back_and_stop(self):
        d = folder(self, card=self.card, rpc=[self.url], agentGrant=self.agent_grant, sender=str(self.keystore / "gas"),
                   passwordFile=str(self.password))
        self.password.chmod(0o600)
        self.assertEqual(self.sign_freeze().returncode, 0)
        shutil.copyfile(self.freeze, d / "freeze.json")
        # Mail goes to a port where nobody answers: the notifier must keep trying.
        (d / "email.json").write_text(json.dumps({"host": "127.0.0.1", "port": 1, "security": "none", "from": "a@example.org", "to": "a@example.org"}))
        (d / "email.json").chmod(0o600)
        s = cs.Service(d)
        self.addCleanup(self.service, "uninstall", d)
        self.assertIn("approver, watcher, notifier", self.service("install", d))
        log = lambda part: (d / f"{part}.log").read_text() if (d / f"{part}.log").exists() else ""
        for part, word in (("approver", "serving"), ("watcher", "watching"), ("notifier", "mail-failed")):
            self.until(lambda: word in log(part))
        self.service("status", d)

        # Killed, each comes back as a new process.
        old = {part: s.state(part)[1] for part in cs.PARTS}
        for pid in old.values():
            os.kill(pid, signal.SIGKILL)
        for part in cs.PARTS:
            self.until(lambda: s.state(part)[1] not in (None, old[part]))
        self.until(lambda: log("watcher").count("watching") == 2)

        # A theft: the watcher freezes the card, ends, and is not started again.
        self.pay(record=False)
        self.until(self.frozen)
        self.until(lambda: s.state("watcher")[1] is None)
        ended = log("watcher")
        time.sleep(15)  # longer than launchd waits before a restart, which would add to the log
        self.assertEqual(log("watcher"), ended)
        self.assertEqual(s.state("watcher"), ("stopped, exit code 0", None))
        self.assertIn("exit code 0", self.service("status", d, code=1))

        self.service("install", d)  # again, over the old one
        self.service("uninstall", d)
        self.assertEqual({s.state(part)[0] for part in cs.PARTS}, {"not installed"})
        self.assertEqual(list((d.parent / "agents").iterdir()), [])
        left = subprocess.run(["pgrep", "-f", str(d)], capture_output=True, text=True).stdout
        self.assertEqual(left, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
