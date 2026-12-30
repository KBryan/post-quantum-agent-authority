#!/usr/bin/env python3
"""Keeps an agent card's approver, watcher and mails running on a Mac (docs/agent-card-service.md).

  card_service.py install     --dir DIR       start all three, now and at every login, and restart them if they stop
  card_service.py status      --dir DIR
  card_service.py uninstall   --dir DIR       stop them; keeps DIR
  card_service.py check-agent --dir DIR --user USER     is the agent's user really kept out? Asks for your sudo password

DIR is the approver's directory, with card.json. Nothing here needs root, except that check-agent acts as the other user.
"""
import argparse
import json
import os
import pathlib
import plistlib
import re
import shutil
import subprocess
import sys
import time

import card_approver

HERE = pathlib.Path(__file__).resolve().parent
PROGRAMS = ("card_approver.py", "card_watcher.py", "card_notify.py")
PARTS = ("approver", "watcher", "notifier")
AGENTS = pathlib.Path(os.environ.get("CARD_LAUNCH_AGENTS") or "~/Library/LaunchAgents").expanduser()  # another folder in tests
DOMAIN = f"gui/{os.getuid()}"


def die(msg):
    sys.exit(f"card_service.py: {msg}")


def run(*cmd):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True)


class Service:
    def __init__(self, path):
        self.dir = pathlib.Path(path).expanduser().resolve()
        try:
            card_approver.Store(self.dir)  # checks that the directory is the owner's alone
            c = json.loads((self.dir / "card.json").read_text())
            self.name, self.rpc = c.get("name", "main"), list(c["rpc"])
            self.card, self.grant, self.block = c["card"], int(c["agentGrant"]), int(c["fromBlock"])
            self.sender = str(pathlib.Path(c["sender"]).expanduser()) if "/" in c["sender"] else c["sender"]
            self.password = pathlib.Path(c["passwordFile"]).expanduser()
            self.shared = pathlib.Path(c.get("shared", "/Users/Shared/agent-card")).expanduser()
            self.private = [pathlib.Path(x).expanduser() for x in c.get("private", [])]
        except (OSError, ValueError, KeyError, TypeError) as e:
            die(f"card.json cannot be used: {type(e).__name__}: {e}")
        if not re.fullmatch(r"[a-z0-9-]{1,30}", self.name):
            die("name is 1 to 30 of a-z, 0-9 and -")
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", self.card) or not self.rpc:
            die("card.json needs the card's address and at least one rpc")
        self.bin, self.socket = self.dir / "bin", self.shared / f"{self.name}.sock"
        self.mails = (self.dir / "email.json").exists()

    def label(self, part):
        return f"agent-card.{self.name}.{part}"

    def plist(self, part):
        return AGENTS / f"{self.label(part)}.plist"

    def parts(self):
        return [p for p in PARTS if p != "notifier" or self.mails]

    def command(self, part):
        python = [sys.executable, "-u"]
        if part == "approver":
            return [*python, self.bin / "card_approver.py", "serve", "--dir", self.dir, "--socket", self.socket]
        if part == "notifier":
            return [*python, self.bin / "card_notify.py", "run", "--email", self.dir / "email.json", "--dir", self.dir, "--watcher-log",
                    self.dir / "watcher.log"]
        # A Mac that sleeps does not watch: caffeinate keeps it awake as long as the watcher runs.
        return ["/usr/bin/caffeinate", "-i", "-s", *python, self.bin / "card_watcher.py", "watch", *[x for u in self.rpc for x in ("--rpc", u)],
                "--card", self.card, "--agent-grant", self.grant, "--ledger", self.dir / "ledger.jsonl", "--freeze", self.dir / "freeze.json",
                "--from-block", self.block, "--sender", self.sender, "--password-file", self.password]

    def definition(self, part, cast):
        return dict(
            Label=self.label(part), ProgramArguments=[str(x) for x in self.command(part)], WorkingDirectory=str(self.dir), RunAtLoad=True,
            # The watcher ends well only when the card is frozen or has expired. Everything else is started again.
            KeepAlive=dict(SuccessfulExit=False) if part == "watcher" else True, ThrottleInterval=10, Umask=0o077, ProcessType="Interactive",
            EnvironmentVariables=dict(PATH=f"{cast.parent}:/usr/bin:/bin"),
            StandardOutPath=str(self.dir / f"{part}.log"), StandardErrorPath=str(self.dir / f"{part}.err"))

    def install(self):
        cast = shutil.which("cast") or die("cast is not on the PATH")
        for f in ("rules.json", "freeze.json"):
            if not (self.dir / f).exists():
                die(f"{self.dir / f} is missing")
        if self.password.stat().st_mode & 0o077:
            die(f"others can read {self.password}: chmod 600")
        with_mails = "" if self.mails else "  There is no email.json, so nobody is told anything."
        # Copies: services may not read ~/Documents, and a change to the checkout must not change what runs.
        self.bin.mkdir(mode=0o700, exist_ok=True)
        for f in PROGRAMS:
            shutil.copyfile(HERE / f, self.bin / f)
        # What the agent's user may reach: the socket, and the program to ask with.
        self.shared.mkdir(mode=0o755, exist_ok=True)
        st = self.shared.lstat()
        if self.shared.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o022:
            die(f"{self.shared} must be a folder of yours that nobody else may write to")
        shutil.copyfile(HERE / "card_approver.py", self.shared / "card_approver.py")
        (self.shared / "card_approver.py").chmod(0o644)
        self.shared.chmod(0o755)
        (self.dir / "ledger.jsonl").touch(mode=0o600)

        AGENTS.mkdir(parents=True, exist_ok=True)
        self.stop()
        for part in self.parts():
            with open(self.plist(part), "wb") as f:
                plistlib.dump(self.definition(part, pathlib.Path(cast)), f)
            p = run("launchctl", "bootstrap", DOMAIN, self.plist(part))
            if p.returncode:
                die(f"launchctl could not start the {part}: {(p.stderr or p.stdout).strip()}")
        print(f"started: {', '.join(self.parts())}.{with_mails}")

    def stop(self):
        for part in PARTS:
            run("launchctl", "bootout", f"{DOMAIN}/{self.label(part)}")
            for _ in range(100):  # it returns before the program is gone
                if run("launchctl", "print", f"{DOMAIN}/{self.label(part)}").returncode:
                    break
                time.sleep(0.1)
            else:
                die(f"the {part} does not stop")
            self.plist(part).unlink(missing_ok=True)

    def state(self, part):
        """running, stopped (with its exit code), or not installed; and its process."""
        p = run("launchctl", "print", f"{DOMAIN}/{self.label(part)}")
        if p.returncode:
            return "not installed", None
        pid, code = (re.search(rf"^\s*{k} = (-?\d+)", p.stdout, re.M) for k in ("pid", "last exit code"))
        return (f"running, process {pid[1]}", int(pid[1])) if pid else (f"stopped, exit code {code[1] if code else '?'}", None)

    def status(self):
        good = True
        for part in PARTS:
            words, pid = self.state(part)
            last = ""
            for ending in ("log", "err"):
                f = self.dir / f"{part}.{ending}"
                if f.exists() and f.read_text().strip():
                    last += f"\n    last {ending}: {f.read_text().strip().splitlines()[-1][:200]}"
            print(f"{part}: {words}{last}")
            good = good and pid is not None
        return good

    def check_agent(self, user):
        """Try, as the agent's user, everything that must fail, and the one thing that must work."""
        act = lambda *c: subprocess.run(["sudo", "-u", user, *map(str, c)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd="/")
        test, bad = shutil.which("test"), []
        if act(test, "1", "=", "1").returncode:
            die(f"cannot act as {user}: does the user exist?")
        if act("id", "-u").stdout.strip() in ("0", str(os.getuid())):
            die(f"{user} is you, or root")
        groups = set(act("id", "-Gn").stdout.split()) & {"admin", "wheel", "sudo", "root"}
        if groups:
            bad.append(f"{user} is in the group {', '.join(sorted(groups))}")
        if act("sudo", "-n", "true").returncode == 0:
            bad.append(f"{user} may use sudo")
        secret = [self.dir, *self.dir.rglob("*"), self.password, *self.private, *[x for d in self.private for x in d.rglob("*")]]
        secret.append(pathlib.Path(self.sender) if "/" in self.sender else pathlib.Path(f"~/.foundry/keystores/{self.sender}").expanduser())
        fixed = [self.shared, self.shared / "card_approver.py", HERE, *[HERE / f for f in PROGRAMS]]
        fixed += [AGENTS, *AGENTS.glob("agent-card.*")] if AGENTS.exists() else []
        for flag, word, paths in (("-r", "read", secret), ("-w", "change", secret + fixed)):
            for p in dict.fromkeys(paths):
                code = act(test, flag, p).returncode
                if code == 0:
                    bad.append(f"{user} can {word} {p}")
                elif code != 1:
                    bad.append(f"could not check {p}")
        # A request that is refused for its content shows that the approver hears this user, and leaves nothing behind.
        p = act("python3", self.shared / "card_approver.py", "ask", "--socket", self.socket, "--leaf", "-1", "--payee", "0x", "--amount", "1", "--ref",
                "0x")
        if "leaf is not a whole number" not in p.stdout:
            bad.append(f"the approver does not answer {user}: {(p.stdout or p.stderr).strip()[-200:]}")
        for b in bad:
            print(f"WRONG  {b}")
        print(f"{user}: {len(bad)} problems" if bad else f"{user} is kept out, and can ask")
        return not bad


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for n in ("install", "status", "uninstall", "check-agent"):
        c = sub.add_parser(n)
        c.add_argument("--dir", required=True)
        if n == "check-agent":
            c.add_argument("--user", required=True)
    a = p.parse_args()
    os.umask(0o077)
    s = Service(a.dir)
    if a.cmd == "check-agent":
        return sys.exit(0 if s.check_agent(a.user) else 1)
    if sys.platform != "darwin":
        die("this uses launchd, so it needs a Mac")
    if a.cmd == "install":
        s.install()
    elif a.cmd == "uninstall":
        s.stop()
        print("stopped")
    else:
        sys.exit(0 if s.status() else 1)


if __name__ == "__main__":
    main()
