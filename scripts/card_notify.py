#!/usr/bin/env python3
"""Emails the owner of an agent card when something needs them (docs/agent-card-notify.md).

  card_notify.py test --email email.json
  card_notify.py run  --email email.json --dir DIR --watcher-log watcher.jsonl

`run` mails when a payment waits for approval, when the watcher raises an alarm, freezes the card or could not freeze it, and when the
watcher falls silent. Once a day it mails that all is well: if that mail stops coming, this program has stopped. DIR is the
approver's directory, and the log is what card_watcher.py prints. It holds no key, and nobody can approve a payment by email.
"""
import argparse
import email.message
import email.utils
import json
import os
import pathlib
import smtplib
import ssl
import sys
import time

import card_approver

DAY = 86400
HEARTBEATS = ("watching", "ok", "CANNOT-FREEZE")
KEPT = HEARTBEATS + ("alarm", "frozen", "expired")


def say(event, **more):
    print(json.dumps(dict(time=int(time.time()), event=event, **more)), flush=True)


def die(msg):
    sys.exit(f"card_notify.py: {msg}")


class Mail:
    """The owner's mail account, from email.json."""

    def __init__(self, path):
        try:
            x = json.loads(self.private(path))
            self.host, self.port, self.security = x["host"], int(x["port"]), x["security"]
            self.sender, self.to = x["from"], list(x["to"]) if type(x["to"]) is list else [x["to"]]
            self.user, self.ca = x.get("user"), x.get("caFile")
            self.password = self.private(x["passwordFile"]).strip() if self.user else None
        except (OSError, ValueError, KeyError, TypeError) as e:
            die(f"{path} cannot be used: {type(e).__name__}: {e}")
        if self.security not in ("tls", "starttls", "none"):
            die("security is tls, starttls or none")
        if self.security == "none" and (self.user or self.host not in ("localhost", "127.0.0.1", "::1")):
            die("without TLS, only a mail server on this machine and without a password is allowed")

    @staticmethod
    def private(path):
        p = pathlib.Path(path).expanduser()
        if p.stat().st_uid != os.getuid() or p.stat().st_mode & 0o077:
            die(f"{p} must belong to you, and nobody else may read it (chmod 600)")
        return p.read_text()

    def send(self, subject, body, urgent=False):
        m = email.message.EmailMessage()
        m["Subject"], m["From"], m["To"] = f"[agent card] {subject}", self.sender, ", ".join(self.to)
        m["Date"], m["Message-ID"] = email.utils.formatdate(), email.utils.make_msgid(domain="agent-card.invalid")
        if urgent:
            m["Importance"] = "high"
        m.set_content(body)
        tls = ssl.create_default_context(cafile=self.ca)
        if self.security == "tls":
            s = smtplib.SMTP_SSL(self.host, self.port, timeout=20, context=tls)
        else:
            s = smtplib.SMTP(self.host, self.port, timeout=20)
        with s:
            if self.security == "starttls":
                s.starttls(context=tls)  # fails, before the password is sent, if the server does not offer it
            if self.user:
                s.login(self.user, self.password)
            refused = s.send_message(m)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)


class Log:
    """The watcher's output. Only the lines that matter here are kept."""

    def __init__(self, path):
        self.path, self.offset, self.events = pathlib.Path(path), 0, []

    def read(self):
        try:
            if self.path.stat().st_size < self.offset:  # replaced by a new one
                self.offset = 0
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                data = f.read()
        except FileNotFoundError:
            return self.events
        data = data[:data.rfind(b"\n") + 1]  # leave a line that is still being written
        self.offset += len(data)
        for line in data.splitlines():
            try:
                x = json.loads(line)
                if x["event"] in KEPT:
                    self.events.append(dict(x, time=int(x["time"])))
            except (ValueError, KeyError, TypeError):
                pass
        return self.events


def clock(t):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(t))


def watcher_notices(events, now, started, quiet_after):
    """What the watcher's log says that the owner should know: (key, urgent, subject, text), and the state in words."""
    out, beat, problem, alarm, final = [], started, None, None, None
    for e in events:
        kind, t = e["event"], e["time"]
        if kind in HEARTBEATS:
            beat = max(beat, t) if t <= now else beat
        if kind == "watching":
            alarm = final = None
        if kind in ("watching", "ok"):
            problem = None
        elif kind == "CANNOT-FREEZE" and not problem:
            problem = e
            out.append((f"cannot:{t}", True, "The watcher could not freeze the card",
                        f"Since {clock(t)}, the watcher could not freeze the card if it had to:\n  {e.get('problem')}\n"
                        "A theft would not be stopped. Fix this, or close the card."))
        elif kind == "alarm" and not alarm:
            alarm = e
            what = "\n".join(f"  {k}: {e[k]}" for k in ("why", "payee", "amount", "ref", "leaf", "tx") if k in e)
            out.append((f"alarm:{t}", True, "ALARM: a payment nobody approved",
                        f"At {clock(t)} the watcher saw this, and started to freeze the card:\n{what}\n"
                        "Someone else may have the agent's key, or the agent was tricked. Stop the agent."))
        elif kind == "frozen" and not final:
            final = e
            out.append((f"frozen:{t}", True, "The card is frozen",
                        f"The watcher saw at {clock(t)} that the card is frozen. It pays nothing any more, and this is final.\n"
                        "Close the card with the master key to get the rest of the money back."))
        elif kind == "expired" and not final:
            final = e
            out.append((f"expired:{t}", False, "The card has expired", "It pays nothing any more. Close it to get the rest of the money back."))
    if final:
        return out, f"the card is {final['event']}"
    if alarm:
        if now - alarm["time"] > 120:
            out.append((f"unfrozen:{alarm['time']}", True, "THE CARD IS STILL NOT FROZEN",
                        f"The watcher raised an alarm at {clock(alarm['time'])}, and has not reported a freeze since.\n"
                        "Freeze or close the card yourself, now."))
        return out, "ALARM, not frozen yet"
    if now - beat > quiet_after:
        out.append((f"quiet:{beat}", True, "The watcher is silent",
                    f"Nothing from the watcher since {clock(beat)}. If it has stopped, a theft would not be stopped.\nStart it again."))
        return out, "SILENT"
    return out, "could NOT freeze the card" if problem else f"working, last seen {clock(beat)}"


class Notifier:
    def __init__(self, a):
        self.a, self.mail, self.store, self.log = a, Mail(a.email), card_approver.Store(a.dir), Log(a.watcher_log)
        self.file = self.store.dir / "notified.json"
        self.started = int(time.time())
        try:
            self.sent = json.loads(self.file.read_text())
        except FileNotFoundError:
            self.sent = {}
        except ValueError:  # better to mail twice than not at all
            say("state-unreadable")
            self.sent = {}

    def waiting(self):
        """The requests that wait for a person: (key, text). The agent's note is left out: it could be a lie, or hold a link."""
        try:
            rules, decimals = self.store.rules()
        except card_approver.Refused as e:
            say("rules-unusable", error=str(e))
            rules, decimals = {}, 0
        out = []
        for f in self.store.pending():
            try:
                x = json.loads(f.read_text())
                r = x["request"]
            except (OSError, ValueError, KeyError):  # decided just now
                continue
            name = rules.get(r["payee"], dict(name="NOT IN THE RULES"))["name"]
            out.append((f"pending:{f.name}:{x['time']}", f"  {f.name}  {units(r['amount'], decimals)} to {name}\n"
                                                         f"      {r['payee']}\n      reference {r['ref']}"))
        return out

    def look(self, now):
        """One mail for everything new. It counts as sent only once the server has taken it."""
        notices, state = watcher_notices(self.log.read(), now, self.started, self.a.quiet_after)
        new = [n for n in notices if n[0] not in self.sent]
        waiting = self.waiting()
        fresh = [w for w in waiting if w[0] not in self.sent]
        if now - self.sent.get("last-pending", 0) < self.a.pending_gap and not new:
            fresh = []  # an agent that asks again and again must not fill the mailbox
        daily = now - self.sent.get("daily", 0) >= DAY
        if not (new or fresh or daily):
            return
        parts, keys = [n[3] for n in new], [n[0] for n in new]
        if fresh:
            keys += [w[0] for w in fresh] + ["last-pending"]
            parts.append("Waiting for you:\n" + "\n".join(w[1] for w in fresh) + "\n\nCheck each against its invoice. Then, on the approver's machine:\n"
                         f"  card_approver.py pending --dir {self.store.dir}\n  card_approver.py approve --dir {self.store.dir} <ID>   (or reject)")
        parts.append(f"Watcher: {state}. Payments waiting: {len(waiting)}.")
        if daily:
            keys.append("daily")
            parts.append("You get a mail like this at least once a day. If it stops, nobody is watching the watcher.")
        urgent = [n for n in new if n[1]]
        subject = (urgent or new)[-1][2] if new else "A payment waits for you" if fresh else "Daily report"
        self.mail.send(subject, "\n\n".join(parts) + "\n", bool(urgent))
        say("mailed", subject=subject)
        for k in keys:
            self.sent[k] = now
        t = self.file.with_suffix(".new")
        t.write_text(json.dumps(self.sent))
        t.replace(self.file)

    def run(self):
        say("notifying")
        while True:
            pause = self.a.interval
            try:
                self.look(int(time.time()))
            except Exception as e:  # keep going whatever happens; what was not mailed is tried again
                say("mail-failed", error=f"{type(e).__name__}: {e}"[:300])
                pause = max(pause, self.a.retry)
            time.sleep(pause)


units = card_approver.units


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    t, r = sub.add_parser("test"), sub.add_parser("run")
    for x in (t, r):
        x.add_argument("--email", required=True)
    r.add_argument("--dir", required=True)
    r.add_argument("--watcher-log", required=True)
    r.add_argument("--interval", type=float, default=10, help="seconds between looks")
    r.add_argument("--retry", type=float, default=60, help="seconds to wait after a mail that failed")
    r.add_argument("--quiet-after", type=float, default=660, help="seconds without a sign of the watcher, which gives one every 300")
    r.add_argument("--pending-gap", type=float, default=300, help="seconds between mails that are only about waiting payments")
    a = p.parse_args()
    os.umask(0o077)
    if a.cmd == "test":
        try:
            Mail(a.email).send("Test", "This is a test. Mails about your agent card will reach you here.\n")
        except (OSError, smtplib.SMTPException) as e:
            die(f"the mail was not sent: {type(e).__name__}: {e}")
        return print("sent: look in your mailbox, and in the spam folder")
    Notifier(a).run()


if __name__ == "__main__":
    main()
