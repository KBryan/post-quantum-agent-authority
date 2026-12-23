#!/usr/bin/env python3
"""A hidden rotation of PqaaLeanAccount under EIP-8209 as merged on 2026-12-22 (643ad71e).

REFERENCE MODEL. No client implements EIP-8209. These results come from EELS forks/bogota @ 468aed2e with our own patch,
model/eels-468aed2e-eip8209.patch, whose first comment lists what it simulates. EIP-8141 itself, with 40-byte leanSPHINCS
(lean-sphincs 27c690a), is upstream's. The account is PqaaLeanAccountWide, unchanged. Test keys only.

    PYTHONPATH=$EELS/src:$EELS/packages/testing/src $VENV/bin/python research/eip-8209-revised/model/run.py --results DIR
        [--only CR-05]   one test         [--controls]   also run the weakened models, each of which must fail a test

Outcomes of a transaction: ok; reverted (included, its last frame fails); refused (invalid, no block can hold it).
`layer` says who decided: protocol, account (its code reverts, or its VERIFY frame fails), execution (a frame ran out of gas).
"""
import argparse
import contextlib
import json
import logging
import os
import pathlib
import sys

os.environ["PQAA_RULES"] = "c1f411a6"  # RLP encoding and hashes, as master and EELS 468aed2e
HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "frame"))
import rules  # noqa: E402

rules.D1 = True  # and leanSPHINCS of 27c690a: 40-byte keys and messages. frame/rules.py has no name for this pair.
import lean_account as la  # noqa: E402
import lean_account_run as lr  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import txid  # noqa: E402

import eels_claim_key as base  # noqa: E402
from ethereum.forks.bogota import commit_reveal as protocol  # noqa: E402

COMMIT, REVEAL = 5, 6
GWEI = 10**9
RESERVED = 1_000_000
START_TIME, SLOT = 1_000, 12
# Stores calldata word 0, CALLER, ORIGIN and TXPARAM(sender) in slots 0 to 3.
PROBE, PROBE_CODE = (0x9FB0 << 144 | 1).to_bytes(20, "big"), bytes.fromhex("5f355f55" "33600155" "32600255" "6002b0600355" "00")
PROBE_LIMITS = [100_000, 4 * 97_920]
ENTRY_POINT = 0xAA
TESTS = {}


def test(tid, title, ref, expected):
    def wrap(f):
        TESTS[tid] = dict(id=tid, title=title, reference=ref, expected=expected, run=f)
        return f
    return wrap


def next_max(base_fee):
    return base_fee + max(base_fee // 8, 1)


class Chain:
    """One chain: an account, its thief, two payers. Blocks run as they are added."""

    def __init__(self, w, balance=lr.START, mutant=None, base_fee=GWEI, label=""):
        self.w, self.rows, self.number, self.slot, self.base_fee, self.label = w, [], 0, 0, base_fee, label
        self.c = lr.Case(w, "", mutant, w.k1, balance, True)
        w.out.clear()
        protocol.reset()
        acc = lr.genesis([dict(self.c.rec, initial=[hex(x) for x in self.c.rec["initial"]], balance=hex(balance))])
        acc[PROBE] = (PROBE_CODE, 0, 0, {})
        self.alloc = base.Alloc({base.Address(k): base.Account(code=c, nonce=n, balance=b, storage=s) for k, (c, n, b, s) in acc.items()})
        self.nonce = [0, 0]

    # Transactions
    def rotation(self, new=None, deadline=lr.FAR, signer=None, limits=None):
        """(REVEAL frame, [(signer, message)]) that installs `new`."""
        new = new or self.w.k2
        args = la.args(new.verifier, new.key, deadline)
        return [REVEAL, 0, self.c.account, list(limits or [lr.ROTATE_EXEC, lr.ROTATE_STATE]), 0, la.SELECTOR + args], [self.c.sign(args, signer=signer)]

    def reveal(self, frames, proofs=(), sender=None, nonce=0):
        return self.c._finish(sender or self.c.account, nonce, list(proofs), [list(f) for f in frames])

    def rot(self, **kw):
        f, p = self.rotation(**kw)
        return self.reveal([f], p)

    def probe(self, x, limits=PROBE_LIMITS, flags=0):
        return [REVEAL, flags, PROBE, list(limits), 0, la.word(x)]

    @staticmethod
    def hash(t):
        """The commitment of reveal t, computed here and not by EELS."""
        return txid.keccak(txid.rlp([txid.rlp_m2_elide(f) for f in t.frames]))

    def commit(self, *reveals, j=0):
        p = self.c.sponsors[j]
        t = self.c._finish(p.address, self.nonce[j], [(p, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.SPONSOR_VERIFY, 0], 0, b""],
            *[[COMMIT, 0, bytes(20), [0, 0], 0, r if isinstance(r, bytes) else self.hash(r)] for r in reveals]])
        self.nonce[j] += 1
        return t

    def transfer(self, signer, nonce=lr.ACCOUNT_NONCE):
        return self.c._finish(self.c.account, nonce, [(signer, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.VERIFY_LIMIT, 0], 0, b""], [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])

    def sponsored_call(self, signer, j=1, nonce=lr.ACCOUNT_NONCE):
        """The account calls PROBE with no value; sponsor j approves payment."""
        p = self.c.sponsors[j]
        return self.c._finish(self.c.account, nonce, [(signer, bytes(32)), (p, bytes(32))], [
            [txid.VERIFY, 2, b"", [lr.VERIFY_LIMIT, 0], 0, b""], [txid.VERIFY, 1, p.address, [lr.SPONSOR_VERIFY + 4_000, 0], 0, b""],
            [txid.SENDER, 0, PROBE, PROBE_LIMITS, 0, la.word(5)]])

    def public_rotation(self, mode=txid.SENDER, j=0, **kw):
        f, proofs = self.rotation(**kw)
        p = self.c.sponsors[j]
        self.nonce[j] += 1
        return self.c._finish(p.address, self.nonce[j] - 1, proofs + [(p, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.SPONSOR_VERIFY, 0], 0, b""], [mode] + f[1:]])

    # Blocks
    def block(self, *txs, base_fee=None, missed=0, gas_limit=2 * 10**9):
        """txs: (what, transaction, expected outcome[, text of the error])."""
        self.number += 1
        self.slot += 1 + missed
        self.base_fee = self.base_fee if base_fee is None else base_fee
        self.time = START_TIME + SLOT * self.slot
        tool = base.ExecutionSpecsTransitionTool()
        raws = [t.encode() for _, t, *_ in txs]
        data = base.TransitionTool.TransitionToolData(
            alloc=self.alloc, txs=[lr.eels_tx(r) for r in raws],
            env=base.Environment(number=self.number, timestamp=self.time, gas_limit=gas_limit, base_fee_per_gas=self.base_fee,
                                 block_hashes={self.number - 1: base.Hash(b"\x11" * 32)}).set_fork_requirements(base.Bogota),
            fork=base.Bogota, chain_id=lr.pf.CHAIN_ID, reward=0, blob_schedule=base.Bogota.blob_schedule(), state_test=False)
        out = base.T8N(data, cache=tool.fork_cache, tracers=base.GroupTracer(), exception_mapper=tool.exception_mapper).run()
        rejected, receipts, prev, new = {int(r.index): str(r.error) for r in out.result.rejected_transactions}, iter(out.result.receipts), 0, []
        self.alloc = out.alloc.materialize()
        for i, (what, t, expect, *why) in enumerate(txs):
            r = dict(block=self.number, slot=self.slot, what=what, expect=expect, bytes=len(raws[i]))
            if i in rejected:
                e = rejected[i].split("Failed transaction: ")[-1]
                r.update(got="refused", layer="account" if "VERIFY frame failed" in e else "protocol", error=e)
            else:
                fr = (rc := next(receipts)).frame_receipts
                if not fr:  # an ordinary transaction (agents.py)
                    r.update(got="ok" if int(rc.status) else "reverted", gas=int(rc.cumulative_gas_used) - prev, ok=bool(int(rc.status)) == (expect == "ok"))
                    prev = int(rc.cumulative_gas_used)
                    self.rows.append(r)
                    new.append(r)
                    continue
                r.update(got=lr.outcome(None, [int(f.status) for f in fr]), gas=int(rc.cumulative_gas_used) - prev, base_fee=self.base_fee,
                         frame_gas=[int(f.gas_used) for f in fr], frame_state_gas=[int(f.state_gas_used) for f in fr])
                prev = int(rc.cumulative_gas_used)
                if r["got"] == "reverted":
                    r["layer"] = "execution" if r["frame_gas"][-1] == t.frames[-1][3][0] else "account"
            r["ok"] = r["got"] == expect and (not why or why[0] in r.get("error", r.get("layer", "")))
            if why and not r["ok"]:
                r["wanted"] = why[0]
            self.rows.append(r)
            new.append(r)
        return new

    def account(self, a):
        return self.alloc.root[base.Address(a)]

    def balance(self, j):
        return int(self.account(self.c.sponsors[j].address).balance)

    def storage(self, a, n=3):
        st = {int(k): int(v) for k, v in self.account(a).storage.root.items()}
        return [st.get(i, 0) for i in range(n)]

    def check(self, what, ok, **kw):
        self.rows.append(dict(block=self.number, what="check: " + what, ok=bool(ok), **kw))

    def holds(self, key, epoch):
        self.check(f"the account holds key {self.name(key)} at epoch {epoch}", self.storage(self.c.account) == la.slots(key.verifier, key.key, epoch))

    def name(self, key):
        return "ABC"[[self.w.k1, self.w.k2, self.w.k3].index(key)]


def escrow(base_fee):
    return RESERVED * next_max(base_fee)


NO_COMMITMENT = "no commitment"


@test("CR-01", "valid sponsored rotation", "8209 COMMIT Frame, REVEAL Frame, At Revelation Time; 8141 HASCLAIM", "ok")
def cr01(w):
    s = Chain(w)
    t = s.rot()
    c = s.commit(t)
    s.block(("commit by the sponsor", c, "ok"))
    s.holds(w.k1, 1)
    raw = c.encode()
    s.check("the commit holds neither the account, the recovery key, the new key, the digest nor the selector",
            not any(x in raw for x in (s.c.account, w.rec.key, w.k2.key, s.rotation()[1][0][1], la.SELECTOR)))
    s.block(("reveal", t, "ok"))
    s.holds(w.k2, 2)
    s.check("the account's nonce does not move", int(s.account(s.c.account).nonce) == lr.ACCOUNT_NONCE)
    p = Chain(w, label="the call's context")
    q = p.reveal([p.probe(77)])
    p.block(("commit", p.commit(q), "ok"))
    p.block(("reveal of a probe", q, "ok"))
    p.check("CALLER and ORIGIN are ENTRY_POINT", p.storage(PROBE) == [77, ENTRY_POINT, ENTRY_POINT])
    return s, p


@test("CR-02", "rotation with zero account ETH and a sponsor", "8209 Gas Reservation; 8141 APPROVE", "evaluate")
def cr02(w):
    s = Chain(w, balance=0)
    t = s.rot()
    s.block(("commit by the sponsor", s.commit(t), "ok"))
    s.block(("reveal", t, "ok"))
    s.holds(w.k2, 2)
    s.block(("the new key acts, another sponsor pays", s.sponsored_call(w.k2), "ok"))
    s.check("the call came from the account", s.storage(PROBE, 2) == [5, int.from_bytes(s.c.account, "big")])
    s.check("the account never held ETH", int(s.account(s.c.account).balance) == 0)
    return s,


@test("CR-03", "valid transfer using the rotated key", "8141 VERIFY, HASCLAIM", "ok")
def cr03(w):
    s = Chain(w)
    t = s.rot()
    s.block(("commit", s.commit(t), "ok"))
    s.block(("reveal", t, "ok"), ("transfer by the new key, same block", s.transfer(w.k2), "ok"))
    s.block(("transfer by the new key, next block", s.transfer(w.k2, lr.ACCOUNT_NONCE + 1), "ok"))
    return s,


@test("CR-04", "transfer using the retired key", "8209 Block Validity; 8141 VERIFY", "refused")
def cr04(w):
    s = Chain(w)
    t = s.rot()
    s.block(("commit", s.commit(t), "ok"))
    s.block(("reveal", t, "ok"), ("transfer by the retired key, same block", s.transfer(w.k1), "refused", "VERIFY frame failed"))
    s.block(("transfer by the retired key, next block", s.transfer(w.k1), "refused", "VERIFY frame failed"))
    a = Chain(w, label="the retired key's transfer placed before the reveal")
    t = a.rot()
    a.block(("commit", a.commit(t), "ok"))
    a.block(("transfer by the retired key", a.transfer(w.k1), "ok"), ("reveal", t, "refused", "after other transactions"))
    b = Chain(w, label="limit of the protection: the retired key acts in block N-1, after the commit")
    t = b.rot()
    b.block(("commit", b.commit(t), "ok"), ("transfer by the retired key", b.transfer(w.k1), "ok"))
    b.block(("reveal", t, "ok"))
    b.holds(w.k2, 2)
    return s, a, b


@test("CR-05", "missing required proof frame", "8209 REVEAL Frame, commitment_hash", "refused")
def cr05(w):
    s = Chain(w, label="an observer removes the proof frame")
    f, p = s.rotation()
    t = s.reveal([f], p)
    s.block(("commit", s.commit(t), "ok"))
    s.block(("copy without the proof frame", s.reveal([f]), "refused", NO_COMMITMENT), ("the owner's reveal", t, "ok"))
    s.holds(w.k2, 2)
    a = Chain(w, label="committed without the proof frame")
    t = a.reveal([a.rotation()[0]])
    a.block(("commit", a.commit(t), "ok"))
    a.block(("reveal", t, "reverted", "account"))
    a.holds(w.k1, 1)
    return s, a


@test("CR-06", "commitment mismatch", "8209 Block Validity: must match an existing unconsumed COMMIT", "refused")
def cr06(w):
    s = Chain(w)
    f, p = s.rotation()
    t = s.reveal([f], p)
    s.block(("commit", s.commit(t), "ok"))
    more = [f[:3] + [[f[3][0] + 1, f[3][1]]] + f[4:]]
    s.block(("another deadline", s.rot(deadline=lr.FAR - 1), "refused", NO_COMMITMENT),
            ("another new key", s.rot(new=w.k3), "refused", NO_COMMITMENT),
            ("one more gas in the frame's limit", s.reveal(more, p), "refused", NO_COMMITMENT),
            ("one more REVEAL frame", s.reveal([f, s.probe(1)], p), "refused", NO_COMMITMENT),
            ("the owner's reveal", t, "ok"))
    s.holds(w.k2, 2)
    a = Chain(w, label="never committed")
    a.block(("reveal", a.rot(), "refused", NO_COMMITMENT))
    return s, a


@test("CR-07", "missing required claim", "8209 commitment_hash; 8141 HASCLAIM", "refused")
def cr07(w):
    s = Chain(w, label="an observer swaps the proof frame")
    f, p = s.rotation()
    t = s.reveal([f], p)
    s.block(("commit", s.commit(t), "ok"))
    bad = s.reveal([f], p)
    d = bad.frames[0][5]
    bad.frames[0][5] = d[:-9] + bytes([d[-9] ^ 1]) + d[-8:]
    s.block(("a valid proof of another key's claim", s.reveal([f], [(w.stranger, p[0][1])]), "refused", NO_COMMITMENT),
            ("the same claim, a corrupt proof", bad, "refused", "claim does not hold"), ("the owner's reveal", t, "ok"))
    s.holds(w.k2, 2)
    a = Chain(w, label="committed with the claim of the operational key")
    t = a.rot(signer=w.k1)
    a.block(("commit", a.commit(t), "ok"))
    a.block(("reveal", t, "reverted", "account"))
    a.holds(w.k1, 1)
    return s, a


@test("CR-08", "duplicate reveal", "8209 Block Validity: unconsumed", "refused; no text on equal hashes")
def cr08(w):
    s = Chain(w)
    t = s.rot()
    s.block(("commit", s.commit(t), "ok"), ("reveal in the commit's own block", t, "refused", "after other transactions"))
    s.block(("reveal", t, "ok"), ("again, same block", t, "refused", NO_COMMITMENT))
    s.block(("again, next block", t, "refused", NO_COMMITMENT))
    s.holds(w.k2, 2)
    a = Chain(w, label="two commitments to one hash, the thief's first; the reveal is sent twice")
    t = a.rot()
    a.block(("the thief's commit", a.commit(t, j=1), "ok"), ("the sponsor's commit", a.commit(t), "ok"))
    thief, sponsor = a.balance(1), a.balance(0)
    r1, r2 = a.block(("reveal", t, "ok"), ("the same reveal", t, "reverted", "account"))
    a.check("each payer paid for one", a.balance(1) - thief == escrow(GWEI) - r1["gas"] * GWEI
            and a.balance(0) - sponsor == escrow(GWEI) - r2["gas"] * GWEI)
    a.holds(w.k2, 2)
    return s, a


@test("CR-09", "expired signed rotation", "PqaaLeanAccount: timestamp > deadline", "refused by the account")
def cr09(w):
    s = Chain(w, label="the deadline is block N-1's time")
    t = s.rot(deadline=START_TIME + SLOT)
    s.block(("commit", s.commit(t), "ok"))
    s.block(("reveal, 12 s after the deadline", t, "reverted", "account"))
    s.holds(w.k1, 1)
    a = Chain(w, label="the deadline is block N's time")
    t = a.rot(deadline=START_TIME + 2 * SLOT)
    a.block(("commit", a.commit(t), "ok"))
    a.block(("reveal, at the deadline", t, "ok"))
    a.holds(w.k2, 2)
    return s, a


@test("CR-10", "missed reveal deadline", "8209 On Non-Reveal, Inclusion Enforcement", "expires, escrow burnt")
def cr10(w):
    s = Chain(w)
    t = s.rot()
    before = s.balance(0)
    c, = s.block(("commit", s.commit(t), "ok"))
    s.block()
    s.block(("reveal, one block late", t, "refused", NO_COMMITMENT))
    s.check("the payer loses the whole escrow", before - s.balance(0) == c["gas"] * (GWEI + nz.PRIO) + escrow(GWEI), lost_wei=before - s.balance(0))
    s.block(("the same rotation committed again", s.commit(t), "ok"))
    s.block(("its reveal", t, "ok"))
    s.holds(w.k2, 2)
    return s,


@test("CR-11", "missed slot", "8209 Missed Slots", "commitment stays valid")
def cr11(w):
    s = Chain(w)
    t = s.rot()
    s.block(("commit", s.commit(t), "ok"))
    s.block(("reveal, three slots later, in the next block", t, "ok"), missed=2, base_fee=next_max(GWEI))
    s.holds(w.k2, 2)
    a = Chain(w, label="the signed deadline falls in the missed slot")
    t = a.rot(deadline=START_TIME + 2 * SLOT)
    a.block(("commit", a.commit(t), "ok"))
    a.block(("reveal, one slot missed", t, "reverted", "account"), missed=1)
    a.holds(w.k1, 1)
    return s, a


@test("CR-12", "multiple commitments", "8209 Block Validity, Revelation Shuffle, Consuming Multiple COMMIT Frames", "evaluate")
def cr12(w):
    s = Chain(w, label="two commit frames of one payer, two reveals")
    t, q = s.rot(), s.reveal([s.probe(9)])
    before = s.balance(0)
    c, = s.block(("commit to both", s.commit(t, q), "ok"))
    s.check("two escrows are taken", before - s.balance(0) == c["gas"] * (GWEI + nz.PRIO) + 2 * escrow(GWEI))
    s.block(("the second committed", q, "ok"), ("the first committed", t, "ok"))
    s.holds(w.k2, 2)
    out = [s]
    for first in (w.k2, w.k3):  # the shuffle, not the owner, picks
        a = Chain(w, label=f"two rotations signed for one epoch, key {'ABC'[1 + (first is w.k3)]}'s reveal first")
        x, y = a.rot(new=w.k2), a.rot(new=w.k3)
        a.block(("commit to B", a.commit(x), "ok"), ("commit to C", a.commit(y, j=1), "ok"))
        one, two = (x, y) if first is w.k2 else (y, x)
        a.block(("first reveal", one, "ok"), ("second reveal", two, "reverted", "account"))
        a.holds(first, 2)
        out.append(a)
    b = Chain(w, label="the cap: two commitments in a block of 2,000,000 gas")
    b.block(("two commits", b.commit(b"\x01" * 32, b"\x02" * 32), "ok"), ("a third", b.commit(b"\x03" * 32, j=1), "refused", "too many"), gas_limit=2 * RESERVED)
    return (*out, b)


@test("CR-13", "execution exceeds the reserved gas", "8209 At Revelation Time 1; no text on what happens", "evaluate")
def cr13(w):
    s = Chain(w, label="the most that can be charged: 1,000,000, then 1,000,001")
    f, p = s.rotation()
    t = s.reveal([f], p)
    room = RESERVED - max_gas(t)
    fit, over = (s.reveal([f[:3] + [[f[3][0], f[3][1] + room + d]] + f[4:]], p) for d in (0, 1))
    s.check("computed ceilings", (max_gas(fit), max_gas(over)) == (RESERVED, RESERVED + 1), rotation_ceiling=max_gas(t))
    s.block(("commit to both", s.commit(over, fit), "ok"))
    s.block(("1,000,001", over, "refused", "exceeds the reservation"), ("1,000,000", fit, "ok"))
    s.holds(w.k2, 2)
    a = Chain(w, label="inside the reservation, but over the frame's own limit")
    t = a.rot(limits=[10_000, lr.ROTATE_STATE])
    a.block(("commit", a.commit(t), "ok"))
    a.block(("reveal", t, "reverted", "execution"), ("again", t, "refused", NO_COMMITMENT))
    a.holds(w.k1, 1)
    return s, a


def accounting(s, t, expect, base_n, why=None):
    before = s.balance(0)
    fee0 = s.base_fee
    c, = s.block(("commit", s.commit(t), "ok"))
    mid = s.balance(0)
    s.check("commit: gas at base fee and tip, and the escrow", before - mid == c["gas"] * (fee0 + nz.PRIO) + escrow(fee0), escrow_wei=escrow(fee0))
    r, = s.block(("reveal", t, expect, *([why] if why else [])), base_fee=base_n)
    refund = s.balance(0) - mid
    s.check("refund = escrow - gas x base fee of block N", refund == escrow(fee0) - r["gas"] * base_n and refund >= 0,
            refund_wei=refund, reveal_cost_wei=r["gas"] * base_n, sponsor_total_wei=before - s.balance(0))
    return c, r


@test("CR-14", "successful execution and refund", "8209 At Commitment Time 2-3, At Revelation Time 2-4", "accounting holds")
def cr14(w):
    out = []
    for fee, nxt in ((GWEI, GWEI), (GWEI, next_max(GWEI)), (GWEI, GWEI - GWEI // 8), (7, 8)):
        s = Chain(w, base_fee=fee, label=f"base fee {fee}, then {nxt} wei")
        accounting(s, s.rot(), "ok", nxt)
        s.holds(w.k2, 2)
        out.append(s)
    return out


@test("CR-15", "reverted execution", "8209 At Revelation Time 3-4", "accounting holds")
def cr15(w):
    s = Chain(w, label="the account reverts")
    accounting(s, s.rot(signer=w.k1), "reverted", next_max(GWEI), "account")
    a = Chain(w, label="the frame runs out of gas")
    accounting(a, a.rot(limits=[10_000, lr.ROTATE_STATE]), "reverted", next_max(GWEI), "execution")
    for x in (s, a):
        x.holds(w.k1, 1)
    return s, a


@test("CR-16", "independent commitment encoding", "8209 commitment_hash; 8141 elide", "identical")
def cr16(w):
    s = Chain(w)
    for v in vectors(w):
        t = lr.eels_tx(bytes.fromhex(v["raw"][2:]))
        got = protocol.commitment_hash(spec_tx(t))
        s.check(f"harness and EELS agree: {v['name']}", "0x" + got.hex() == v["commitment"])
    return s,


@test("EN-01", "the envelope: another sender, ample gas", "8209 commitment_hash covers tx.frames only", "evaluate")
def en01(w):
    s = Chain(w)
    f, p = s.rotation()
    t = s.reveal([f], p)
    s.block(("commit", s.commit(t), "ok"))
    s.block(("an observer's copy: another sender and nonce", s.reveal([f], p, sender=nz.RECIPIENT, nonce=99), "ok"),
            ("the owner's reveal", t, "refused", NO_COMMITMENT))
    s.holds(w.k2, 2)
    a = Chain(w, label="code that reads the sender sees what the observer chose")
    q = a.reveal([a.probe(3)])
    a.block(("commit", a.commit(q), "ok"))
    a.block(("copy with another sender", a.reveal([a.probe(3)], sender=nz.RECIPIENT), "ok"))
    a.check("TXPARAM(sender) is the observer's choice", a.storage(PROBE, 4)[3] == int.from_bytes(nz.RECIPIENT, "big"))
    return s, a


def least(w, **kw):
    """The least execution limit with which the rotation succeeds, for a reveal sent under `sender`."""
    lo, hi = 1_000, lr.ROTATE_EXEC
    while lo < hi:
        mid = (lo + hi) // 2
        s = Chain(w)
        f, p = s.rotation(limits=[mid, lr.ROTATE_STATE])
        t = s.reveal([f], p, **kw)
        s.block(("commit", s.commit(t), "ok"))
        r, = s.block(("reveal", t, "ok"))
        lo, hi = (lo, mid) if r["got"] == "ok" else (mid + 1, hi)
    return lo


@test("EN-02", "the envelope: another sender, a limit fitted to the owner's", "8209 commitment_hash; 8141 warm addresses", "evaluate")
def en02(w):
    warm, cold = least(w), least(w, sender=nz.RECIPIENT)
    s = Chain(w, label="limit fitted with the account as sender")
    s.check("least limits", cold > warm, sender_is_account=warm, sender_is_other=cold)
    f, p = s.rotation(limits=[warm, lr.ROTATE_STATE])
    t = s.reveal([f], p)
    s.block(("commit", s.commit(t), "ok"))
    s.block(("an observer's copy: another sender", s.reveal([f], p, sender=nz.RECIPIENT), "reverted"),
            ("the owner's reveal", t, "refused", NO_COMMITMENT))
    s.holds(w.k1, 1)
    a = Chain(w, label="limit fitted for a cold account")
    f, p = a.rotation(limits=[cold, lr.ROTATE_STATE])
    t = a.reveal([f], p)
    a.block(("commit", a.commit(t), "ok"))
    a.block(("an observer's copy: another sender", a.reveal([f], p, sender=nz.RECIPIENT), "ok"))
    a.holds(w.k2, 2)
    return s, a


@test("EN-03", "the envelope bound by a signature-hash claim", "8141: a zero msg stands for the signature hash", "evaluate")
def en03(w):
    limit = least(w)  # before the chain: one ledger serves one chain at a time
    s = Chain(w, label="limit fitted with the account as sender, and one more proof frame")
    f, p = s.rotation(limits=[limit, lr.ROTATE_STATE])
    once = w.secp
    t = s.reveal([f], p + [(once, bytes(32))])
    copy = s.reveal([f], p + [(once, bytes(32))], sender=nz.RECIPIENT)
    copy.frames[1] = t.frames[1]  # the observer has the owner's proof, not the key
    s.block(("commit", s.commit(t), "ok"))
    s.block(("an observer's copy: another sender", copy, "refused", "claim does not hold"), ("the owner's reveal", t, "ok"))
    s.holds(w.k2, 2)
    return s,


@test("EN-04", "a batch of REVEAL frames", "8209: only the approval scope bits must be zero; 8141 atomic batch", "evaluate")
def en04(w):
    s = Chain(w, label="the rotation and a call that fails, in one batch")
    f, p = s.rotation()
    f[1] = 4
    t = s.reveal([f, s.probe(1, limits=[1_000, 0])], p)
    s.block(("commit", s.commit(t), "ok"))
    r, = s.block(("reveal", t, "reverted"))
    s.holds(w.k1, 1)
    a = Chain(w, label="the same frames, no batch")
    f, p = a.rotation()
    t = a.reveal([f, a.probe(1, limits=[1_000, 0])], p)
    a.block(("commit", a.commit(t), "ok"))
    a.block(("reveal", t, "reverted"))
    a.holds(w.k2, 2)
    b = Chain(w, label="approval bits on a REVEAL frame")
    f, p = b.rotation()
    f[1] = 1
    t = b.reveal([f], p)
    b.block(("commit", b.commit(t), "ok"))
    b.block(("reveal", t, "refused", "approval scope"))
    return s, a, b


@test("EN-05", "block N-1 is replaced after the reveal was broadcast", "8209 Missed Slots: 'no risk once N-1 is confirmed'", "evaluate")
def en05(w):
    old = Chain(w)
    t = old.rot()
    old.block(("commit, in the block that is dropped", old.commit(t), "ok"))
    s = Chain(w, label="the branch without the commit; everyone has seen the reveal")
    s.block(("the reveal", t, "refused", NO_COMMITMENT), ("the thief, now warned", s.transfer(w.k1), "ok"))
    pub = s.public_rotation()
    pub.frames[0] = t.frames[0]  # the recovery proof as broadcast
    s.block(("anyone sends the rotation in public, with the proof seen", s.resign(pub), "ok"))
    s.holds(w.k2, 2)
    return old, s


def _resign(self, t, j=0):
    """The sponsor signs t again after its frames changed."""
    p = self.c.sponsors[j]
    i = next(i for i, f in enumerate(t.frames) if f[0] == txid.PROOF and f[2] == p.verifier)
    claim = self.w.p.claim(p.key, bytes(32))
    t.frames[i][5] = claim + bytes(p.size)
    t.frames[i][5] = claim + p.sign(self.w.p.sig_hash(t))
    return t


Chain.resign = _resign


@test("EN-06", "guessing the payload", "8209 COMMIT Frame: the hash has no salt", "evaluate")
def en06(w):
    s = Chain(w)
    h = s.hash(s.rot(deadline=lr.FAR - 1234))

    def guess(new, dl):
        f, ((signer, msg),) = s.rotation(new=new, deadline=dl)
        head = s.c.proof(signer, msg)
        return txid.keccak(txid.rlp([txid.rlp_m2_elide(head[:5] + [head[5] + bytes(signer.size)]), f]))
    s.check("the new key is known: found among 3,600 deadlines", any(guess(w.k2, lr.FAR - i) == h for i in range(3600)))
    s.check("the new key is not known: not found with another key", not any(guess(w.k3, lr.FAR - i) == h for i in range(3600)))
    return s,


@test("EN-07", "a candidate rule: the commitment is the reveal's signature hash", "not in EIP-8209: a proposal, for discussion", "evaluate")
def en07(w):
    limit = least(w)
    with rule(CANDIDATE):
        s = Chain(w, label="EN-02's attack under the candidate rule")
        f, p = s.rotation(limits=[limit, lr.ROTATE_STATE])
        t = s.reveal([f], p)
        s.block(("commit", s.commit(t), "ok"))
        s.block(("another sender", s.reveal([f], p, sender=nz.RECIPIENT), "refused", NO_COMMITMENT),
                ("another nonce", s.reveal([f], p, nonce=1), "refused", NO_COMMITMENT), ("the owner's reveal", t, "ok"))
        s.holds(w.k2, 2)
        s.check("the commitment is the reveal's transaction hash", s.hash(t) == rules.tx_hash(t))
    return s,


@test("GAS", "gas of the parts, and the public rotation", "8141 gas; 8209 gas", "measured")
def gas(w):
    s = Chain(w, label="hidden")
    t = s.rot()
    c = s.commit(t)
    rc, = s.block(("commit", c, "ok"))
    rr, = s.block(("reveal", t, "ok"))
    a = Chain(w, label="public, SENDER frame")
    u = a.public_rotation()
    ru, = a.block(("public rotation", u, "ok"))
    a.holds(w.k2, 2)
    b = Chain(w, label="public, DEFAULT frame: the caller a reveal has, without EIP-8209")
    v = b.public_rotation(mode=txid.DEFAULT)
    rv, = b.block(("public rotation from ENTRY_POINT", v, "ok"))
    b.holds(w.k2, 2)
    for x, tx, r in ((s, c, rc), (s, t, rr), (a, u, ru), (b, v, rv)):
        parts = price(tx)
        settled = max(parts["intrinsic"] + sum(r["frame_gas"]), parts["floor"]) + sum(r["frame_state_gas"])
        x.check(f"gas of '{r['what']}' recomputed from the frames", settled == r["gas"], settled=settled, parts=parts,
                at_eip_intrinsic_9000=settled - 3_000)
    return s, a, b


def price(t, intrinsic=12_000):
    """EIP-8141's intrinsic cost and calldata floor. EELS has 12,000 where the EIP's text has 9,000."""
    tokens = content = proofs = 0
    for f in t.frames:
        content += len(txid.rlp(f))
        head = f[5]
        if f[0] == txid.PROOF:
            n = len(head) - txid.claim_length(head)
            head, tokens = head[:-n], tokens + 4 * n
            proofs += n if f[2] in (lr.LEAN, lr.SECP) else 0
        tokens += sum(4 if x else 1 for x in head)
    return dict(intrinsic=intrinsic + 475 * len(t.frames) + 4 * tokens, floor=intrinsic + 64 * (content - proofs) + 48 * proofs,
                frame_bytes=content, protocol_proof_bytes=proofs)


def max_gas(t):
    p = price(t)
    return max(p["intrinsic"] + sum(f[3][0] for f in t.frames), p["floor"]) + sum(f[3][1] for f in t.frames)


def spec_tx(t):
    from ethereum.forks.bogota.transactions import decode_transaction
    return decode_transaction(base.Bytes(bytes(t.rlp())))


def vectors(w):
    """Reveal transactions and their commitments. vectors/check.mjs recomputes them from `raw` alone."""
    s = Chain(w)
    f, p = s.rotation()
    t = s.reveal([f], p)
    corrupt = s.reveal([f], p)
    d = corrupt.frames[0][5]
    corrupt.frames[0][5] = d[:-9] + bytes([d[-9] ^ 1]) + d[-8:]
    batch, _ = s.rotation()
    batch[1] = 4
    rows = [("rotation", t), ("rotation, another sender and nonce", s.reveal([f], p, sender=nz.RECIPIENT, nonce=99)),
            ("rotation, a corrupt proof of the same length", corrupt), ("rotation, no proof frame", s.reveal([f])),
            ("rotation, another key's claim", s.reveal([f], [(w.stranger, p[0][1])])), ("rotation, another deadline", s.rot(deadline=lr.FAR - 1)),
            ("rotation and a signature-hash claim", s.reveal([f], p + [(w.secp, bytes(32))])), ("two REVEAL frames", s.reveal([f, s.probe(88)], p)),
            ("two REVEAL frames in a batch", s.reveal([batch, s.probe(88)], p)), ("a call without proofs", s.reveal([s.probe(77)]))]
    out = [dict(name=n, raw="0x" + x.encode().hex(), commitment="0x" + s.hash(x).hex()) for n, x in rows]
    assert out[0]["commitment"] == out[1]["commitment"] == out[2]["commitment"] and len({v["commitment"] for v in out}) == len(out) - 2
    return out


CANDIDATE = "the commitment is the reveal's signature hash"


@contextlib.contextmanager
def rule(name):
    """The model with one rule removed or, for CANDIDATE, replaced. The harness computes commitments by the same rule."""
    keep = {k: getattr(protocol, k) for k in ("commitment_hash", "consume", "check_order", "find")}, Chain.hash
    if name == "the commitment leaves the proof frames out":
        from ethereum_rlp import rlp
        from ethereum.crypto.hash import keccak256
        protocol.commitment_hash = lambda tx: keccak256(rlp.encode(tuple(f for f in tx.frames if int(f.mode) == REVEAL)))
        Chain.hash = staticmethod(lambda t: txid.keccak(txid.rlp([f for f in t.frames if f[0] == REVEAL])))
    elif name == CANDIDATE:
        from ethereum.forks.bogota.transactions.frame_transaction import compute_frame_signature_hash
        protocol.commitment_hash = compute_frame_signature_hash
        Chain.hash = staticmethod(lambda t: rules.sig_hash_40(t)[:32])
    elif name == "a commitment is not used up":
        def consume(env, entry):
            n = int(env.number)
            protocol.reveals[n] = protocol.reveals.get(n, 0) + 1
        protocol.consume = consume
    elif name == "reveals may follow other transactions":
        protocol.check_order = lambda *a: None
    elif name == "commitments do not expire":
        find = protocol.find

        def lasting(env, tx, max_gas):
            for n in sorted(protocol.commitments):
                if n < int(env.number) - 1:
                    protocol.commitments.setdefault(int(env.number) - 1, []).extend(protocol.commitments.pop(n))
            return find(env, tx, max_gas)
        protocol.find = lasting
    else:
        raise ValueError(name)
    try:
        yield
    finally:
        for k, v in keep[0].items():
            setattr(protocol, k, v)
        Chain.hash = staticmethod(keep[1])


CONTROLS = {"the commitment leaves the proof frames out": ["CR-05", "CR-07"], "a commitment is not used up": ["CR-08"],
            "reveals may follow other transactions": ["CR-04", "CR-08"], "commitments do not expire": ["CR-10"]}


CONFORMANCE = [f"CR-{i:02}" for i in range(1, 16)]


def run(w, tid):
    t = TESTS[tid]
    chains = [dict(label=c.label, ok=all(r["ok"] for r in c.rows), steps=c.rows) for c in t["run"](w)]
    return dict({k: v for k, v in t.items() if k != "run"}, passed=all(c["ok"] for c in chains), chains=chains)


def dump(path, x):
    path.write_text(json.dumps(x, indent=1) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", type=pathlib.Path, required=True)
    ap.add_argument("--only")
    ap.add_argument("--controls", action="store_true")
    a = ap.parse_args()
    logging.disable(logging.WARNING)
    w = lr.World()
    out = [run(w, t) for t in TESTS if a.only in (None, t)]
    for t in out:
        print("ok " if t["passed"] else "BAD", t["id"], t["title"])
        for c in t["chains"]:
            for r in c["steps"]:
                if a.only or not r["ok"]:
                    print("    ", "ok " if r["ok"] else "BAD", {k: v for k, v in r.items() if k != "ok"})
    good = all(t["passed"] for t in out)
    a.results.mkdir(parents=True, exist_ok=True)
    if not a.only:
        dump(a.results / "model.json", dict(
            kind="reference model, not a client", eels="ethereum/execution-specs forks/bogota 468aed2e7e5d04ee23afc8df9e6c814f1027651c",
            patch="model/eels-468aed2e-eip8209.patch", eip8209="643ad71e33f3da8282ef38d7a658d395fdd79086", tests=out))
        dump(a.results / "commitments.json", vectors(w))
    if a.controls:
        rows = []
        for name, want in CONTROLS.items():
            with rule(name):
                failed = [t for t in CONFORMANCE if not run(w, t)["passed"]]
            rows.append(dict(control=name, must_fail=want, failed=failed, ok=set(want) <= set(failed)))
            print("ok " if rows[-1]["ok"] else "BAD", "control:", name, "-> fails", failed)
        with rule(CANDIDATE):
            failed = [t for t in CONFORMANCE if not run(w, t)["passed"]]
        rows.append(dict(control="candidate rule: " + CANDIDATE, must_fail=[], failed=failed, ok=not failed))
        print("ok " if not failed else "BAD", "candidate rule: CR-01 to CR-15 -> fails", failed)
        good &= all(r["ok"] for r in rows)
        dump(a.results / "controls.json", rows)
    print(f"{sum(t['passed'] for t in out)}/{len(out)} tests,", f"{sum(r['ok'] for t in out for c in t['chains'] for r in c['steps'])}/"
          f"{sum(len(c['steps']) for t in out for c in t['chains'])} steps")
    sys.exit(not good)


if __name__ == "__main__":
    main()
