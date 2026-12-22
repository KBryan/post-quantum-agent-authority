#!/usr/bin/env python3
"""A hidden rotation of PqaaLeanAccount under commit-reveal frames (EIP-8209), on a patched EELS.

Study: docs/hidden-rotation-study.md. Block N-1 holds a COMMIT to a hash, paid by a sponsor; block N starts with the
REVEAL, a call of rotate() by ENTRY_POINT. Each scenario runs on its own chain under one of four rules:
    eip8209   the text of 2026-10-20 (cae82202): a reveal holds only REVEAL frames
    proofs    a reveal may start with PROOF frames; the commitment covers the REVEAL frame alone
    bound     as proofs, and the commitment also covers the proof frames with their proofs elided; one commitment per
              reveal transaction, which may hold several REVEAL frames. EIP-8209's text since EIPs#13000 (2026-12-22)
    frames    as bound, but each REVEAL frame consumes a commitment of its own, to that frame and the proof frames

Needs the EELS of frame/rules.py with a fifth patch, eels-patches/eels-4209-eip8209.patch (a prototype of ours):
    <eels>/.venv/bin/python frame/commit_reveal.py --results DIR    # writes DIR/commit-reveal.json

Outcomes: ok, reverted (included, the last frame fails), refused (invalid: a block holding it would be invalid).
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import lean_account as la  # noqa: E402
import lean_account_run as lr  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import txid  # noqa: E402

import eels_claim_key as base  # noqa: E402
from ethereum.forks.bogota import commit_reveal as protocol  # noqa: E402

COMMIT, REVEAL = 5, 6
BASE_FEE = 7
RESERVED = 1_000_000
ESCROW = RESERVED * (BASE_FEE + max(BASE_FEE // 8, 1))
# Stores calldata word 0, CALLER and ORIGIN in slots 0 to 2.
PROBE, PROBE_CODE = (0x9FB0 << 144 | 1).to_bytes(20, "big"), bytes.fromhex("5f355f55" "33600155" "32600255" "00")


def run_block(alloc, number, raws):
    tool = base.ExecutionSpecsTransitionTool()
    data = base.TransitionTool.TransitionToolData(
        alloc=alloc, txs=[lr.eels_tx(r) for r in raws],
        env=base.Environment(number=number, timestamp=lr.EELS_TIME + 12 * number, gas_limit=2 * 10**9, base_fee_per_gas=BASE_FEE,
                             block_hashes={number - 1: base.Hash(b"\x11" * 32)}).set_fork_requirements(base.Bogota),
        fork=base.Bogota, chain_id=lr.pf.CHAIN_ID, reward=0, blob_schedule=base.Bogota.blob_schedule(), state_test=False)
    out = base.T8N(data, cache=tool.fork_cache, tracers=base.GroupTracer(), exception_mapper=tool.exception_mapper).run()
    rejected, receipts, prev, rows = {int(r.index): str(r.error) for r in out.result.rejected_transactions}, iter(out.result.receipts), 0, []
    for i in range(len(raws)):
        if i in rejected:
            rows.append(dict(got="refused", error=rejected[i]))
            continue
        rc = next(receipts)
        rows.append(dict(got=lr.outcome(None, [int(f.status) for f in rc.frame_receipts]), gas=int(rc.cumulative_gas_used) - prev,
                         frame_gas=[int(f.gas_used) for f in rc.frame_receipts]))
        prev = int(rc.cumulative_gas_used)
    return rows, out.alloc.materialize()


class Scenario:
    """One chain: an account, its thief and two payers. Blocks are run as they are added."""

    def __init__(self, w, rule, label):
        self.w, self.rule, self.label, self.rows, self.number, self.bad = w, rule, label, [], 0, []
        self.c = lr.Case(w, label, None, w.k1, lr.START, True)
        w.out.clear()
        protocol.reset(rule)
        acc = lr.genesis([dict(self.c.rec, initial=[hex(x) for x in self.c.rec["initial"]], balance=hex(lr.START))])
        acc[PROBE] = (PROBE_CODE, 0, 0, {})
        self.alloc = base.Alloc({base.Address(k): base.Account(code=c, nonce=n, balance=b, storage=s) for k, (c, n, b, s) in acc.items()})
        self.nonce = [0, 0]

    def rotation(self, new=None, deadline=lr.FAR, signer=None):
        """(frames without proofs, [(signer, msg)]) of a reveal that installs `new`."""
        new = new or self.w.k2
        args = la.args(new.verifier, new.key, deadline)
        return ([[REVEAL, 0, self.c.account, [lr.ROTATE_EXEC, lr.ROTATE_STATE], 0, la.SELECTOR + args]],
                [self.c.sign(args, signer=signer)])

    def reveal(self, rest, proofs=(), sender=None, nonce=0):
        return self.c._finish(sender or self.c.account, nonce, list(proofs), [list(f) for f in rest])

    def hashes(self, t):
        """The commitments that reveal transaction t consumes, computed here from the rule and not by EELS."""
        elided = [txid.rlp_m2_elide(f) for f in t.frames]
        if self.rule == "bound":
            return [txid.keccak(txid.rlp(elided))]
        if self.rule == "frames":
            proofs = [e for f, e in zip(t.frames, elided) if f[0] == txid.PROOF]
            return [txid.keccak(txid.rlp(proofs + [e])) for f, e in zip(t.frames, elided) if f[0] == REVEAL]
        return [txid.keccak(txid.rlp(t.frames[-1]))]

    def hash(self, t):
        h, = self.hashes(t)
        return h

    def commit(self, h, j=0):
        """A sponsor's commit to h, or to each hash of a list."""
        p = self.c.sponsors[j]
        t = self.c._finish(p.address, self.nonce[j], [(p, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.SPONSOR_VERIFY, 0], 0, b""]] + [[COMMIT, 0, bytes(20), [0, 0], 0, x]
                                                                    for x in (h if isinstance(h, list) else [h])])
        self.nonce[j] += 1
        return t

    def transfer(self, signer, nonce):
        return self.c._finish(self.c.account, nonce, [(signer, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.VERIFY_LIMIT, 0], 0, b""], [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])

    def public_rotation(self):
        (frame,), proofs = self.rotation()
        p = self.c.sponsors[0]
        self.nonce[0] += 1
        return self.c._finish(p.address, self.nonce[0] - 1, proofs + [(p, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.SPONSOR_VERIFY, 0], 0, b""], [txid.SENDER] + frame[1:]])

    def block(self, *txs):
        """txs: (what, transaction, expected outcome, text the error must contain or None)."""
        self.number += 1
        rows, self.alloc = run_block(self.alloc, self.number, [t.encode() for _, t, *_ in txs])
        for (what, t, expect, *why), r in zip(txs, rows, strict=True):
            good = r["got"] == expect and (not why or why[0] in r.get("error", ""))
            if not good:
                self.bad.append(what)
            self.rows.append(dict(block=self.number, what=what, expect=expect, ok=good, bytes=len(t.encode()), **r))
        return rows

    def balance(self, j):
        return int(self.alloc.root[base.Address(self.c.sponsors[j].address)].balance)

    def storage(self, addr):
        st = self.alloc.root[base.Address(addr)].storage
        st = {int(k): int(v) for k, v in st.root.items()}
        return [st.get(i, 0) for i in range(3)]

    def check(self, what, ok):
        self.rows.append(dict(block=self.number, what="check: " + what, ok=bool(ok)))
        if not ok:
            self.bad.append(what)

    def holds(self, key, epoch):
        self.check(f"the account holds key {'AB'[key is self.w.k2]} at epoch {epoch}",
                   self.storage(self.c.account) == la.slots(key.verifier, key.key, epoch))


def scenarios(w):
    k1, k2 = w.k1, w.k2

    def start(rule, label):
        s = Scenario(w, rule, label)
        out.append(s)
        return s
    out = []

    # The merged text
    s = start("eip8209", "a call that needs no proof")
    t = s.reveal([[REVEAL, 0, PROBE, [100_000, 3 * 97_920], 0, la.word(77)]])
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    r, = s.block(("reveal", t, "ok"))
    entry = int.from_bytes(bytes.fromhex("aa"), "big")
    s.check("CALLER and ORIGIN are ENTRY_POINT, not the account", s.storage(PROBE) == [77, entry, entry])
    s = start("eip8209", "rotation, with its proof")
    t = s.reveal(*s.rotation())
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal with a PROOF frame", t, "refused", "reveal mixed with other frame modes"))
    s.holds(k1, 1)
    s = start("eip8209", "rotation, without its proof")
    t = s.reveal(s.rotation()[0])
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal", t, "reverted"))
    s.holds(k1, 1)

    # Proofs allowed, commitment unchanged
    s = start("proofs", "rotation")
    t = s.reveal(*s.rotation())
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal", t, "ok"))
    s.holds(k2, 2)
    for rule in ("proofs", "bound"):
        hit = rule == "proofs"
        s = start(rule, "an observer removes the proof and lands first")
        frames, proofs = s.rotation()
        t = s.reveal(frames, proofs)
        stripped = s.reveal(frames)
        s.block(("commit", s.commit(s.hash(t)), "ok"))
        s.block(("the observer's copy", stripped, *(("reverted",) if hit else ("refused", "no commitment"))),
                ("the owner's reveal", t, *(("refused", "no commitment") if hit else ("ok",))))
        s.holds(k1 if hit else k2, 1 if hit else 2)

        s = start(rule, "an observer swaps in a proof of another claim")
        frames, proofs = s.rotation()
        t = s.reveal(frames, proofs)
        other = s.reveal(frames, [(w.stranger, proofs[0][1])])
        s.block(("commit", s.commit(s.hash(t)), "ok"))
        s.block(("the observer's copy", other, *(("reverted",) if hit else ("refused", "no commitment"))),
                ("the owner's reveal", t, *(("refused", "no commitment") if hit else ("ok",))))
        s.holds(k1 if hit else k2, 1 if hit else 2)

    # Commitment covers the claims
    s = start("bound", "rotation, then the old and the new key")
    t = s.reveal(*s.rotation())
    ct = s.commit(s.hash(t))
    before = s.balance(0)
    cr, = s.block(("commit", ct, "ok"))
    raw = ct.encode()
    s.check("the commit names neither the account, the recovery key, the new key nor the digest",
            not any(x in raw for x in (s.c.account, w.rec.key, k2.key, s.rotation()[1][0][1])))
    s.check("the escrow is taken", before - s.balance(0) == cr["gas"] * (BASE_FEE + nz.PRIO) + ESCROW)
    held = s.balance(0)
    rr = s.block(("reveal", t, "ok"), ("the thief, same block", s.transfer(k1, lr.ACCOUNT_NONCE), "refused"))[0]
    s.check("the rest of the escrow comes back", s.balance(0) - held == ESCROW - rr["gas"] * BASE_FEE)
    s.holds(k2, 2)
    s.block(("transfer by the new key", s.transfer(k2, lr.ACCOUNT_NONCE), "ok"))

    s = start("bound", "control: a public rotation, the thief goes first")
    s.block(("the thief's transfer", s.transfer(k1, lr.ACCOUNT_NONCE), "ok"), ("public rotation", s.public_rotation(), "ok"))
    s.holds(k2, 2)
    s = start("bound", "the thief cannot go before the reveal in block N")
    t = s.reveal(*s.rotation())
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("the thief's transfer", s.transfer(k1, lr.ACCOUNT_NONCE), "ok"), ("reveal", t, "refused", "reveal after other transactions"))
    s = start("bound", "a corrupt proof does not use up the commitment")
    t = s.reveal(*s.rotation())
    bad = s.reveal(*s.rotation())
    d = bad.frames[0][5]
    bad.frames[0][5] = d[:-9] + bytes([d[-9] ^ 1]) + d[-8:]
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("corrupt copy", bad, "refused", "claim does not hold"), ("the owner's reveal", t, "ok"))
    s.holds(k2, 2)
    s = start("bound", "another rotation than the one committed")
    t = s.reveal(*s.rotation())
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal of another deadline", s.reveal(*s.rotation(deadline=lr.FAR - 1)), "refused", "no commitment"))
    s.holds(k1, 1)
    s = start("bound", "committed, but signed by the thief's key")
    t = s.reveal(*s.rotation(signer=k1))
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal", t, "reverted"))
    s.holds(k1, 1)
    s = start("bound", "no reveal in time")
    t = s.reveal(*s.rotation())
    before = s.balance(0)
    cr, = s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block()
    s.block(("reveal one block late", t, "refused", "no commitment"))
    s.check("the payer loses the whole escrow", before - s.balance(0) == cr["gas"] * (BASE_FEE + nz.PRIO) + ESCROW)
    s.holds(k1, 1)
    t2 = s.commit(s.hash(t))
    s.block(("the same rotation committed again", t2, "ok"))
    s.block(("its reveal", t, "ok"))
    s.holds(k2, 2)
    s = start("bound", "replays")
    t = s.reveal(*s.rotation())
    s.block(("commit", s.commit(s.hash(t)), "ok"), ("reveal in the commit's block", t, "refused", "reveal after other transactions"))
    s.block(("reveal", t, "ok"), ("again", t, "refused", "no commitment"))
    s.block(("again, next block", t, "refused", "no commitment"))
    s.holds(k2, 2)
    s = start("bound", "reveal in the commit's block, placed first")
    t = s.reveal(*s.rotation())
    s.block(("reveal", t, "refused", "no commitment"), ("commit", s.commit(s.hash(t)), "ok"))
    s = start("bound", "the thief commits to the same hash, ahead of the sponsor")
    t = s.reveal(*s.rotation())
    s.block(("the thief's commit", s.commit(s.hash(t), j=1), "ok"), ("the sponsor's commit", s.commit(s.hash(t)), "ok"))
    thief, sponsor = s.balance(1), s.balance(0)
    s.block(("reveal", t, "ok"))
    s.check("the thief's escrow paid, the sponsor's is still held", s.balance(1) > thief and s.balance(0) == sponsor)
    s.holds(k2, 2)
    s = start("bound", "as above, and the reveal is sent twice")
    t = s.reveal(*s.rotation())
    s.block(("the thief's commit", s.commit(s.hash(t), j=1), "ok"), ("the sponsor's commit", s.commit(s.hash(t)), "ok"))
    sponsor = s.balance(0)
    r = s.block(("reveal", t, "ok"), ("reveal again", t, "reverted"))[1]
    s.check("the sponsor gets the rest of its escrow back", s.balance(0) - sponsor == ESCROW - r["gas"] * BASE_FEE)
    s.holds(k2, 2)
    s = start("bound", "the reveal's sender and nonce are free")
    t = s.reveal(*s.rotation())
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("the same reveal under another sender and nonce", s.reveal(*s.rotation(), sender=s.c.sponsors[1].address, nonce=99), "ok"))
    s.holds(k2, 2)
    s = start("bound", "a reveal over the reservation")
    frames, proofs = s.rotation()
    frames[0][3] = [RESERVED, 0]
    t = s.reveal(frames, proofs)
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal", t, "refused", "exceeds the reservation"))
    s = start("bound", "hidden only if it cannot be guessed")
    t = s.reveal(*s.rotation(deadline=lr.FAR - 1234))
    h = s.hash(t)
    # An observer who knows the account and the new key tries every deadline. No proof is needed: only its length counts.

    def guess(new, dl):
        a = la.args(new.verifier, new.key, dl)
        signer, msg = s.c.sign(a)
        heads = s.c.proof(signer, msg)
        return txid.keccak(txid.rlp([txid.rlp_m2_elide(heads[:5] + [heads[5] + bytes(signer.size)]),
                                     [REVEAL, 0, s.c.account, [lr.ROTATE_EXEC, lr.ROTATE_STATE], 0, la.SELECTOR + a]]))
    s.check("a known new key and 3,600 candidate deadlines: found", any(guess(k2, lr.FAR - i) == h for i in range(3600)))
    s.check("another new key, same candidates: not found", not any(guess(w.k3, lr.FAR - i) == h for i in range(3600)))

    # Several REVEAL frames: the rotation, then a call that must run with it
    for rule in ("frames", "bound"):
        split = rule == "frames"
        s = start(rule, "two REVEAL frames: an observer lands the second alone")
        (rot,), proofs = s.rotation()
        mark = [REVEAL, 0, PROBE, [100_000, 3 * 97_920], 0, la.word(88)]
        t = s.reveal([rot, mark], proofs)
        part = s.reveal([mark], proofs)
        hs = s.hashes(t)
        s.check(f"{len(hs)} commitment(s) to make", len(hs) == (2 if split else 1))
        s.block(("commit", s.commit(hs), "ok"))
        s.block(("the observer's copy: the proof and the second frame", part, *(("ok",) if split else ("refused", "no commitment"))),
                ("the owner's reveal", t, *(("refused", "no commitment") if split else ("ok",))))
        s.holds(k1 if split else k2, 1 if split else 2)
        s.check("the second frame ran without the rotation" if split else "both frames ran", s.storage(PROBE)[0] == 88)
    s = start("frames", "two REVEAL frames, both commitments, owner first")
    (rot,), proofs = s.rotation()
    t = s.reveal([rot, [REVEAL, 0, PROBE, [100_000, 3 * 97_920], 0, la.word(88)]], proofs)
    s.block(("commit", s.commit(s.hashes(t)), "ok"))
    s.block(("the owner's reveal", t, "ok"))
    s.holds(k2, 2)
    s.check("both frames ran", s.storage(PROBE)[0] == 88)
    s = start("bound", "two REVEAL frames over one reservation")
    (rot,), proofs = s.rotation()
    t = s.reveal([rot, [REVEAL, 0, PROBE, [RESERVED, 0], 0, la.word(88)]], proofs)
    s.block(("commit", s.commit(s.hash(t)), "ok"))
    s.block(("reveal", t, "refused", "exceeds the reservation"))
    s.holds(k1, 1)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=pathlib.Path, required=True)
    a = ap.parse_args()
    out = scenarios(lr.World())
    for s in out:
        print("ok " if not s.bad else "BAD", s.rule, "|", s.label)
        for r in s.rows:
            print("     ", "ok " if r["ok"] else "BAD", r["block"], r["what"], "|", r.get("got", ""), r.get("gas", ""), r.get("frame_gas", ""), r.get("error", ""))
    a.results.mkdir(parents=True, exist_ok=True)
    (a.results / "commit-reveal.json").write_text(json.dumps(dict(
        client="EELS #4209 @ 23830a199 + frame/eels-patches/ with eels-4209-eip8209.patch", base_fee=BASE_FEE, escrow=ESCROW,
        scenarios=[dict(rule=s.rule, label=s.label, ok=not s.bad, steps=s.rows) for s in out]), indent=1) + "\n")
    n, good = sum(len(s.rows) for s in out), sum(r["ok"] for s in out for r in s.rows)
    print(f"{sum(not s.bad for s in out)}/{len(out)} scenarios, {good}/{n} steps as expected")
    sys.exit(good != n)


if __name__ == "__main__":
    main()
