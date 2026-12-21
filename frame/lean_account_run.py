#!/usr/bin/env python3
"""PqaaLeanAccount on EELS, Nethermind and go-ethereum #36447 (docs/sponsor-sent-rotation-design.md §8, steps 4 to 6).

One table of cases (cases()) gives signed transactions and, from the reference frame/lean_account.py, the storage and
balance expected after each. EELS and Nethermind run the same bytes. Every check in the account also has a mutant: the
same account with that check removed, on which the same attack must succeed.

    prepare --spaceneth SPACENETH --run-dir DIR    # DIR/plan.json and DIR/chainspec.json; needs solc 0.8.30
    eels --run-dir DIR                             # DIR/eels.json
    docker run ... (printed by prepare);  nethermind --run-dir DIR    # DIR/nethermind.json
    prepare-geth --run-dir DIR;  then geth/pqaa_lean_account_test.go, see its header

Needs the patched EELS virtualenv of frame/rules.py. Outcomes: ok (every frame succeeds), reverted (included, the last
frame or the call fails, nothing changes), refused (the transaction is invalid).
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import build as yul  # noqa: E402
import lean_account as la  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import rules  # noqa: E402
import sponsor_sender as ss  # noqa: E402
import txid  # noqa: E402

LEAN, SECP = pf.LEAN, pf.SECP
START = 10**18
FAR = 4_102_444_800  # 2100-01-01
EELS_TIME = 1_000
VERIFY_LIMIT, SPONSOR_VERIFY, ROTATE_EXEC, ROTATE_STATE = 8_000, 3_000, 60_000, 97_920
ACCOUNT_NONCE = 1
TOP_UP = 2 * nz.MAX_FEE  # a pool reserves the whole max_fee plus the value sent; a block collects only max_cost
# Sends its value to the address in calldata, with no gas but the 2,300 stipend.
STIPEND, STIPEND_CODE = (0x9FD0 << 144 | 2).to_bytes(20, "big"), bytes.fromhex("5f5f5f5f345f355ff11560" "0e" "5700" "5b5f5ffd")

BODY = (ROOT / "yul" / "lean_account.yul").read_text()
WRAPPER = (ROOT / "yul" / "PqaaLeanAccount.yul").read_text()
# name: [(text in lean_account.yul, replacement)]
MUTANTS = {
    "only itself can rotate": [("if callvalue() { revert(0, 0) }", "if iszero(eq(caller(), address())) { revert(0, 0) }")],
    "no chainid in the digest": [("mstore(0xa0, chainid())", "mstore(0xa0, 0)")],
    "no account in the digest": [("mstore(0xc0, address())", "mstore(0xc0, 0)")],
    "no epoch in the digest": [("mstore(0xe0, epoch)", "mstore(0xe0, 0)")],
    "current key instead of epoch": [("mstore(0xe0, epoch)", "mstore(0xe0, sload(0))")],
    "no verifier in the digest": [("mstore(0x100, verifier)", "mstore(0x100, 0)")],
    "no k in the digest": [("mstore(0x120, k)", "mstore(0x120, 0)")],
    "no key0 in the digest": [("mstore(0x140, key0)", "mstore(0x140, 0)")],
    "no key1 in the digest": [("mstore(0x160, key1)", "mstore(0x160, 0)")],
    "no deadline in the digest": [("mstore(0x180, deadline)", "mstore(0x180, 0)")],
    "no tag": [("mstore(0x80, 0x5c0523b37477f39b0b51c2c7719567a8f4424a78c87455cbe97131c5287a4e51)", "mstore(0x80, 0)")],
    "no deadline check": [("if gt(timestamp(), deadline) { revert(0, 0) }", "")],
    "no k range check": [("if or(lt(k, 32), gt(k, 64)) { revert(0, 0) }", "")],
    "no padding check": [("if shl(shl(3, sub(k, 32)), key1) { revert(0, 0) }", "")],
    "no zero key check": [("if iszero(or(key0, key1)) { revert(0, 0) }", "")],
    "no verifier check": [("if or(iszero(verifier), shr(160, verifier)) { revert(0, 0) }", "")],
    "no recovery key check": [("if and(and(eq(k, recK), eq(key0, rec0)), eq(key1, rec1)) { revert(0, 0) }", "")],
    "the operational key rotates": [("require_proof(recVerifier, recK, rec0, rec1, digest)",
                                     "require_proof(and(shr(64, s), 0xffffffffffffffffffffffffffffffffffffffff), byte(3, s), sload(0), sload(1), digest)")],
    "no claim test in rotate": [("require_proof(recVerifier, recK, rec0, rec1, digest)", "")],
    "no claim test in VERIFY": [("if iszero(proves(verifier, 0x100, add(34, k))) { revert(0, 0) }", "pop(proves(verifier, 0x100, add(34, k)))")],
    "no sender check": [("if iszero(eq(txparam(0x02), address())) { revert(0, 0) }", "")],
    "no empty data check": [("if calldatasize() { revert(0, 0) }", ""), ("approve(0, 0, frameparam(frame, 0x06))", "approve(0, 0, frameparam(frame, 0x06)) stop()")],
    "no value check": [("if callvalue() { revert(0, 0) }", "")],
    "no length check": [("if iszero(eq(calldatasize(), 164)) { revert(0, 0) }", "")],
    "no selector check": [("if iszero(eq(shr(224, calldataload(0)), 0xd0d0ac55)) { revert(0, 0) }", "")],
    "ETH refused": [("if iszero(calldatasize()) { stop() }", "")],
}


# PQAA_RULES=1d62dd5e: leanSPHINCS takes a 40-byte key and only 40-byte messages, so a 40-byte key gets a 40-byte claim
# msg (a zero msg is then the wide signature hash; the rotation digest is padded with 8 zero bytes). Every other key
# keeps a 32-byte msg. A mutant's text is patched the same way, so it keeps its meaning. No ABI or storage change.
# frame/wide_msg_eels.py runs it on EELS (c1f411a6, which already resolves a zero 40-byte msg to the wide hash).
WIDE_MSG = [
    ("mstore8(0x101, 32)", "let m := add(32, mul(8, eq(k, 40))) // a 40-byte key signs 40-byte messages\n"
                           "            mstore8(0x101, m)"),
    ("mstore(add(0x102, k), msg) // over key1's zero padding",
     "mstore(add(0x122, k), 0) // the last 8 bytes of a 40-byte msg\n            mstore(add(0x102, k), msg) // over key1's zero padding"),
    ("add(34, k)", "add(add(2, k), m)"),
]


def runtime(mutant=None, geth=False, wide=None):
    patches = WIDE_MSG if (rules.D1 if wide is None else wide) else []
    body = BODY
    for a, b in patches:
        assert body.count(a) == 1, a
        body = body.replace(a, b)
    for a, b in MUTANTS[mutant] if mutant else []:
        for x, y in patches:
            a, b = a.replace(x, y), b.replace(x, y)
        assert body.count(a) == 1, (mutant, a, body.count(a))
        body = body.replace(a, b)
    src = ((ROOT / "yul" / "PqaaLeanAccountGeth.yul").read_text() if geth else
           'object "R" { code {' + WRAPPER.split('object "runtime" {\n        code {')[1].rsplit("}", 1)[0])
    return bytes.fromhex(yul.compile_yul(str(yul.DEFAULT_SOLC), src.replace("//@include lean_account.yul", body)))


class World:
    """Builds cases and tracks what the reference says each account holds."""

    def __init__(self, geth=False, wide=None):
        self.p = ss.Profile("geth", 1337) if geth else ss.Profile("nethermind", pf.CHAIN_ID)
        self.geth, self.wide, self.out, self.codes = geth, wide, [], {}
        self.k1, self.k2, self.k3, self.rec, self.stranger = (
            ss.Signer("leanSPHINCS", f"pqaa-lean-{t}", self.p) for t in ("op-1", "op-2", "op-3", "recovery", "stranger"))
        self.secp = ss.Signer("secp256k1", "pqaa-lean-secp-op", self.p)

    def code(self, mutant):
        if mutant not in self.codes:
            self.codes[mutant] = runtime(mutant, self.geth, self.wide)
        return self.codes[mutant]

    def case(self, label, mutant=None, op=None, balance=START, deployed=True):
        return Case(self, label, mutant, op or self.k1, balance, deployed)


class Case:
    def __init__(self, w, label, mutant, op, balance, deployed):
        self.w, self.i, self.txs, self.epoch, self.nonce = w, len(w.out), [], 1, ACCOUNT_NONCE
        self.account = (0x9FE0 << 144 | self.i + 1).to_bytes(20, "big")
        self.sponsors = [ss.Signer("secp256k1", f"pqaa-lean-sponsor-{self.i}-{j}", w.p) for j in range(2)]
        self.sponsor_nonce = [0, 0]
        self.slots = la.slots(op.verifier, op.key, 1) if deployed else [0, 0, 0]
        self.rec = dict(label=label, mutant=mutant, deployed=deployed, account="0x" + self.account.hex(),
                        code="0x" + (w.code(mutant) + la.tail(w.rec.verifier, w.rec.key)).hex(), nonce=ACCOUNT_NONCE,
                        balance=balance, initial=list(self.slots), txs=self.txs,
                        sponsors=["0x" + s.address.hex() for s in self.sponsors])
        w.out.append(self.rec)

    def _add(self, what, raw, expect, received=0, spent=0, payer="sponsor", **kw):
        self.txs.append(dict(what=what, raw="0x" + raw.hex(), expect=expect, slots=[hex(x) for x in self.slots],
                             received=received, spent=spent, payer=payer, **kw))

    def proof(self, signer, msg, limit=None):
        return [txid.PROOF, 0, signer.verifier, [limit or signer.limit, 0], 0, self.w.p.claim(signer.key, signer.claim_msg(msg))]

    def _finish(self, sender, nonce, proofs, rest, blank=None):
        """proofs: [(signer, msg)]; a zero msg is signed over the transaction. Returns the signed transaction."""
        def tx(ps):
            return self.w.p.tx(nonce, sender, [f[:5] + [f[5] + p] for f, p in zip(heads, ps)] + rest)
        heads = [self.proof(s, m) for s, m in proofs]
        blank = tx([bytes(s.size) for s, _ in proofs])
        h = self.w.p.sig_hash(blank)
        wide = None if self.w.geth else rules.sig_hash_40(blank)
        return tx([s.sign(s.message(s.claim_msg(m), h, wide)) for s, m in proofs])

    def transfer(self, signer, expect, nonce=None, data=b"", what="transfer"):
        """The account sends 1 wei, its operational path tested with `signer`."""
        n = self.nonce if nonce is None else nonce
        t = self._finish(self.account, n, [(signer, bytes(32))], [
            [txid.VERIFY, 3, b"", [VERIFY_LIMIT, 0], 0, data],
            [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])
        self._add(what, t.encode(), expect, spent=1 if expect == "ok" else 0, payer="account", **self._cost(t))
        self.nonce += expect == "ok"

    def _cost(self, t):
        if self.w.geth:
            return {}
        return dict({k: v for k, v in pf.pricing(t).items() if k in ("intrinsic", "floor")}, tx_hash="0x" + rules.tx_hash(t).hex(),
                    declared_prefix=sum(f[3][0] for f in t.frames if f[0] in (txid.PROOF, txid.VERIFY)))

    def sign(self, args, signer=None, epoch=None, chain=None, account=None, tag=la.TAG, over=None):
        """A recovery proof: (signer, Drot). `over` signs other arguments than those submitted."""
        return signer or self.w.rec, la.drot(chain if chain is not None else self.w.p.chain_id, account or self.account,
                                             self.epoch if epoch is None else epoch, over or args, tag)

    def submit(self, args, proof, expect, new=None, j=0, relay=False, value=0, calldata=None, corrupt=False, own=None,
               what="rotate"):
        """rotate(args) sent and paid by sponsor j, or by the account itself with operational key `own`."""
        call = la.SELECTOR + args if calldata is None else calldata
        target = ss.RELAY if relay else self.account
        rest = [[txid.VERIFY, 3, b"", [VERIFY_LIMIT if own else SPONSOR_VERIFY, 0], 0, b""],
                [txid.SENDER, 0, target, [ROTATE_EXEC, ROTATE_STATE], value, (self.account + call) if relay else call]]
        payer = own or self.sponsors[j]
        sender, nonce = (self.account, self.nonce) if own else (payer.address, self.sponsor_nonce[j])
        t = self._finish(sender, nonce, ([proof] if proof else []) + [(payer, bytes(32))], rest)
        if corrupt:
            d = t.frames[0][5]
            t.frames[0][5] = d[:-9] + bytes([d[-9] ^ 1]) + d[-8:]
        if expect == "ok" and new:
            self.epoch += 1
            self.slots = la.slots(*new, self.epoch)
        self._add(what, t.encode(), expect, received=value if expect == "ok" else 0, payer="account" if own else "sponsor",
                  sponsor=j, **self._cost(t))
        if expect != "refused":
            self.nonce += bool(own)
            self.sponsor_nonce[j] += not own

    def rotate(self, to, expect="ok", deadline=FAR, sign=None, **kw):
        args = la.args(to.verifier, to.key, deadline)
        self.submit(args, self.sign(args, **(sign or {})), expect, new=(to.verifier, to.key), **kw)

    def pay(self, value, expect, to=None, data=b"", j=0, what="ETH from an EOA", gas=200_000):
        """An ordinary type 2 transaction from sponsor j."""
        from execution_testing import EOA, Transaction
        import nethermind_recovery_floor as rf
        key = rf.Secp(f"pqaa-lean-sponsor-{self.i}-{j}").d
        t = Transaction(ty=2, chain_id=pf.CHAIN_ID, nonce=self.sponsor_nonce[j], to=to or self.account, value=value, data=data,
                        gas_limit=gas, max_fee_per_gas=10**11, max_priority_fee_per_gas=10**9, sender=EOA(key=key))
        self._add(what, bytes(t.rlp()), expect, received=value if expect == "ok" else 0, sponsor=j)
        self.sponsor_nonce[j] += 1

    def deploy(self, ctor, value, expect):
        from execution_testing import EOA, Transaction
        import nethermind_recovery_floor as rf
        s = self.sponsors[0]
        self.account = txid.keccak(txid.rlp([s.address, 0]))[12:]
        self.rec["account"] = "0x" + self.account.hex()
        t = Transaction(ty=2, chain_id=pf.CHAIN_ID, nonce=0, to=None, value=value, gas_limit=8_000_000,
                        data=bytes.fromhex((ROOT / "out" / "PqaaLeanAccount.hex").read_text().strip()) + ctor,
                        max_fee_per_gas=10**11, max_priority_fee_per_gas=10**9,
                        sender=EOA(key=rf.Secp(f"pqaa-lean-sponsor-{self.i}-0").d))
        if expect == "ok":
            self.slots = la.slots(self.w.k1.verifier, self.w.k1.key, 1)
        self.nonce = 1
        self._add("deploy", bytes(t.rlp()), expect, received=value if expect == "ok" else 0, sponsor=0, check_code=expect == "ok")
        self.sponsor_nonce[0] += 1


def cases(w):
    k1, k2, k3, rec = w.k1, w.k2, w.k3, w.rec
    EPOCH_OUT = dict(epoch=0)

    # Behaviour
    c = w.case("transfer")
    c.transfer(k1, "ok")
    c = w.case("rotation sent by a sponsor")
    c.rotate(k2)
    c.transfer(k1, "refused")
    c.transfer(k2, "ok")
    c = w.case("theft: the thief takes nonces after the rotation is signed")
    args = la.args(k2.verifier, k2.key, FAR)
    signed = c.sign(args)
    for _ in range(3):
        c.transfer(k1, "ok", what="thief's transfer")
    c.submit(args, signed, "ok", new=(k2.verifier, k2.key))
    c.transfer(k1, "refused", what="thief's transfer")
    c.transfer(k2, "ok")
    c = w.case("drained account: rotation by a sponsor", balance=0)
    c.rotate(k2)
    if not w.geth:
        c.pay(TOP_UP, "ok")
        c.transfer(k2, "ok")
    c = w.case("rotation through another contract")
    c.rotate(k2, relay=True)
    c = w.case("rotation sent by the account itself")
    c.rotate(k2, own=k1)
    c.transfer(k2, "ok")

    # Attacks: (label, function of (case, expected outcome), mutants on which it must succeed)
    def replay(c, ok):
        a = la.args(k2.verifier, k2.key, FAR)
        p = c.sign(a, **({"epoch": 0} if c.rec["mutant"] == "no epoch in the digest" else {}))
        c.submit(a, p, "ok", new=(k2.verifier, k2.key))
        c.submit(a, p, ok, new=(k2.verifier, k2.key), j=1, what="the same signature")

    def replay_aba(c, ok):
        cur = c.rec["mutant"] == "current key instead of epoch"

        def ep(k):
            return dict(epoch=int.from_bytes(k.key[:32], "big")) if cur else {}
        a = la.args(k2.verifier, k2.key, FAR)
        p = c.sign(a, **ep(k1))
        c.submit(a, p, "ok", new=(k2.verifier, k2.key))
        c.rotate(k1, sign=ep(k2))
        c.submit(a, p, ok, new=(k2.verifier, k2.key), j=1, what="the first signature again")

    def swapped(field, value, drop):
        """The sponsor changes one argument. On the mutant the owner signs the digest that leaves the field out."""
        def f(c, ok):
            words = [la.args(k2.verifier, k2.key, FAR)[i:i + 32] for i in range(0, 160, 32)]
            signed_words, sent = list(words), list(words)
            sent[field] = value(words[field])
            if c.rec["mutant"] == drop:
                signed_words[field] = bytes(32)
            a = b"".join(sent)
            k = int.from_bytes(sent[1], "big")
            c.submit(a, c.sign(a, over=b"".join(signed_words)), ok, new=(sent[0][12:], (sent[2] + sent[3])[:k]))
        return f

    def flip(x):
        return bytes([x[0] ^ 1]) + x[1:]

    def signed_badly(**kw):
        return lambda c, ok: c.rotate(k2, ok, sign=kw)

    def bad_key(verifier, key, k=None, dirty=None):
        """Arguments the recovery key did sign, but that the account must not install."""
        def f(c, ok):
            a = bytearray(la.args(verifier, key, FAR, k))
            if dirty is not None:
                a[dirty] = 1
            a = bytes(a)
            if ok == "ok":  # what the mutant stores, word by word
                kk = int.from_bytes(a[32:64], "big")
                c.submit(a, c.sign(a), ok, new=(verifier, key.ljust(64, b"\0")[:32] + bytes(32)))
                c.slots = [int.from_bytes(a[64:96], "big"), int.from_bytes(a[96:128], "big"),
                           (kk << 224 | int.from_bytes(a[:32], "big") << 64 | 2) % 2**256]
                c.txs[-1]["slots"] = [hex(x) for x in c.slots]
            else:
                c.submit(a, c.sign(a), ok)
        return f

    def expired(c, ok):
        c.rotate(k2, ok, deadline=1)

    def no_proof(c, ok):
        a = la.args(k2.verifier, k2.key, FAR)
        c.submit(a, None, ok, new=(k2.verifier, k2.key))

    def raw_call(change):
        def f(c, ok):
            a = la.args(k2.verifier, k2.key, FAR)
            c.submit(a, c.sign(a), ok, new=(k2.verifier, k2.key), calldata=change(la.SELECTOR + a))
        return f

    def with_value(c, ok):
        c.rotate(k2, ok, value=1)

    def as_payer(c, ok):
        """The account's key signs, but the sender is an EOA and the account would pay."""
        s = c.sponsors[0]
        t = c._finish(s.address, 0, [(k1, bytes(32)), (s, bytes(32))], [
            [txid.VERIFY, 2, b"", [VERIFY_LIMIT, 0], 0, b""], [txid.VERIFY, 1, c.account, [VERIFY_LIMIT + 4_000, 0], 0, b""],
            [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])
        # Valid in a block on the mutant, but public pools do not let a payer with other code read its storage.
        c._add("payer for another sender", t.encode(), ok, payer="account", sponsor=0, nethermind="refused", **c._cost(t))

    def eth(c, ok):
        c.pay(5, ok)

    attacks = [
        ("the same signature twice", replay, ["no epoch in the digest"]),
        ("keys A, B, A, then the first signature again", replay_aba, ["current key instead of epoch"]),
        ("the sponsor changes the verifier", swapped(0, lambda v: la.word(nz.ACCEPT_ALL), "no verifier in the digest"), ["no verifier in the digest"]),
        ("the sponsor changes k", swapped(1, lambda v: la.word(40), "no k in the digest"), ["no k in the digest"]),
        ("the sponsor changes the key's first word", swapped(2, flip, "no key0 in the digest"), ["no key0 in the digest"]),
        ("the sponsor changes the key's second word", swapped(3, flip, "no key1 in the digest"), ["no key1 in the digest"]),
        ("the sponsor changes the deadline", swapped(4, lambda v: la.word(FAR + 1), "no deadline in the digest"), ["no deadline in the digest"]),
        ("signed for another chain", lambda c, ok: c.rotate(k2, ok, sign=dict(chain=0 if ok == "ok" else 1)), ["no chainid in the digest"]),
        ("signed for another account", lambda c, ok: c.rotate(k2, ok, sign=dict(account=bytes(20) if ok == "ok" else ss.RELAY)), ["no account in the digest"]),
        ("signed under another tag", lambda c, ok: c.rotate(k2, ok, sign=dict(tag=bytes(32))), ["no tag"]),
        ("signed for a later epoch", signed_badly(epoch=2), []),
        ("expired", expired, ["no deadline check"]),
        ("signed by the operational key", signed_badly(signer=k1), ["the operational key rotates"]),
        ("signed by a stranger", signed_badly(signer=w.stranger), ["no claim test in rotate"]),
        ("no recovery proof", no_proof, ["no claim test in rotate"]),
        ("new key: k = 31", bad_key(LEAN, k2.key[:31]), ["no k range check"]),
        ("new key: k = 65", bad_key(LEAN, k2.key, 65), ["no k range check"]),
        ("new key: a byte after k", bad_key(LEAN, k2.key, None, 64 + 63), ["no padding check"]),
        ("new key: zero", bad_key(LEAN, bytes(36)), ["no zero key check"]),
        ("new verifier: zero", bad_key(bytes(20), k2.key), ["no verifier check"]),
        ("new verifier: upper bytes set", bad_key(LEAN, k2.key, None, 11), ["no verifier check"]),
        ("new key: the recovery key", lambda c, ok: c.rotate(rec, ok), ["no recovery key check"]),
        ("calldata one byte short", raw_call(lambda x: x[:-1]), []),
        ("calldata one byte long", raw_call(lambda x: x + b"\0"), ["no length check"]),
        ("another selector", raw_call(lambda x: b"\xd0\xd0\xac\x56" + x[4:]), ["no selector check"]),
        ("rotate with value", with_value, ["no value check"]),
        ("VERIFY frame with data", lambda c, ok: c.transfer(k1, ok, data=b"\x01"), ["no empty data check"]),
        ("a stranger's key in VERIFY", lambda c, ok: c.transfer(w.stranger, ok), ["no claim test in VERIFY"]),
        ("the recovery key in VERIFY", lambda c, ok: c.transfer(rec, ok), ["no claim test in VERIFY"]),
        ("the account as payer for another sender", as_payer, ["no sender check"]),
    ]
    if w.geth:
        keep = ("the same signature twice", "the sponsor changes the key's first word", "signed for another account",
                "signed by the operational key", "a stranger's key in VERIFY", "no recovery proof")
        attacks = [a for a in attacks if a[0] in keep]
    refused = ("VERIFY frame with data", "a stranger's key in VERIFY", "the recovery key in VERIFY", "the account as payer for another sender")
    for label, f, mutants in attacks:
        f(w.case(label), "refused" if label in refused else "reverted")
        for m in mutants:
            f(w.case(label + " [mutant]", m), "ok")
    c = w.case("a corrupt recovery proof")
    c.rotate(k2, "refused", corrupt=True)
    c = w.case("a sponsor sends the rotation [mutant]", "only itself can rotate")
    c.rotate(k2, "reverted")
    if w.geth:
        return w.out

    # Other schemes, ETH, deployment: not on go-ethereum
    c = w.case("to secp256k1 and back")
    c.rotate(w.secp)
    c.transfer(k1, "refused")
    c.transfer(w.secp, "ok")
    c.rotate(k3)  # slot 1 is filled again: 97,920 state gas
    c.transfer(w.secp, "refused")
    c.transfer(k3, "ok")
    c = w.case("to a contract verifier with a 64-byte key")
    long_key = ss.Signer("secp256k1", "pqaa-lean-long", w.p)
    long_key.verifier, long_key.key, long_key.limit = nz.ACCEPT_ALL, bytes(range(1, 65)), 10_000
    c.rotate(long_key)
    c.transfer(long_key, "ok")
    c = w.case("to an address without code: locked, then recovered")
    nobody = ss.Signer("secp256k1", "pqaa-lean-nobody", w.p)
    nobody.verifier = bytes.fromhex("9A9A0000000000000000000000000000000000DD")
    c.rotate(nobody)
    c.transfer(nobody, "refused")
    c.rotate(k2)
    c.transfer(k2, "ok")
    c = w.case("a deadline of 2^256 - 1")
    c.rotate(k2, deadline=2**256 - 1)
    c = w.case("plain ETH", balance=0)
    eth(c, "ok")
    c.pay(7, "ok", to=STIPEND, data=la.word(c.account), what="ETH from a contract, 2,300 gas")
    c.submit(b"", None, "ok", value=3, calldata=b"", what="ETH from a SENDER frame")
    c.pay(0, "reverted", data=b"\x01", what="unknown call")
    c.pay(0, "reverted", data=la.SELECTOR + la.args(k2.verifier, k2.key, FAR), what="rotate outside a frame transaction")
    c = w.case("plain ETH [mutant]", "ETH refused", balance=0)
    eth(c, "reverted")
    c = w.case("deployed, then used", balance=0, deployed=False)
    c.deploy(la.constructor(k1.verifier, k1.key, rec.verifier, rec.key), TOP_UP, "ok")
    c.transfer(k1, "ok")
    c.rotate(k2)
    c.transfer(k1, "refused")
    c.transfer(k2, "ok")
    good = la.constructor(k1.verifier, k1.key, rec.verifier, rec.key)
    for label, ctor in [("one key for both", la.constructor(rec.verifier, rec.key, rec.verifier, rec.key)),
                        ("no verifier", bytes(32) + good[32:]), ("recovery k = 65", good[:160] + la.word(65) + good[192:]),
                        ("zero recovery key", good[:192] + bytes(64)), ("one word short", good[:-32])]:
        w.case("deployment refused: " + label, balance=0, deployed=False).deploy(ctor, 0, "reverted")
    return w.out


def write_plan(d, w):
    d.mkdir(parents=True, exist_ok=True)
    out = cases(w)
    unused = set(MUTANTS) - {c["mutant"] for c in out}
    assert w.geth or not unused, unused
    for c in out:
        c["initial"] = [hex(x) for x in c["initial"]]
        for k in ("balance",):
            c[k] = hex(c[k])
    (d / "plan.json").write_text(json.dumps(dict(chain_id=w.p.chain_id, relay="0x" + ss.RELAY.hex(),
                                                 relay_code="0x" + ss.RELAY_CODE.hex(), cases=out), indent=1) + "\n")
    print(len(out), "cases,", sum(len(c["txs"]) for c in out), "transactions,", len({c["mutant"] for c in out} - {None}), "mutants")
    return out


def genesis(plan):
    """address -> (code, nonce, balance, storage)"""
    acc = {ss.RELAY: (ss.RELAY_CODE, 0, 0, {}), STIPEND: (STIPEND_CODE, 0, 0, {}), nz.ACCEPT_ALL: (b"\0", 0, 0, {}), nz.RECIPIENT: (b"", 0, 1, {})}
    for c in plan:
        if c["deployed"]:
            acc[bytes.fromhex(c["account"][2:])] = (bytes.fromhex(c["code"][2:]), c["nonce"], int(c["balance"], 16),
                                                   {i: int(v, 16) for i, v in enumerate(c["initial"]) if int(v, 16)})
        for s in c["sponsors"]:
            acc[bytes.fromhex(s[2:])] = (b"", 0, START, {})
    return acc


def prepare(a):
    d = a.run_dir.resolve()
    write_chainspec(d, a.spaceneth, write_plan(d, World()))


def write_chainspec(d, spaceneth, plan):
    chain = json.loads(spaceneth.read_text())
    chain["name"] = "PqaaLeanAccount"
    for eip in nz.EXTRA_TIMESTAMP_EIPS:
        chain["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    chain["accounts"].update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    for addr, (code, nonce, bal, st) in genesis(plan).items():
        e = {"balance": hex(bal)}
        if code:
            e.update(code="0x" + code.hex(), nonce=hex(nonce), storage={hex(i): "0x" + la.word(v).hex() for i, v in st.items()})
        chain["accounts"]["0x" + addr.hex()] = e
    (d / "chainspec.json").write_text(json.dumps(chain, indent=2) + "\n")
    print(f"docker run --rm -d --name pqaa-nm-lean -p 127.0.0.1:8547:8545 -v {d}:/pqaa {rules.IMAGE} --config spaceneth "
          "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool")


def judge(c, t, r, state):
    """Fill r['ok']: outcome, storage, the account's balance, gas and hash. state = (slots, balance, code) after it."""
    slots, balance, code = state
    paid = r.pop("fee", 0) if t["payer"] == "account" else 0
    c["_bal"] = c.get("_bal", int(c["balance"], 16)) + t["received"] - t["spent"] - (paid if r["got"] != "refused" else 0)
    bad = []
    if r["got"] != r["expect"]:
        bad.append("outcome")
    if slots != [int(x, 16) for x in t["slots"]]:
        bad.append("storage")
    if balance != c["_bal"]:
        bad.append(f"balance {balance} want {c['_bal']}")
    if t.get("check_code") and code != bytes.fromhex(c["code"][2:]):
        bad.append("code")
    if r["got"] != "refused" and "floor" in t:
        if r["tx_gas"] != max(t["intrinsic"] + sum(r["frame_gas"]), t["floor"]) + sum(r["frame_state_gas"]):
            bad.append("gas")
        if r.get("tx_hash", t["tx_hash"]) != t["tx_hash"]:
            bad.append("hash")
    if c["mutant"] is None and r["got"] == "ok" and t["what"] in ("rotate", "the same signature", "the first signature again") and r.get("rotated_log") is False:
        bad.append("log")
    r.pop("tx_hash", None)
    r.update(ok=not bad, bad=bad)


def outcome(status, frames):
    if frames is None:
        return "ok" if status else "reverted"
    if all(frames):
        return "ok"
    return "reverted" if all(frames[:-1]) else "wrong frame failed"


def check_log(t, topics, data):
    """The Rotated event holds the storage it describes."""
    s2 = int(t["slots"][2], 16)
    return (topics == [la.ROTATED, la.word(s2 % 2**64)] and data == la.word(s2 >> 64 & (1 << 160) - 1) + la.word(s2 >> 224)
            + la.word(int(t["slots"][0], 16)) + la.word(int(t["slots"][1], 16)))


def steps(plan):
    for i in range(max(len(c["txs"]) for c in plan)):
        yield i, [c for c in plan if len(c["txs"]) > i]


def report(d, name, meta, plan, rows):
    (d / f"{name}.json").write_text(json.dumps(dict(meta, transactions=rows), indent=1) + "\n")
    for r in rows:
        print("ok " if r["ok"] else "BAD", r["label"], r["step"], r["what"], "|", r["got"], r.get("tx_gas", ""), r.get("frame_gas") or "",
              r.get("frame_state_gas") or "", r.get("error") or "", r["bad"] or "")
    print(f"{name}: {sum(r['ok'] for r in rows)}/{len(rows)} as expected")
    return all(r["ok"] for r in rows)


def eels_block(pre, txs):
    import eels_claim_key as base
    tool = base.ExecutionSpecsTransitionTool()
    data = base.TransitionTool.TransitionToolData(
        alloc=pre, txs=txs, env=base.Environment(number=1, timestamp=EELS_TIME, gas_limit=2 * 10**9, base_fee_per_gas=7,
                                                 block_hashes={0: base.Hash(b"\x11" * 32)}).set_fork_requirements(base.Bogota),
        fork=base.Bogota, chain_id=pf.CHAIN_ID, reward=0, blob_schedule=base.Bogota.blob_schedule(), state_test=False)
    t8n = base.T8N(data, cache=tool.fork_cache, tracers=base.GroupTracer(), exception_mapper=tool.exception_mapper)
    out = t8n.run()
    return out.result, out.alloc.materialize()


def eels_tx(raw):
    """The test framework's object for signed bytes; it must encode to the same bytes."""
    from execution_testing import Address, Bytes, Frame, Transaction
    if raw[0] == 6:
        r = txid.RlpTx.decode(raw)
        frames = [Frame(mode=m, flags=f, target=Address(t) if t else None, gas_limit=ex, state_gas_limit=st, value=v, data=Bytes(d))
                  for m, f, t, (ex, st), v, d in r.frames]
        tx = Transaction(chain_id=r.chain_id, sender=Address(r.sender), nonce=r.nonce, frames=frames, max_fee=r.fees[0],
                         max_priority_fee_per_gas=r.fees[1])
    else:
        c, n, prio, fee, gas, to, value, data, _, v, rr, s = txid.rlp_decode(raw[1:])
        i = txid.as_int
        tx = Transaction(ty=2, chain_id=i(c), nonce=i(n), max_priority_fee_per_gas=i(prio), max_fee_per_gas=i(fee), gas_limit=i(gas),
                         to=Address(to) if to else None, value=i(value), data=Bytes(data), access_list=[], v=i(v), r=i(rr), s=i(s))
    assert bytes(tx.rlp()) == raw
    return tx


def run_eels(a):
    import eels_claim_key as base
    plan = json.loads((a.run_dir / "plan.json").read_text())["cases"]
    alloc = base.Alloc({base.Address(k): base.Account(code=c, nonce=n, balance=b, storage=s)
                        for k, (c, n, b, s) in genesis(plan).items()})
    rows = []
    for i, cs in steps(plan):
        res, alloc = eels_block(alloc, [eels_tx(bytes.fromhex(c["txs"][i]["raw"][2:])) for c in cs])
        rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
        receipts, prev = iter(res.receipts), 0
        for j, c in enumerate(cs):
            t = c["txs"][i]
            r = dict(label=c["label"], mutant=c["mutant"], step=i, what=t["what"], expect=t["expect"])
            if j in rejected:
                r.update(got="refused", error=rejected[j])
            else:
                rc = next(receipts)
                fr = rc.frame_receipts
                r.update(got=outcome(int(rc.status or 0), [int(f.status) for f in fr] if fr else None), tx_gas=int(rc.cumulative_gas_used) - prev)
                prev = int(rc.cumulative_gas_used)
                if fr:
                    r.update(frame_gas=[int(f.gas_used) for f in fr], frame_state_gas=[int(f.state_gas_used) for f in fr])
                    logs = [x for x in (fr[-1].logs or []) if bytes(x.address).hex() == c["account"][2:] and bytes(x.topics[0]) == la.ROTATED]
                    r["rotated_log"] = len(logs) == 1 and check_log(t, [bytes(x) for x in logs[0].topics], bytes(logs[0].data))
                prio = 10**9 if t["raw"][2:4] == "02" else nz.PRIO
                r["fee"] = r["tx_gas"] * (7 + prio)
            acct = alloc.root.get(base.Address(bytes.fromhex(c["account"][2:])))
            st = {int(k): int(v) for k, v in acct.storage.root.items()} if acct else {}
            judge(c, t, r, ([st.get(x, 0) for x in range(3)], int(acct.balance) if acct else 0, bytes(acct.code) if acct else b""))
            rows.append(r)
    ok = report(a.run_dir, "eels", dict(client="EELS #4209 @ 23830a199 + frame/eels-patches/", timestamp=EELS_TIME), plan, rows)
    ok &= deadline_boundary()
    sys.exit(not ok)


def deadline_boundary():
    """EELS only, where the block's time is set: the deadline itself is in time, one second later is not."""
    import eels_claim_key as base
    w = World()
    for label, deadline, expect in (("deadline = block time", EELS_TIME, "ok"), ("deadline = block time - 1", EELS_TIME - 1, "reverted")):
        w.case(label).rotate(w.k2, expect, deadline=deadline)
    for c in w.out:
        c.update(initial=[hex(x) for x in c["initial"]], balance=hex(c["balance"]))
    alloc = base.Alloc({base.Address(k): base.Account(code=c, nonce=n, balance=b, storage=s) for k, (c, n, b, s) in genesis(w.out).items()})
    res, post = eels_block(alloc, [eels_tx(bytes.fromhex(c["txs"][0]["raw"][2:])) for c in w.out])
    good = True
    for c, rc in zip(w.out, res.receipts, strict=True):
        st = {int(k): int(v) for k, v in post.root[base.Address(bytes.fromhex(c["account"][2:]))].storage.root.items()}
        got = outcome(None, [int(f.status) for f in rc.frame_receipts])
        ok = got == c["txs"][0]["expect"] and [hex(st.get(x, 0)) for x in range(3)] == c["txs"][0]["slots"]
        good &= ok
        print("ok " if ok else "BAD", c["label"], "|", got)
    return good


def run_nethermind(a):
    def call(method, *p):
        return nz.rpc(a.rpc, method, list(p))
    client = call("web3_clientVersion")["result"]
    assert int(call("eth_chainId")["result"], 16) == pf.CHAIN_ID
    plan = json.loads((a.run_dir / "plan.json").read_text())["cases"]
    rows = []
    for i, cs in steps(plan):
        sent = [(c, call("eth_sendRawTransaction", c["txs"][i]["raw"])) for c in cs]
        for c, resp in sent:
            t = c["txs"][i]
            r = dict(label=c["label"], mutant=c["mutant"], step=i, what=t["what"], expect=t.get("nethermind", t["expect"]))
            rec = None if "error" in resp else nz.wait_receipt(a.rpc, resp["result"])
            if rec is None:
                r.update(got="refused" if "error" in resp else "not included", error=resp.get("error", {}).get("message"))
            else:
                fr = rec.get("frameReceipts")
                r.update(got=outcome(int(rec["status"], 16), [int(f["status"], 16) for f in fr] if fr else None), tx_gas=int(rec["gasUsed"], 16),
                         tx_hash=resp["result"])
                if fr:
                    r.update(frame_gas=[int(f["executionGasUsed"], 16) for f in fr], frame_state_gas=[int(f["stateGasUsed"], 16) for f in fr])
                logs = [x for x in rec["logs"] if x["address"].lower() == c["account"] and x["topics"][0] == "0x" + la.ROTATED.hex()]
                if fr:
                    r["rotated_log"] = len(logs) == 1 and check_log(t, [bytes.fromhex(x[2:]) for x in logs[0]["topics"]], bytes.fromhex(logs[0]["data"][2:]))
                r["fee"] = r["tx_gas"] * int(rec["effectiveGasPrice"], 16)
            acct = c["account"]
            judge(c, t, r, ([int(call("eth_getStorageAt", acct, hex(x), "latest")["result"], 16) for x in range(3)],
                            int(call("eth_getBalance", acct, "latest")["result"], 16),
                            bytes.fromhex(call("eth_getCode", acct, "latest")["result"][2:])))
            rows.append(r)
    ok = report(a.run_dir, "nethermind", dict(client=client, image=rules.IMAGE), plan, rows)
    if (a.run_dir / "eels.json").exists():
        e = json.loads((a.run_dir / "eels.json").read_text())["transactions"]
        keys = ("got", "tx_gas", "frame_gas", "frame_state_gas")
        diff = [(x["label"], x["step"], [(k, y.get(k), x.get(k)) for k in keys if x.get(k) != y.get(k)]) for x, y in zip(rows, e, strict=True)
                if x["expect"] == y["expect"] and any(x.get(k) != y.get(k) for k in keys)]
        for x, y in zip(rows, e, strict=True):
            if x["expect"] != y["expect"]:
                print(f"not compared, refused by the pool only: {x['label']}")
        print(f"same outcome and gas as EELS: {sum(x['expect'] == y['expect'] for x, y in zip(rows, e)) - len(diff)}/{sum(x['expect'] == y['expect'] for x, y in zip(rows, e))}", *diff[:20], sep="\n")
        ok &= not diff
    sys.exit(not ok)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n, g, e, r = (sub.add_parser(x) for x in ("prepare", "prepare-geth", "eels", "nethermind"))
    n.add_argument("--spaceneth", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    for x in (n, g, e, r):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    if a.cmd == "prepare-geth":
        write_plan(a.run_dir.resolve(), World(geth=True))
    else:
        {"prepare": prepare, "eels": run_eels, "nethermind": run_nethermind}[a.cmd](a)
