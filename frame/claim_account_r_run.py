#!/usr/bin/env python3
"""PqaaClaimAccountR on EELS, Nethermind and go-ethereum #36447 (docs/sponsor-sent-rotation-lms-alternative.md §7,
steps 3 and 4).

One table of cases (cases()) gives signed transactions and the storage and balance expected after each. EELS and
Nethermind run the same bytes. Every check in the account also has a mutant: the same account with that check removed,
on which the same attack must succeed. The operational key is LMS H5/W4 at LmsClaimVerifierD, each proof frame's limit
exactly what its signature needs (from the EELS rows of nethermind_proof_floor.EELS); the recovery key is leanSPHINCS
as the rules pin it (sponsor_sender.Signer).

    prepare --spaceneth SPACENETH --run-dir DIR    # DIR/plan.json and DIR/chainspec.json; needs solc 0.8.30
    eels --run-dir DIR                             # DIR/eels.json
    docker run ... (printed by prepare);  nethermind --run-dir DIR    # DIR/nethermind.json
    PQAA_RULES=1d62dd5e: prepare ...;  check-reference --run-dir DIR  # no client runs it: DIR/reference.json
    wide-eels --run-dir DIR                        # c1f411a6 rules: 40-byte recovery keys at ACCEPT_ALL, on EELS
    prepare-geth --run-dir DIR;  then geth/pqaa_claim_account_r_test.go, see its header

go-ethereum #36447 still has the older claim, key (32) || msg (32): there the account is PqaaClaimAccountRGeth, the LMS
verifier LmsClaimVerifierDGeth (the claim key is the hash of design D's 64-byte key, which travels in the proof) and the
recovery key the hash of the leanSPHINCS public key. Each transaction also says whether that pool should admit it.

Needs the patched EELS virtualenv of frame/rules.py. Outcomes: ok (every frame succeeds), reverted (included, the last
frame or the call fails, nothing changes), refused (the transaction is invalid).
"""
import argparse
import csv
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import any_msg  # noqa: E402
import build as yul  # noqa: E402
import claim_account_r as ca  # noqa: E402
import lean_account_run as lr  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import rules  # noqa: E402
import sponsor_sender as ss  # noqa: E402
import txid  # noqa: E402

LMS_V = nz.VERIFIER["D"]
START, FAR, TOP_UP = lr.START, lr.FAR, lr.TOP_UP
VERIFY_LIMIT, SPONSOR_VERIFY, ROTATE_EXEC, ROTATE_STATE = 10_000, 3_000, 80_000, 2 * 97_920  # rotate uses about 56,300
ACCOUNT_NONCE = 1
LT, OT, H, W = 5, 3, "5", "4"  # LMS H5 (lms type 5), W4 (ots type 3): 32 leaves, 8 windows of K = 4

BODY = (ROOT / "yul" / "claim_account_r.yul").read_text()
WRAPPER = (ROOT / "yul" / "PqaaClaimAccountR.yul").read_text()
CLAIM_REC = "if iszero(hasclaim(recVerifier, 0x100, add(add(2, recK), m))) { revert(0, 0) }"
CLAIM_OP = "if iszero(hasclaim(lms_verifier(), 0x100, 98)) { revert(0, 0) }"
RETIRED_CHECK = "if sload(keccak256(0x00, 0x40)) { revert(0, 0) }"
# name: [(text in claim_account_r.yul, replacement)]
MUTANTS = {
    "only itself can rotate": [("if callvalue() { revert(0, 0) }", "if iszero(eq(caller(), address())) { revert(0, 0) }")],
    "no tag": [("mstore(0x200, 0x130ed2f31fa510ee01396a759fd62f4a051d1e19323cb34b900fe142c88d770d)", "mstore(0x200, 0)")],
    "no chainid in the digest": [("mstore(0x220, chainid())", "mstore(0x220, 0)")],
    "no account in the digest": [("mstore(0x240, address())", "mstore(0x240, 0)")],
    "no slot 0 in the digest": [("mstore(0x260, old)", "mstore(0x260, 0)")],
    "no key in the digest": [("mstore(0x280, key)", "mstore(0x280, 0)")],
    "no root in the digest": [("mstore(0x2a0, root)", "mstore(0x2a0, 0)")],
    "no n0 in the digest": [("mstore(0x2c0, n0)", "mstore(0x2c0, 0)")],
    "no deadline in the digest": [("mstore(0x2e0, deadline)", "mstore(0x2e0, 0)")],
    "no deadline check": [("if gt(timestamp(), deadline) { revert(0, 0) }", "")],
    "no lmsType check": [("if or(lt(lmsType, 5), gt(lmsType, 9)) { revert(0, 0) }", "")],
    "no otsType check": [("if or(lt(otsType, 1), gt(otsType, 4)) { revert(0, 0) }", "")],
    "no low bytes check": [("if and(key, 0xffffffffffffffff) { revert(0, 0) }", "")],
    "no zero root check": [("if iszero(root) { revert(0, 0) }", "")],
    "no current tree check": [("if eq(id, oldId) { revert(0, 0) }", "")],
    "no retired tree check": [(RETIRED_CHECK, "")],
    "retired tree not recorded": [("sstore(keccak256(0x00, 0x40), 1) // the old tree is retired", "")],
    "no n0 range check": [("if shr(64, n0) { revert(0, 0) }", "")],
    "no claim test in rotate": [(CLAIM_REC, "pop(hasclaim(recVerifier, 0x100, add(add(2, recK), m)))")],
    "no claim test in VERIFY": [(CLAIM_OP, "pop(hasclaim(lms_verifier(), 0x100, 98))")],
    "no n0 in the window": [("mstore(0x13a, shl(192, sub(n, n0)))", "mstore(0x13a, shl(192, n))")],
    "no sender check": [("if iszero(eq(txparam(0x02), address())) { revert(0, 0) }", "")],
    "no empty data check": [("if calldatasize() { revert(0, 0) }", ""),
                            ("approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope",
                             "approve(0, 0, frameparam(frame, 0x06)) stop()")],
    "no value check": [("if callvalue() { revert(0, 0) }", "")],
    "no length check": [("if iszero(eq(calldatasize(), 132)) { revert(0, 0) }", "")],
    "no selector check": [("if iszero(eq(shr(224, calldataload(0)), 0x62c4ca09)) { revert(0, 0) }", "")],
    "ETH refused": [("if iszero(calldatasize()) { stop() }", "")],
    # wide-eels only, a control: with this the rotation by a 40-byte key must fail
    "32-byte msg for a 40-byte key": [("let m := add(32, mul(8, eq(recK, 40)))", "let m := 32")],
}
WIDE_ONLY = {"32-byte msg for a 40-byte key"}


def runtime(mutant=None, geth=False, any_length=False):
    patches = any_msg.CLAIM_R if any_length else []
    body = any_msg.apply(BODY, patches)
    for a, b in MUTANTS[mutant] if mutant else []:
        for x, y in patches:
            a = a.replace(x, y)
        assert body.count(a) == 1, (mutant, a, body.count(a))
        body = body.replace(a, b)
    src = ((ROOT / "yul" / "PqaaClaimAccountRGeth.yul").read_text() if geth else
           'object "R" { code {' + WRAPPER.split('object "runtime" {\n        code {')[1].rsplit("}", 1)[0])
    return bytes.fromhex(yul.compile_yul(str(yul.DEFAULT_SOLC), src.replace("//@include claim_account_r.yul", body)))


def geth_verifier(nohash=False):
    src = yul.expand(ROOT / "yul" / "LmsClaimVerifierDGeth.yul")
    if nohash:
        assert src.count(NOHASH_CHECK) == 1
        src = src.replace(NOHASH_CHECK, "")
    return bytes.fromhex(yul.compile_yul(str(yul.DEFAULT_SOLC), src))


def lms_fixed():
    rows = [r for r in csv.DictReader(open(pf.EELS)) if r["design"] == "D" and r["m"] == "32" and (r["h"], r["w"]) == (H, W)]
    return max(int(r["proof_limit_needed"]) - pf.PER_HASH * int(r["chain_hashes"]) for r in rows)


FIXED = None
# go-ethereum only, a control: LmsClaimVerifierDGeth without its check that the claim key is the hash of the proof's key
LMS_V_NOHASH = (0x9B9B << 144 | 0xD0).to_bytes(20, "big")
NOHASH_CHECK = "if iszero(eq(keccak256(0x80, 64), calldataload(0))) { revert(0, 0) }"
GETH_LMS_EXTRA = 5_000  # go-ethereum charges a contract verifier's cold access to its frame, and LmsClaimVerifierDGeth hashes


class Lms:
    """An operational LMS tree: k0 and T1 as the account stores them."""

    def __init__(self, tag, geth=False):
        self.lms, self.geth = nz.make_key(LT, OT, tag), geth
        self.key, self.root = nz.k0_of(self.lms), self.lms.root

    def at(self, window, q=None):
        return LmsProof(self, window, q)


class LmsProof:
    """A design D proof for one window, with the exact limit its signature needs."""

    def __init__(self, tree, window, q):
        global FIXED
        FIXED = FIXED or lms_fixed()
        self.tree, self.q = tree, nz.K * window if q is None else q
        self.verifier, self.dkey, self.msg_len = LMS_V, ca.claim_key(tree.key, tree.root, window), 32
        self.key = txid.keccak(self.dkey) if tree.geth else self.dkey
        self.size, self.limit = tree.lms.signature_length() + 64 * tree.geth, FIXED

    def need(self, h):
        return (FIXED + pf.PER_HASH * self.tree.lms.chain_hashes(self.q, h, self.tree.lms.randomiser(self.q))
                + GETH_LMS_EXTRA * self.tree.geth)

    def claim_msg(self, m):
        return m

    def message(self, m, h, wide):
        return h if m == bytes(32) else m

    def sign(self, h):
        return (self.dkey if self.tree.geth else b"") + self.tree.lms.sign(self.q, h, self.tree.lms.randomiser(self.q))


def accept_all(tag, k=40):
    """A recovery key of k bytes at ACCEPT_ALL, its claim msg 40 bytes for k = 40: for 27c690a's shape on c1f411a6 EELS."""
    s = ss.Signer("secp256k1", tag, ss.Profile("nethermind", pf.CHAIN_ID))
    s.verifier, s.limit, s.msg_len, s.size = nz.ACCEPT_ALL, 10_000, 40 if k == 40 else 32, 65
    s.key = (txid.keccak(tag.encode()) * 2)[:k]
    s._sign = lambda h: txid.keccak(h) * 2 + b"\x01"
    return s


class World:
    def __init__(self, wide_eels=False, geth=False, any_length=False, make=None):
        self.any_length = any_length  # any_msg.py: a recovery claim msg of either length (EIPs #13074)
        self.p = ss.Profile("geth", 1337) if geth else ss.Profile("nethermind", pf.CHAIN_ID)
        self.out, self.codes, self.wide_eels, self.geth = [], {}, wide_eels, geth
        self.k1, self.k2, self.k3, self.stranger_op = (Lms(f"pqaa-claim-r-{t}", geth) for t in ("op-1", "op-2", "op-3", "stranger"))
        make = make or (accept_all if wide_eels else lambda t: ss.Signer("leanSPHINCS", t, self.p))
        self.rec, self.stranger = make("pqaa-claim-r-recovery"), make("pqaa-claim-r-stranger")

    def code(self, mutant):
        if mutant not in self.codes:
            self.codes[mutant] = runtime(mutant, self.geth, self.any_length)
        return self.codes[mutant]

    def case(self, label, mutant=None, op=None, balance=START, deployed=True, lms_v=LMS_V):
        return Case(self, label, mutant, op or self.k1, balance, deployed, lms_v)


class Case:
    def __init__(self, w, label, mutant, op, balance, deployed, lms_v=LMS_V):
        self.w, self.i, self.txs, self.nonce, self.op, self.lms_v = w, len(w.out), [], ACCOUNT_NONCE, op, lms_v
        self.account = (0x9FF0 << 144 | self.i + 1).to_bytes(20, "big")
        self.sponsors = [ss.Signer("secp256k1", f"pqaa-claim-r-sponsor-{self.i}-{j}", w.p) for j in range(2)]
        self.sponsor_nonce = [0, 0]
        self.slots = ca.slots(op.key, op.root, 0) if deployed else [0, 0, 0]
        self.rec = dict(label=label, mutant=mutant, deployed=deployed, account="0x" + self.account.hex(),
                        code="0x" + (w.code(mutant) + ca.tail(lms_v, w.rec.verifier, w.rec.key)).hex(), nonce=ACCOUNT_NONCE,
                        balance=balance, initial=list(self.slots), txs=self.txs,
                        sponsors=["0x" + s.address.hex() for s in self.sponsors])
        w.out.append(self.rec)

    def _add(self, what, raw, expect, received=0, spent=0, payer="sponsor", lms=False, **kw):
        if self.w.geth:  # #12991: the public pool admits protocol proofs only, so no LMS proof
            kw["pool"] = "refused" if lms or expect == "refused" else "admitted"
        self.txs.append(dict(what=what, raw="0x" + raw.hex(), expect=expect, slots=[hex(x) for x in self.slots],
                             received=received, spent=spent, payer=payer, **kw))

    def _finish(self, sender, nonce, proofs, rest):
        """proofs: [(signer, msg)]; a zero msg is signed over the transaction. LMS limits are raised until each covers
        its signature. Returns the signed transaction."""
        p = self.w.p
        limits = [s.limit for s, _ in proofs]

        def tx(ps):
            heads = [[txid.PROOF, 0, s.verifier, [lim, 0], 0, p.claim(s.key, s.claim_msg(m))] for (s, m), lim in zip(proofs, limits)]
            return p.tx(nonce, sender, [f[:5] + [f[5] + x] for f, x in zip(heads, ps)] + rest)
        while True:
            blank = tx([bytes(s.size) for s, _ in proofs])
            h, wide = p.sig_hash(blank), None if p.geth else rules.sig_hash_40(blank)
            need = [s.need(h) if isinstance(s, LmsProof) else lim for (s, _), lim in zip(proofs, limits)]
            if all(n <= lim for n, lim in zip(need, limits)):
                return tx([s.sign(s.message(s.claim_msg(m), h, wide)) for s, m in proofs])
            limits = [max(n, lim) for n, lim in zip(need, limits)]

    def _cost(self, t):
        lms = dict(lms=any(f[0] == txid.PROOF and f[2] in (LMS_V, LMS_V_NOHASH) for f in t.frames))
        if self.w.geth:
            return lms
        return dict(lms,
                    **{k: v for k, v in pf.pricing(t).items() if k in ("intrinsic", "floor")}, tx_hash="0x" + rules.tx_hash(t).hex(),
                    declared_prefix=sum(f[3][0] for f in t.frames if f[0] in (txid.PROOF, txid.VERIFY)))

    def window(self):
        return self.nonce - self.slots[2]

    def transfer(self, tree, expect, window=None, nonce=None, data=b"", what="transfer", proof=None):
        """The account sends 1 wei, its operational path proved by `tree` at `window` (default n - n0), or by `proof`."""
        n = self.nonce if nonce is None else nonce
        w = n - self.slots[2] if window is None else window
        t = self._finish(self.account, n, [(proof or tree.at(max(w, 0)), bytes(32))], [
            [txid.VERIFY, 3, b"", [VERIFY_LIMIT, 0], 0, data],
            [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])
        self._add(what, t.encode(), expect, spent=1 if expect == "ok" else 0, payer="account", **self._cost(t))
        self.nonce += expect == "ok"

    def sign(self, a, signer=None, slot0=None, chain=None, account=None, tag=ca.TAG, over=None):
        """A recovery proof: (signer, Drot). `over` signs other arguments than those submitted."""
        s0 = self.slots[0] if slot0 is None else slot0
        return signer or self.w.rec, ca.drot(chain if chain is not None else self.w.p.chain_id, account or self.account,
                                             s0, over or a, tag)

    def submit(self, a, proof, expect, new=None, j=0, relay=False, value=0, calldata=None, corrupt=False, own=None,
               what="rotate"):
        """rotate(a) sent and paid by sponsor j, or by the account itself with operational tree `own`."""
        call = ca.SELECTOR + a if calldata is None else calldata
        target = ss.RELAY if relay else self.account
        rest = [[txid.VERIFY, 3, b"", [VERIFY_LIMIT if own else SPONSOR_VERIFY, 0], 0, b""],
                [txid.SENDER, 0, target, [ROTATE_EXEC, ROTATE_STATE], value, (self.account + call) if relay else call]]
        if own:
            sender, nonce, payer = self.account, self.nonce, (own.at(self.window()), bytes(32))
        else:
            sender, nonce, payer = self.sponsors[j].address, self.sponsor_nonce[j], (self.sponsors[j], bytes(32))
        t = self._finish(sender, nonce, ([proof] if proof else []) + [payer], rest)
        if corrupt:
            d = t.frames[0][5]
            t.frames[0][5] = d[:-9] + bytes([d[-9] ^ 1]) + d[-8:]
        if expect == "ok" and new:
            self.slots = ca.slots(*new)
        self._add(what, t.encode(), expect, received=value if expect == "ok" else 0, payer="account" if own else "sponsor",
                  sponsor=j, **self._cost(t))
        if expect != "refused":
            self.nonce += bool(own)
            self.sponsor_nonce[j] += not own

    def rotate(self, to, expect="ok", n0=None, deadline=FAR, sign=None, **kw):
        """The owner's signer sets n0 to the account's nonce, as the design requires (§4)."""
        n0 = self.nonce if n0 is None else n0
        a = ca.args(to.key, to.root, n0, deadline)
        self.submit(a, self.sign(a, **(sign or {})), expect, new=(to.key, to.root, n0), **kw)

    def pay(self, value, expect, to=None, data=b"", j=0, what="ETH from an EOA", gas=200_000):
        from execution_testing import EOA, Transaction
        import nethermind_recovery_floor as rf
        key = rf.Secp(f"pqaa-claim-r-sponsor-{self.i}-{j}").d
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
                        data=bytes.fromhex((ROOT / "out" / f"PqaaClaimAccountR{'AnyMsg' * self.w.any_length}.hex").read_text().strip()) + ctor,
                        max_fee_per_gas=10**11, max_priority_fee_per_gas=10**9,
                        sender=EOA(key=rf.Secp(f"pqaa-claim-r-sponsor-{self.i}-0").d))
        if expect == "ok":
            self.slots = ca.slots(self.op.key, self.op.root, 0)
        self.nonce = 1
        self._add("deploy", bytes(t.rlp()), expect, received=value if expect == "ok" else 0, sponsor=0, check_code=expect == "ok")
        self.sponsor_nonce[0] += 1


def bad(key, lms_type=None, ots_type=None, low=None, ident=None):
    """k0 with one field changed."""
    k = bytearray(key)
    if lms_type is not None:
        k[0:4] = lms_type.to_bytes(4, "big")
    if ots_type is not None:
        k[4:8] = ots_type.to_bytes(4, "big")
    if ident is not None:
        k[8:24] = ident
    if low is not None:
        k[31] = low
    return bytes(k)


class Fake:
    """New-key arguments that need no tree: the account must refuse them before any transaction uses them."""

    def __init__(self, key, root):
        self.key, self.root = key, root


def cases(w):
    k1, k2, k3, rec = w.k1, w.k2, w.k3, w.rec

    # Behaviour
    c = w.case("transfer")
    c.transfer(k1, "ok")
    c.transfer(k1, "ok", what="transfer, next window")
    c = w.case("rotation sent by a sponsor, then the new key from window 0")
    c.rotate(k2)
    c.transfer(k1, "refused", what="transfer, old key")
    c.transfer(k2, "ok")
    c = w.case("theft: the thief takes nonces after the rotation is signed")
    a = ca.args(k2.key, k2.root, c.nonce, FAR)
    signed, n0 = c.sign(a), c.nonce
    for _ in range(3):
        c.transfer(k1, "ok", what="thief's transfer")
    c.submit(a, signed, "ok", new=(k2.key, k2.root, n0))
    c.transfer(k1, "refused", what="thief's transfer")
    c.transfer(k2, "ok", what="transfer, new key at window 3")
    c = w.case("drained account: rotation by a sponsor", balance=0)
    c.rotate(k2)
    if not (w.wide_eels or w.geth):
        c.pay(TOP_UP, "ok")
        c.transfer(k2, "ok")
    c = w.case("rotation through another contract")
    c.rotate(k2, relay=True)
    c = w.case("rotation sent by the account itself")
    c.rotate(k2, own=k1)
    c.transfer(k2, "ok", what="transfer, new key at window 1")
    c = w.case("n0 one too high: locked, then a second recovery with a lower n0")
    c.rotate(k2, n0=c.nonce + 1)
    c.transfer(k2, "refused", window=0, what="transfer, nonce below n0")
    c.rotate(k3)
    c.transfer(k3, "ok")
    c = w.case("three trees in turn")
    c.rotate(k2)
    c.transfer(k2, "ok")
    c.rotate(k3)
    c.transfer(k2, "refused", what="transfer, retired key")
    c.transfer(k3, "ok")

    # Attacks: (label, function of (case, expected outcome), mutants on which it must succeed)
    def second_signature(c, ok):
        mut = c.rec["mutant"] == "no slot 0 in the digest"
        opt = dict(slot0=0) if mut else {}
        a2 = ca.args(k2.key, k2.root, c.nonce, FAR)
        a3 = ca.args(k3.key, k3.root, c.nonce, FAR)
        p2, p3 = c.sign(a2, **opt), c.sign(a3, **opt)  # both signed while k1 is current
        c.submit(a2, p2, "ok", new=(k2.key, k2.root, c.nonce))
        c.submit(a3, p3, ok, new=(k3.key, k3.root, c.nonce), j=1, what="the second signature")

    def replay(c, ok):
        a = ca.args(k2.key, k2.root, c.nonce, FAR)
        p = c.sign(a)
        c.submit(a, p, "ok", new=(k2.key, k2.root, c.nonce))
        c.submit(a, p, ok, j=1, what="the same signature")

    def swapped(field, value, drop):
        """The sponsor changes one argument. On the mutant the owner signs the digest that leaves the field out."""
        def f(c, ok):
            words = [ca.args(k2.key, k2.root, c.nonce, FAR)[i:i + 32] for i in range(0, 128, 32)]
            signed_words, sent = list(words), list(words)
            sent[field] = value(words[field])
            if c.rec["mutant"] == drop:
                signed_words[field] = bytes(32)
            a = b"".join(sent)
            c.submit(a, c.sign(a, over=b"".join(signed_words)), ok,
                     new=(sent[0], sent[1], int.from_bytes(sent[2], "big")))
        return f

    def flip(x, i=31):
        return x[:i] + bytes([x[i] ^ 1]) + x[i + 1:]

    def new_key(key, root=None, n0=None):
        """Arguments the recovery key did sign, but that the account must not install."""
        def f(c, ok):
            to = Fake(key(c), k2.root if root is None else root)
            c.rotate(to, ok, n0=n0)
        return f

    def retired(c, ok):
        c.rotate(k2)
        c.rotate(k1, ok, what="back to the retired tree")

    def window_n(c, ok):
        c.rotate(k2)
        c.transfer(k2, ok, window=c.nonce, what="transfer, window n instead of n - n0")

    def no_proof(c, ok):
        a = ca.args(k2.key, k2.root, c.nonce, FAR)
        c.submit(a, None, ok, new=(k2.key, k2.root, c.nonce))

    def raw_call(change):
        def f(c, ok):
            a = ca.args(k2.key, k2.root, c.nonce, FAR)
            c.submit(a, c.sign(a), ok, new=(k2.key, k2.root, c.nonce), calldata=change(ca.SELECTOR + a))
        return f

    def as_payer(c, ok):
        """The account's key proves, but the sender is an EOA and the account would pay."""
        s = c.sponsors[0]
        t = c._finish(s.address, 0, [(k1.at(0), bytes(32)), (s, bytes(32))], [
            [txid.VERIFY, 2, b"", [VERIFY_LIMIT, 0], 0, b""], [txid.VERIFY, 1, c.account, [VERIFY_LIMIT + 4_000, 0], 0, b""],
            [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])
        c._add("payer for another sender", t.encode(), ok, payer="account", sponsor=0, nethermind="refused", **c._cost(t))

    I2 = bytes(range(100, 116))
    attacks = [
        ("a second signature over the same tree, after the first landed", second_signature, ["no slot 0 in the digest"]),
        ("the same signature twice", replay, []),
        ("the sponsor changes the key", swapped(0, lambda v: bad(v, ident=I2), "no key in the digest"), ["no key in the digest"]),
        ("the sponsor changes the root", swapped(1, flip, "no root in the digest"), ["no root in the digest"]),
        ("the sponsor raises n0", swapped(2, lambda v: ca.word(int.from_bytes(v, "big") + 5), "no n0 in the digest"), ["no n0 in the digest"]),
        ("the sponsor changes the deadline", swapped(3, lambda v: ca.word(FAR + 1), "no deadline in the digest"), ["no deadline in the digest"]),
        ("signed for another chain", lambda c, ok: c.rotate(k2, ok, sign=dict(chain=0 if ok == "ok" else 1)), ["no chainid in the digest"]),
        ("signed for another account", lambda c, ok: c.rotate(k2, ok, sign=dict(account=bytes(20) if ok == "ok" else ss.RELAY)), ["no account in the digest"]),
        ("signed under another tag", lambda c, ok: c.rotate(k2, ok, sign=dict(tag=bytes(32))), ["no tag"]),
        ("expired", lambda c, ok: c.rotate(k2, ok, deadline=1), ["no deadline check"]),
        ("signed by a stranger", lambda c, ok: c.rotate(k2, ok, sign=dict(signer=w.stranger)), ["no claim test in rotate"]),
        ("no recovery proof", no_proof, ["no claim test in rotate"]),
        ("new key: lmsType 4", new_key(lambda c: bad(k2.key, lms_type=4)), ["no lmsType check"]),
        ("new key: lmsType 10", new_key(lambda c: bad(k2.key, lms_type=10)), ["no lmsType check"]),
        ("new key: otsType 0", new_key(lambda c: bad(k2.key, ots_type=0)), ["no otsType check"]),
        ("new key: otsType 5", new_key(lambda c: bad(k2.key, ots_type=5)), ["no otsType check"]),
        ("new key: a low byte set", new_key(lambda c: bad(k2.key, low=1)), ["no low bytes check"]),
        ("new key: zero root", new_key(lambda c: k2.key, root=bytes(32)), ["no zero root check"]),
        ("new key: the current tree, another root", new_key(lambda c: k1.key, root=k2.root), ["no current tree check"]),
        ("new key: a retired tree", retired, ["no retired tree check", "retired tree not recorded"]),
        ("n0 = 2^64", new_key(lambda c: k2.key, n0=2**64), ["no n0 range check"]),
        ("calldata one byte short", raw_call(lambda x: x[:-1]), []),
        ("calldata one byte long", raw_call(lambda x: x + b"\0"), ["no length check"]),
        ("another selector", raw_call(lambda x: b"\x62\xc4\xca\x0a" + x[4:]), ["no selector check"]),
        ("rotate with value", lambda c, ok: c.rotate(k2, ok, value=1), ["no value check"]),
        ("VERIFY frame with data", lambda c, ok: c.transfer(k1, ok, data=b"\x01"), ["no empty data check"]),
        ("a stranger's tree in VERIFY", lambda c, ok: c.transfer(w.stranger_op, ok), ["no claim test in VERIFY"]),
        ("a proof for the window n, not n - n0", window_n, ["no n0 in the window"]),
        ("the account as payer for another sender", as_payer, ["no sender check"]),
    ]
    refused = ("VERIFY frame with data", "a stranger's tree in VERIFY", "a proof for the window n, not n - n0",
               "the account as payer for another sender")
    if w.wide_eels:  # the recovery key's claim, not signatures: ACCEPT_ALL holds every claim
        keep = ("a second signature over the same tree, after the first landed", "the sponsor changes the key",
                "the sponsor changes the root", "the sponsor raises n0", "the sponsor changes the deadline",
                "signed for another account", "signed by a stranger", "no recovery proof")
        attacks = [x for x in attacks if x[0] in keep]
    for label, f, mutants in attacks:
        f(w.case(label), "refused" if label in refused else "reverted")
        for m in mutants:
            f(w.case(label + " [mutant]", m), "ok")
    if w.wide_eels:
        c = w.case("control: a 32-byte msg for a 40-byte recovery key", "32-byte msg for a 40-byte key")
        c.rotate(k2, "reverted")
        return w.out
    c = w.case("a corrupt recovery proof")
    c.rotate(k2, "refused", corrupt=True)
    c = w.case("a sponsor sends the rotation [mutant]", "only itself can rotate")
    c.rotate(k2, "reverted")
    if w.geth:  # ETH and deployment are ordinary transactions, tested on EELS and Nethermind
        geth_verifier_cases(w)
        return w.out

    # ETH and deployment
    c = w.case("plain ETH", balance=0)
    c.pay(5, "ok")
    c.pay(7, "ok", to=lr.STIPEND, data=ca.word(c.account), what="ETH from a contract, 2,300 gas")
    c.submit(b"", None, "ok", value=3, calldata=b"", what="ETH from a SENDER frame")
    c.pay(0, "reverted", data=b"\x01", what="unknown call")
    c.pay(0, "reverted", data=ca.SELECTOR + ca.args(k2.key, k2.root, 1, FAR), what="rotate outside a frame transaction")
    c = w.case("plain ETH [mutant]", "ETH refused", balance=0)
    c.pay(5, "reverted")
    c = w.case("deployed, then used", balance=0, deployed=False)
    good = ca.constructor(LMS_V, k1.key, k1.root, rec.verifier, rec.key)
    c.deploy(good, TOP_UP, "ok")
    c.transfer(k1, "ok")
    c.rotate(k2)
    c.transfer(k1, "refused", what="transfer, old key")
    c.transfer(k2, "ok")
    for label, ctor in [("no LMS verifier", bytes(32) + good[32:]), ("lmsType 4", good[:32] + bad(k1.key, lms_type=4) + good[64:]),
                        ("zero root", good[:64] + bytes(32) + good[96:]), ("no recovery verifier", good[:96] + bytes(32) + good[128:]),
                        ("recovery k = 65", good[:128] + ca.word(65) + good[160:]), ("zero recovery key", good[:160] + bytes(64)),
                        ("one word short", good[:-32])]:
        w.case("deployment refused: " + label, balance=0, deployed=False).deploy(ctor, 0, "reverted")
    return w.out


class Borrowed(LmsProof):
    """A claim for `tree` at `window`, its proof another tree's key and valid signature (for LmsClaimVerifierDGeth)."""

    def __init__(self, tree, other, window, verifier):
        super().__init__(tree, window, None)
        self.other, self.verifier = other.at(window), verifier

    def need(self, h):
        return self.other.need(h)

    def sign(self, h):
        return self.other.sign(h)


class Corrupt(LmsProof):
    """A valid proof with one byte of the LMS signature flipped: in y[0], after dkey, Nspk, q, the OTS type and C."""

    def sign(self, h):
        x = bytearray(super().sign(h))
        x[64 + 12 + 32 + 1] ^= 1
        return bytes(x)


def geth_verifier_cases(w):
    """LmsClaimVerifierDGeth's own checks. Every other case fails, if it does, at the account."""
    c = w.case("a stranger's proof under our key's hash")
    c.transfer(None, "refused", proof=Borrowed(w.k1, w.stranger_op, c.window(), LMS_V))
    c = w.case("a stranger's proof under our key's hash [verifier without the hash check]", lms_v=LMS_V_NOHASH)
    c.transfer(None, "ok", proof=Borrowed(w.k1, w.stranger_op, c.window(), LMS_V_NOHASH))
    c = w.case("a corrupt LMS signature")
    c.transfer(None, "refused", proof=Corrupt(w.k1, c.window(), None))


def write_plan(d, w):
    d.mkdir(parents=True, exist_ok=True)
    out = cases(w)
    unused = set(MUTANTS) - WIDE_ONLY - {c["mutant"] for c in out}
    assert not unused - ({"ETH refused"} if w.geth else set()) or w.wide_eels, unused
    for c in out:
        c["initial"] = [hex(x) for x in c["initial"]]
        c["balance"] = hex(c["balance"])
    extra = dict(relay="0x" + ss.RELAY.hex(), relay_code="0x" + ss.RELAY_CODE.hex(), recipient="0x" + nz.RECIPIENT.hex(),
                 lms_verifier="0x" + LMS_V.hex(),
                 lms_verifier_code="0x" + (ROOT / "out" / "LmsClaimVerifierDGeth.hex").read_text().strip(),
                 nohash_verifier="0x" + LMS_V_NOHASH.hex(), nohash_verifier_code="0x" + geth_verifier(True).hex()) if w.geth else {}
    (d / "plan.json").write_text(json.dumps(dict(chain_id=w.p.chain_id, **extra, cases=out), indent=1) + "\n")
    print(len(out), "cases,", sum(len(c["txs"]) for c in out), "transactions,", len({c["mutant"] for c in out} - {None}), "mutants")
    return out


def genesis(plan):
    """address -> (code, nonce, balance, storage)"""
    acc = {ss.RELAY: (ss.RELAY_CODE, 0, 0, {}), lr.STIPEND: (lr.STIPEND_CODE, 0, 0, {}), nz.ACCEPT_ALL: (b"\0", 0, 0, {}),
           nz.RECIPIENT: (b"", 0, 1, {}), LMS_V: (nz.VERIFIER_CODE["D"], 0, 0, {})}
    for c in plan:
        if c["deployed"]:
            acc[bytes.fromhex(c["account"][2:])] = (bytes.fromhex(c["code"][2:]), c["nonce"], int(c["balance"], 16),
                                                   {i: int(v, 16) for i, v in enumerate(c["initial"]) if int(v, 16)})
        for s in c["sponsors"]:
            acc[bytes.fromhex(s[2:])] = (b"", 0, START, {})
    return acc


def prepare(a):
    d = a.run_dir.resolve()
    plan = write_plan(d, World())
    chain = json.loads(a.spaceneth.read_text())
    chain["name"] = "PqaaClaimAccountR"
    for eip in nz.EXTRA_TIMESTAMP_EIPS:
        chain["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    chain["accounts"].update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    for addr, (code, nonce, bal, st) in genesis(plan).items():
        e = {"balance": hex(bal)}
        if code:
            e.update(code="0x" + code.hex(), nonce=hex(nonce), storage={hex(i): "0x" + ca.word(v).hex() for i, v in st.items()})
        chain["accounts"]["0x" + addr.hex()] = e
    (d / "chainspec.json").write_text(json.dumps(chain, indent=2) + "\n")
    if pf.IMAGE is None:
        print("no Nethermind build implements leanSPHINCS at lean-sphincs 27c690a: plan only")
        return
    print(f"docker run --rm -d --name pqaa-nm-claim-r -p 127.0.0.1:8547:8545 -v {d}:/pqaa {rules.IMAGE} --config spaceneth "
          "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool")


def check_log(t, topics, data):
    """The Rotated event holds the storage it describes."""
    s = [int(x, 16) for x in t["slots"]]
    return topics == [ca.ROTATED, ca.word(s[2])] and data == ca.word(s[0]) + ca.word(s[1])


def judge(c, t, r, state):
    """Fill r['ok']: outcome, storage, the account's balance, gas, hash and log. state = (slots, balance, code)."""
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
    if c["mutant"] is None and r["got"] == "ok" and t["what"].startswith("rotate") and r.get("rotated_log") is False:
        bad.append("log")
    r.pop("tx_hash", None)
    r.update(ok=not bad, bad=bad)


def run_eels(a, name="eels"):
    import eels_claim_key as base
    plan = json.loads((a.run_dir / "plan.json").read_text())["cases"]
    alloc = base.Alloc({base.Address(k): base.Account(code=c, nonce=n, balance=b, storage=s) for k, (c, n, b, s) in genesis(plan).items()})
    rows = []
    for i, cs in lr.steps(plan):
        res, alloc = lr.eels_block(alloc, [lr.eels_tx(bytes.fromhex(c["txs"][i]["raw"][2:])) for c in cs])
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
                r.update(got=lr.outcome(int(rc.status or 0), [int(f.status) for f in fr] if fr else None), tx_gas=int(rc.cumulative_gas_used) - prev)
                prev = int(rc.cumulative_gas_used)
                if fr:
                    r.update(frame_gas=[int(f.gas_used) for f in fr], frame_state_gas=[int(f.state_gas_used) for f in fr])
                    logs = [x for x in (fr[-1].logs or []) if bytes(x.address).hex() == c["account"][2:] and bytes(x.topics[0]) == ca.ROTATED]
                    r["rotated_log"] = len(logs) == 1 and check_log(t, [bytes(x) for x in logs[0].topics], bytes(logs[0].data))
                prio = 10**9 if t["raw"][2:4] == "02" else nz.PRIO
                r["fee"] = r["tx_gas"] * (7 + prio)
            acct = alloc.root.get(base.Address(bytes.fromhex(c["account"][2:])))
            st = {int(k): int(v) for k, v in acct.storage.root.items()} if acct else {}
            judge(c, t, r, ([st.get(x, 0) for x in range(3)], int(acct.balance) if acct else 0, bytes(acct.code) if acct else b""))
            rows.append(r)
    ok = lr.report(a.run_dir, name, dict(client="EELS #4209 @ 23830a199 + frame/eels-patches/", timestamp=lr.EELS_TIME), plan, rows)
    sys.exit(not ok)


def run_nethermind(a):
    def call(method, *p):
        return nz.rpc(a.rpc, method, list(p))
    assert not rules.D1, "no Nethermind build implements 1d62dd5e"
    client = call("web3_clientVersion")["result"]
    assert int(call("eth_chainId")["result"], 16) == pf.CHAIN_ID
    plan = json.loads((a.run_dir / "plan.json").read_text())["cases"]
    rows = []
    for i, cs in lr.steps(plan):
        sent = [(c, call("eth_sendRawTransaction", c["txs"][i]["raw"])) for c in cs]
        for c, resp in sent:
            t = c["txs"][i]
            r = dict(label=c["label"], mutant=c["mutant"], step=i, what=t["what"], expect=t.get("nethermind", t["expect"]))
            rec = None if "error" in resp else nz.wait_receipt(a.rpc, resp["result"])
            if rec is None:
                r.update(got="refused" if "error" in resp else "not included", error=resp.get("error", {}).get("message"))
            else:
                fr = rec.get("frameReceipts")
                r.update(got=lr.outcome(int(rec["status"], 16), [int(f["status"], 16) for f in fr] if fr else None),
                         tx_gas=int(rec["gasUsed"], 16), tx_hash=resp["result"])
                if fr:
                    r.update(frame_gas=[int(f["executionGasUsed"], 16) for f in fr], frame_state_gas=[int(f["stateGasUsed"], 16) for f in fr])
                    logs = [x for x in rec["logs"] if x["address"].lower() == c["account"] and x["topics"][0] == "0x" + ca.ROTATED.hex()]
                    r["rotated_log"] = len(logs) == 1 and check_log(t, [bytes.fromhex(x[2:]) for x in logs[0]["topics"]], bytes.fromhex(logs[0]["data"][2:]))
                r["fee"] = r["tx_gas"] * int(rec["effectiveGasPrice"], 16)
            acct = c["account"]
            judge(c, t, r, ([int(call("eth_getStorageAt", acct, hex(x), "latest")["result"], 16) for x in range(3)],
                            int(call("eth_getBalance", acct, "latest")["result"], 16),
                            bytes.fromhex(call("eth_getCode", acct, "latest")["result"][2:])))
            rows.append(r)
    ok = lr.report(a.run_dir, "nethermind", dict(client=client, image=rules.IMAGE), plan, rows)
    if (a.run_dir / "eels.json").exists():
        e = json.loads((a.run_dir / "eels.json").read_text())["transactions"]
        keys = ("got", "tx_gas", "frame_gas", "frame_state_gas")
        same = [(x, y) for x, y in zip(rows, e, strict=True) if x["expect"] == y["expect"]]
        diff = [(x["label"], x["step"], [(k, y.get(k), x.get(k)) for k in keys if x.get(k) != y.get(k)]) for x, y in same
                if any(x.get(k) != y.get(k) for k in keys)]
        print(f"same outcome and gas as EELS: {len(same) - len(diff)}/{len(same)}", *diff[:20], sep="\n")
        ok &= not diff
    sys.exit(not ok)


def check_reference(a):
    """Each transaction of a 1d62dd5e plan against #12845's decoder, hashes and proofs (treehash_builder.verify_tx), and
    each LMS proof with lms.verify_hss over the signature hash (that checker does not evaluate contract verifiers).
    A proof fails only where a case is built to fail one."""
    assert rules.D1, "the reference is #12845 @ 1d62dd5e"
    import lms
    import treehash_builder as tb
    hashes, tests = ref = tb.reference()
    fails = "the proof does not verify against the reference signature hash"
    plan = json.loads((a.run_dir / "plan.json").read_text())["cases"]
    rows = []
    for c in plan:
        for i, t in enumerate(c["txs"]):
            raw = bytes.fromhex(t["raw"][2:])
            if raw[0] != 6:
                continue
            tx = tests.frame_transaction(raw)
            s40 = hashes.compute_sig_hash_40(tx)
            want = {"sigHash": "0x" + hashes.compute_sig_hash(tx).hex(), "wideSigHash": "0x" + s40.hex(),
                    "txHash": "0x" + hashes.compute_tx_hash(tx).hex()}
            got = tb.verify_tx(raw, want, ref)
            lms_frames = [j for j, f in enumerate(tx.frames) if f.mode == 3 and bytes(f.target) == LMS_V]
            # verify_tx reports every LMS proof (a contract verifier); the corrupt recovery proof is the one built to fail
            corrupt = {f"frame 0: {fails}"} if c["label"] == "a corrupt recovery proof" else set()
            expected = sorted({f"frame {j}: {fails}" for j in lms_frames} | corrupt)
            lms_ok = []
            for j in lms_frames:
                key, msg, proof = tb.claim_parts(tx.frames[j].data)
                lms_ok.append(lms.verify_hss((1).to_bytes(4, "big") + key[:56], proof, s40[:32]) and msg == bytes(32))
            row = dict(label=c["label"], step=i, what=t["what"], reference=got, expected=expected, lms_verifies=lms_ok,
                       ok=want["txHash"] == t["tx_hash"] and sorted(got) == expected and all(lms_ok))
            rows.append(row)
            if not row["ok"]:
                print("BAD", c["label"], i, t["what"], "|", "; ".join(got), lms_ok)
    (a.run_dir / "reference.json").write_text(json.dumps(dict(reference="EIPs #12845 @ 1d62dd5e, treehash_builder.verify_tx; "
                                                              "LMS: lms.verify_hss", transactions=rows), indent=1) + "\n")
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")
    sys.exit(not all(r["ok"] for r in rows))


def wide_eels(a):
    """The account with 40-byte recovery keys and msgs at ACCEPT_ALL, on EELS (c1f411a6 rules)."""
    assert rules.RULES == "c1f411a6", "runs on EELS with c1f411a6 rules"
    write_plan(a.run_dir.resolve(), World(wide_eels=True))
    run_eels(a, "eels")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n, e, r, k, wd, g = (sub.add_parser(x) for x in ("prepare", "eels", "nethermind", "check-reference", "wide-eels", "prepare-geth"))
    n.add_argument("--spaceneth", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    for x in (n, e, r, k, wd, g):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    {"prepare": prepare, "eels": run_eels, "nethermind": run_nethermind, "check-reference": check_reference,
     "wide-eels": wide_eels, "prepare-geth": lambda a: write_plan(a.run_dir.resolve(), World(geth=True))}[a.cmd](a)
