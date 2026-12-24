#!/usr/bin/env python3
"""PqaaClaimAccountR's operational signer (rust `pqaa claim-sign`) with real LMS keys, its transactions executed on EELS
(docs/claim-operational-signer.md). The life of one account, both signers:

1. The account is deployed with tree A of `pqaa keygen --frame-k 4 --frame-n0 0`, at nonce 1. `pqaa claim-sign` signs
   two transfers (windows 1 and 2), raising each proof frame's limit to what its leaf needs.
2. `pqaa-lean sign-claim-r` signs the rotation to tree B (`--frame-n0-at-first-signature`) from the final block, n0 = 3;
   a sponsor submits it.
3. Tree A is refused by its signer (the account has moved on), and tree B is refused while the rotation is not final.
   Once it is, B binds n0 = 3 from the final block and signs two transfers (windows 0 and 1), the second with a limit
   above its need, which the signer keeps.

Checks on each signed transaction: only the proof frame's limit and proof changed; the signature hash and transaction
hash are frame/txid.py's (rules.py); the proof verifies with frame/lms.py; the same request again returns the same bytes.
On EELS (c1f411a6): every transaction lands as expected, and each proof frame uses exactly the gas the signer said it
needs (`proofLimit.needed` = limit - the gas left when the verifier stops, traced). Under PQAA_RULES=1d62dd5e, where no
client runs, the transactions are checked against #12845's reference (treehash_builder.verify_tx) instead.

    [PQAA_RULES=1d62dd5e] python frame/claim_op_signer_eels.py --pqaa rust/target/release/pqaa \\
        --pqaa-lean rust/target/release/pqaa-lean --run-dir DIR      # DIR/checks.json, and DIR/eels.json on EELS

Run with the patched EELS virtualenv (frame/rules.py). Test keys only.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import claim_account_r as ca  # noqa: E402
import claim_account_r_run as cr  # noqa: E402
import claim_signer_eels as cs  # noqa: E402
import claim_state  # noqa: E402
import lms  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402

GIVEN = 10_000  # the proof frame's limit as built; the signer raises it
GENEROUS = 400_000  # a limit above any H5/W4 need, which the signer keeps


class RustTree:
    """A tree made by `pqaa keygen`: k0 and T1 as the account stores them."""

    def __init__(self, pub):
        pk = bytes.fromhex(pub["publicKey"][2:])
        assert pk[:4] == (1).to_bytes(4, "big") and len(pk) == 60
        self.hss, self.key, self.root = pk, pk[4:28] + bytes(8), pk[28:]


class Tracer:
    """For each top-level run of the LMS verifier: the claim key in its calldata, and its gas left when it stops."""

    def __init__(self):
        import eels_claim_key as base
        self.base, self.left, self._seen = base, {}, set()

    def __call__(self, evm, event):
        target = getattr(evm, "current_target", None)
        if target is None or bytes(target) != cr.LMS_V or int(evm.depth) != 0:
            return
        if isinstance(event, self.base.EvmStop):
            cd = bytes(evm.call_data)
            self.left[cd[2:2 + cd[0]]] = int(evm.gas_meter.gas_left)


def main(a):
    w = cr.World()
    d = pathlib.Path(tempfile.mkdtemp())
    checks, signed = [], []

    def check(what, ok, **detail):
        checks.append(dict(what=what, ok=bool(ok), **detail))
        print("ok " if ok else "BAD", what, detail or "")

    signer = d / "test-signer"
    signer.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{ROOT}/lean_test_signer.py" "$@"\n')
    signer.chmod(0o755)

    def cli(prog, *args, typed="", fail=False):
        extra = ["--test-signer", signer] if prog == a.pqaa_lean and args[0] in ("init", "sign-claim-r") else []
        p = subprocess.run([prog, *map(str, args), *extra], input=typed, text=True, capture_output=True,
                           env=dict(os.environ, PQAA_TEST_KEY="pqaa-claim-r-recovery", PQAA_TEST_LEAN=cs.REVISION))
        assert (p.returncode != 0) == fail, p.stderr
        return json.loads(p.stdout) if not fail else p.stderr

    def keygen(name, *how):
        cli(a.pqaa, "keygen", "--dir", d / name, "--witness", d / f"{name}-witness", "--lms", "H5", "--ots", "W4",
            "--frame-k", "4", *how)
        return RustTree(cli(a.pqaa, "pubkey", "--dir", d / name, "--witness", d / f"{name}-witness"))

    ta = keygen("a", "--frame-n0", "0")
    tb = keygen("b", "--frame-n0-at-first-signature")
    c = w.case("pqaa claim-sign, then a rotation, then the new tree", op=ta)
    now = int(time.time())

    def state(tree, final=None):
        """The account at the head; the final block holds `final` (default: the same)."""
        def block(number, ts, nonce, slots):
            return dict(number=number, hash="0x" + bytes([number]).hex() * 32, timestamp=ts, nonce=nonce,
                        **{f"slot{i}": "0x" + ca.word(slots[i]).hex() for i in range(3)}, retired="0x" + bytes(32).hex())
        fn, fs = final or (c.nonce, c.slots)
        st = dict(chainId=w.p.chain_id, account="0x" + c.account.hex(), code=c.rec["code"],
                  retiredSlot="0x" + claim_state.retired_slot(tree.hss).hex(),
                  head=block(20, now - 5, c.nonce, c.slots), finalized=block(10, now - 300, fn, fs))
        (d / "state.json").write_text(json.dumps(st))

    def unsigned(tree, n0, limit):
        frames = [[txid.PROOF, 0, cr.LMS_V, [limit, 0], 0, w.p.claim(ca.claim_key(tree.key, tree.root, c.nonce - n0))],
                  [txid.VERIFY, 3, b"", [cr.VERIFY_LIMIT, 0], 0, b""],
                  [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]]
        t = w.p.tx(c.nonce, c.account, frames)
        (d / "tx.hex").write_text("0x" + t.encode().hex())
        return t

    def claim_sign(name, *how, fail=False):
        return cli(a.pqaa, "claim-sign", "--dir", d / name, "--witness", d / f"{name}-witness", "--tx", d / "tx.hex",
                   "--state", d / "state.json", "--rules", rules.RULES, *how, fail=fail)

    def transfer(name, tree, n0, what, *how, limit=GIVEN):
        state(tree)
        t = unsigned(tree, n0, limit)
        out = claim_sign(name, *how)
        raw = bytes.fromhex(out["raw"][2:])
        s = txid.RlpTx.decode(raw)
        f = s.frames[0]
        claim_len = txid.claim_length(f[5])
        same = [list(x) for x in s.frames[1:]] == [list(x) for x in t.frames[1:]] and f[:3] == t.frames[0][:3] \
            and f[5][:claim_len] == t.frames[0][5] and (s.chain_id, s.nonce, s.sender, s.fees) == (t.chain_id, t.nonce, t.sender, t.fees)
        s40 = rules.sig_hash_40(s)
        proof = f[5][claim_len:]
        q = int.from_bytes(proof[4:8], "big")
        check(f"{what}: only the proof frame's limit and proof changed", same and f[3][0] == out["proofLimit"]["signed"])
        check(f"{what}: signature and transaction hashes are txid.py's",
              out["sigHash"] == "0x" + s40.hex() and out["txHash"] == "0x" + rules.tx_hash(s).hex())
        check(f"{what}: the proof verifies at leaf {q}, in window {c.nonce - n0}",
              lms.verify_hss(tree.hss, proof, s40[:32]) and q == out["leaf"] and q // 4 == c.nonce - n0 == out["window"],
              limit=out["proofLimit"])
        again = claim_sign(name)
        check(f"{what}: the same request returns the same bytes", again["raw"] == out["raw"] and again["reused"])
        c._add(what, raw, "ok", spent=1, payer="account", **c._cost(s))
        signed.append((what, f[5][2:2 + f[5][0]], out["proofLimit"]))
        c.nonce += 1
        return out

    # 1. tree A, deployed with n0 = 0, at nonce 1: window 0 is never used, so the first signature states that it skips it
    transfer("a", ta, 0, "A transfer, window 1", "--skip-windows", "1")
    transfer("a", ta, 0, "A transfer, window 2")

    # 2. the recovery signer rotates to B from the final block, at nonce 3
    r = cli(a.pqaa_lean, "init", "--dir", d / "rec", "--role", "recovery", "--lean-sphincs", cs.REVISION)
    check("the recovery store holds World's recovery key", bytes.fromhex(r["publicKey"][2:]) == w.rec.key)
    state(tb)
    (d / "tree.json").write_text(json.dumps(dict(publicKey="0x" + tb.hss.hex(), frame=dict(keysPerNonce=4))))
    rot = cli(a.pqaa_lean, "sign-claim-r", "--dir", d / "rec", "--state", d / "state.json", "--new-tree", d / "tree.json",
              typed=cs.fingerprint(tb.key, tb.root) + "\n")
    n0 = rot["rotation"]["n0"]
    check("the rotation's n0 is the account's nonce in the final block", n0 == c.nonce == 3, n0=n0)
    rargs = ca.args(tb.key, tb.root, n0, rot["rotation"]["deadline"])
    digest, sig = bytes.fromhex(rot["digest"][2:]), bytes.fromhex(rot["proof"][2:])
    old = (c.nonce, list(c.slots))
    c.submit(rargs, (cs.Given(w.rec, digest.ljust(w.rec.msg_len, b"\0"), sig), digest), "ok", new=(tb.key, tb.root, n0))

    # 3. A is refused; B waits for finality, then binds n0 = 3
    state(ta)
    unsigned(ta, 0, GIVEN)
    err = claim_sign("a", fail=True)
    check("tree A's signer refuses once the account holds B", "not the account's tree" in err, error=err.strip())
    state(tb, final=old)
    unsigned(tb, n0, GIVEN)
    err = claim_sign("b", fail=True)
    check("tree B's signer refuses while the rotation is not final", "not bound yet" in err, error=err.strip())
    st = cli(a.pqaa, "status", "--dir", d / "b", "--witness", d / "b-witness")
    check("no leaf of B was used by the refusals", st["next"] == 0)
    out = transfer("b", tb, n0, "B transfer, window 0, binds n0")
    pub = cli(a.pqaa, "pubkey", "--dir", d / "b", "--witness", d / "b-witness")
    check("B's n0 is bound to 3", pub["frame"]["startNonce"] == 3 == out["n0"])
    out = transfer("b", tb, n0, "B transfer, window 1, limit kept", limit=GENEROUS)
    check("a limit above the need is kept", out["proofLimit"]["signed"] == GENEROUS > out["proofLimit"]["needed"])

    a.run_dir.mkdir(parents=True, exist_ok=True)
    plan = w.out
    for x in plan:
        x["initial"], x["balance"] = [hex(v) for v in x["initial"]], hex(x["balance"])
    (a.run_dir / "plan.json").write_text(json.dumps(dict(chain_id=w.p.chain_id, cases=plan), indent=1) + "\n")
    if rules.D1:
        import treehash_builder as tb_ref
        hashes, tests = ref = tb_ref.reference()
        for t in c.txs:
            raw = bytes.fromhex(t["raw"][2:])
            tx = tests.frame_transaction(raw)
            s40 = hashes.compute_sig_hash_40(tx)
            got = tb_ref.verify_tx(raw, {"sigHash": "0x" + hashes.compute_sig_hash(tx).hex(), "wideSigHash": "0x" + s40.hex(),
                                         "txHash": "0x" + hashes.compute_tx_hash(tx).hex()}, ref)
            lms_frames = [j for j, f in enumerate(tx.frames) if f.mode == 3 and bytes(f.target) == cr.LMS_V]
            ok = [lms.verify_hss((1).to_bytes(4, "big") + tb_ref.claim_parts(tx.frames[j].data)[0][:56],
                                 tb_ref.claim_parts(tx.frames[j].data)[2], s40[:32]) for j in lms_frames]
            fails = "the proof does not verify against the reference signature hash"
            check(f"#12845's reference: {t['what']}", sorted(got) == sorted(f"frame {j}: {fails}" for j in lms_frames)
                  and all(ok), lms_proofs_verify=ok)
    else:
        import eels_claim_key as base
        tracer = Tracer()

        class Group(base.GroupTracer):
            def __init__(self):
                super().__init__()
                self.add(tracer)
        plain, base.GroupTracer = base.GroupTracer, Group
        try:
            cr.run_eels(argparse.Namespace(run_dir=a.run_dir))
        except SystemExit:
            pass
        finally:
            base.GroupTracer = plain
        rows = json.loads((a.run_dir / "eels.json").read_text())["transactions"]
        for x in rows:
            check(f"EELS: {x['what']} {x['got']}", x["ok"], tx_gas=x.get("tx_gas"), frame_gas=x.get("frame_gas"))
        for what, key, lim in signed:
            used = lim["signed"] - tracer.left[key] if key in tracer.left else None
            check(f"EELS: {what}: the proof frame used exactly the gas the signer said it needs", used == lim["needed"],
                  used=used, needed=lim["needed"], signed=lim["signed"])
    (a.run_dir / "checks.json").write_text(json.dumps(dict(rules=rules.RULES, leanSphincs=cs.REVISION, checks=checks), indent=1) + "\n")
    print(f"{sum(x['ok'] for x in checks)}/{len(checks)} as expected")
    return all(x["ok"] for x in checks)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pqaa", required=True, type=pathlib.Path)
    ap.add_argument("--pqaa-lean", required=True, type=pathlib.Path)
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    sys.exit(0 if main(ap.parse_args()) else 1)
