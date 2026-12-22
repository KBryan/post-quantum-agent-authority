#!/usr/bin/env python3
"""PqaaClaimAccountR's recovery signer (rust `pqaa-lean sign-claim-r`) with real leanSPHINCS test keys, its rotation
executed on EELS (docs/claim-recovery-signer.md).

The account of claim_account_r_run.py's World, at nonce 1 in the final block; the thief then takes two nonces. pqaa-lean
makes the recovery store (World's recovery key) and signs the rotation to World's second tree from a state built from the
account's code and storage, with the head two nonces ahead of the final block. A sponsor submits what it printed. Checks:
- the store holds World's recovery key; `pqaa pubkey`'s fingerprint is this file's, for a real `pqaa keygen` tree;
- n0 is the final block's nonce, 1, not the head's; the digest, calldata and claim are claim_account_r.py's;
- a second request for another tree is refused while the first can land; the same request returns the same signature;
- on EELS (c1f411a6, leanSPHINCS e03316df): the rotation lands, the old tree is refused, and the new one works at window
  n - n0 = 2. Under PQAA_RULES=1d62dd5e (lean-sphincs 27c690a), where no client runs, the transactions are checked
  against #12845's reference (treehash_builder.verify_tx) and the LMS proofs with frame/lms.py instead.

    [PQAA_RULES=1d62dd5e] python frame/claim_signer_eels.py --pqaa-lean rust/target/release/pqaa-lean \\
        --pqaa rust/target/release/pqaa --run-dir DIR       # DIR/checks.json, and DIR/eels.json on EELS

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
import claim_state  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402

REVISION = "27c690a" if rules.D1 else "e03316df"


def fingerprint(key, root):
    """Tree::fingerprint, written again here."""
    h = txid.keccak(txid.keccak(b"PQAA LMS tree fingerprint v1") + key + root)[:8].hex()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def hss(tree):
    """A one-level HSS public key, as `pqaa pubkey` prints it."""
    return (1).to_bytes(4, "big") + tree.key[:24] + tree.root


class Given:
    """The recovery proof that pqaa-lean printed, in claim_account_r_run's transaction builder."""

    def __init__(self, rec, msg, signature):
        self.verifier, self.key, self.limit, self.msg_len = rec.verifier, rec.key, rec.limit, rec.msg_len
        self.msg, self.signature, self.size = msg, signature, len(signature)

    def claim_msg(self, m):
        return m.ljust(self.msg_len, b"\0")

    def message(self, m, h, wide):
        return m

    def sign(self, m):
        assert m == self.msg
        return self.signature


def main(a):
    w = cr.World()
    c = w.case("pqaa-lean sign-claim-r")
    d = pathlib.Path(tempfile.mkdtemp())
    signer = d / "test-signer"
    signer.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{ROOT}/lean_test_signer.py" "$@"\n')
    signer.chmod(0o755)
    checks = []

    def check(what, ok, **detail):
        checks.append(dict(what=what, ok=bool(ok), **detail))
        print("ok " if ok else "BAD", what, detail or "")

    def cli(prog, *args, typed="", tag="pqaa-claim-r-recovery", fail=False):
        extra = ["--test-signer", signer] if prog == a.pqaa_lean and args[0] in ("init", "sign-claim-r") else []
        p = subprocess.run([prog, *map(str, args), *extra], input=typed, text=True, capture_output=True,
                           env=dict(os.environ, PQAA_TEST_KEY=tag, PQAA_TEST_LEAN=REVISION))
        assert (p.returncode != 0) == fail, p.stderr
        return (json.loads(p.stdout) if not fail else None), p.stderr

    # `pqaa pubkey` shows the fingerprint that the owner types
    _, _ = cli(a.pqaa, "keygen", "--dir", d / "tree", "--witness", d / "witness", "--lms", "H5", "--ots", "W4",
               "--frame-k", "4", "--frame-n0-at-first-signature")
    pub, _ = cli(a.pqaa, "pubkey", "--dir", d / "tree", "--witness", d / "witness")
    pk = bytes.fromhex(pub["publicKey"][2:])
    lms = pk[4:]
    check("`pqaa pubkey` shows the tree's fingerprint", pub["fingerprint"] == fingerprint(lms[:24] + bytes(8), lms[24:]),
          fingerprint=pub["fingerprint"])

    r, _ = cli(a.pqaa_lean, "init", "--dir", d / "rec", "--role", "recovery", "--lean-sphincs", REVISION)
    rec = bytes.fromhex(r["publicKey"][2:])
    check("the store holds World's recovery key", rec == w.rec.key, leanSphincs=r["leanSphincs"], key_bytes=len(rec))

    # The final block: nonce 1. The thief then sends two transactions.
    final = dict(nonce=c.nonce, slots=list(c.slots))
    for _ in range(2):
        c.transfer(w.k1, "ok", what="thief's transfer")
    now = int(time.time())

    def state(tree, head_nonce):
        def block(number, ts, nonce):
            s = final["slots"]
            return dict(number=number, hash="0x" + bytes([number]).hex() * 32, timestamp=ts, nonce=nonce,
                        **{f"slot{i}": "0x" + ca.word(s[i]).hex() for i in range(3)}, retired="0x" + bytes(32).hex())
        st = dict(chainId=w.p.chain_id, account="0x" + c.account.hex(), code=c.rec["code"],
                  retiredSlot="0x" + claim_state.retired_slot(hss(tree)).hex(),
                  head=block(20, now - 5, head_nonce), finalized=block(10, now - 300, final["nonce"]))
        (d / "state.json").write_text(json.dumps(st))
        (d / "tree.json").write_text(json.dumps(dict(publicKey="0x" + hss(tree).hex(), frame=dict(keysPerNonce=4))))

    state(w.k2, c.nonce)
    fp = fingerprint(w.k2.key, w.k2.root)
    args = ("sign-claim-r", "--dir", d / "rec", "--state", d / "state.json", "--new-tree", d / "tree.json")
    out, shown = cli(a.pqaa_lean, *args, typed=fp + "\n")
    rot = out["rotation"]
    check("n0 is the final block's nonce, not the head's", rot["n0"] == final["nonce"] == 1 and c.nonce == 3,
          n0=rot["n0"], head_nonce=c.nonce)
    check("the owner is shown the 2 transactions since the final block", "2 transaction(s)" in shown)
    deadline = rot["deadline"]
    want_args = ca.args(w.k2.key, w.k2.root, final["nonce"], deadline)
    want = ca.drot(w.p.chain_id, c.account, ca.word(final["slots"][0]), want_args)
    digest, claim, sig = (bytes.fromhex(out[k][2:]) for k in ("digest", "claim", "proof"))
    msg = digest.ljust(w.rec.msg_len, b"\0")
    check("the digest and calldata are claim_account_r.py's",
          digest == want and bytes.fromhex(out["calldata"][2:]) == ca.SELECTOR + want_args)
    check("the claim is k || m || recovery key || Drot padded to m",
          claim == bytes([len(rec), len(msg)]) + rec + msg, claim_bytes=len(claim), signature_bytes=len(sig))
    again, _ = cli(a.pqaa_lean, *args, typed=fp + "\n")
    check("the same request returns the same signature", again["proof"] == out["proof"] and again["repeated"])
    state(w.k3, c.nonce)
    _, err = cli(a.pqaa_lean, *args, typed=fingerprint(w.k3.key, w.k3.root) + "\n", fail=True)
    check("another tree is refused while the first rotation can land", "can still land" in err)

    # A sponsor submits it; then the old tree, and the new one at window n - n0 = 2
    c.submit(want_args, (Given(w.rec, msg, sig), digest), "ok", new=(w.k2.key, w.k2.root, final["nonce"]))
    check("the rotation transaction carries the claim and the signature", claim + sig in bytes.fromhex(c.txs[-1]["raw"][2:]))
    c.transfer(w.k1, "refused", what="transfer, old tree")
    c.transfer(w.k2, "ok", what="transfer, new tree at window 2")

    a.run_dir.mkdir(parents=True, exist_ok=True)
    plan = w.out
    for x in plan:
        x["initial"], x["balance"] = [hex(v) for v in x["initial"]], hex(x["balance"])
    (a.run_dir / "plan.json").write_text(json.dumps(dict(chain_id=w.p.chain_id, cases=plan), indent=1) + "\n")
    if rules.D1:
        import lms
        import treehash_builder as tb
        hashes, tests = ref = tb.reference()
        for t in c.txs:
            raw = bytes.fromhex(t["raw"][2:])
            tx = tests.frame_transaction(raw)
            s40 = hashes.compute_sig_hash_40(tx)
            got = tb.verify_tx(raw, {"sigHash": "0x" + hashes.compute_sig_hash(tx).hex(), "wideSigHash": "0x" + s40.hex(),
                                     "txHash": "0x" + hashes.compute_tx_hash(tx).hex()}, ref)
            lms_frames = [j for j, f in enumerate(tx.frames) if f.mode == 3 and bytes(f.target) == cr.LMS_V]
            ok = []
            for j in lms_frames:
                key, m, proof = tb.claim_parts(tx.frames[j].data)
                ok.append(lms.verify_hss((1).to_bytes(4, "big") + key[:56], proof, s40[:32]) and m == bytes(32))
            fails = "the proof does not verify against the reference signature hash"
            check(f"#12845's reference: {t['what']}", sorted(got) == sorted(f"frame {j}: {fails}" for j in lms_frames)
                  and all(ok), lms_proofs_verify=ok)
        import leansphincs_27c690a as lean
        check("the signature verifies (lean-sphincs 27c690a, its own Keccak)", lean.verify(rec, msg, sig, reference=True))
    else:
        try:
            cr.run_eels(argparse.Namespace(run_dir=a.run_dir))
        except SystemExit:
            pass
        rows = json.loads((a.run_dir / "eels.json").read_text())["transactions"]
        for x in rows:
            check(f"EELS: {x['what']} {x['got']}", x["ok"], tx_gas=x.get("tx_gas"))
    (a.run_dir / "checks.json").write_text(json.dumps(dict(rules=rules.RULES, leanSphincs=REVISION, checks=checks), indent=1) + "\n")
    print(f"{sum(x['ok'] for x in checks)}/{len(checks)} as expected")
    return all(x["ok"] for x in checks)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pqaa-lean", required=True, type=pathlib.Path)
    ap.add_argument("--pqaa", required=True, type=pathlib.Path)
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    sys.exit(0 if main(ap.parse_args()) else 1)
