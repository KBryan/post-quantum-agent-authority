#!/usr/bin/env python3
"""The recovery signer (rust `pqaa-lean`) with real leanSPHINCS test keys, offline: no node, no transaction sent.

pqaa-lean makes the stores (--lean-sphincs as the rules pin it), the new operational key proves itself, and the recovery
key signs the rotation of lean_signer_e2e.py's account against a state built from that account's code and slots. What
it printed then goes through lean_signer_e2e.Proof into lean_account_run's rotation transaction. Checks:
- the keys are those of lean_account_run's World (same names, same keys);
- the claim is k || m || recovery key || Drot zero-padded to m, with k, m = 36, 32 (e03316df) or 40, 40 (27c690a);
- the signature verifies over that msg: py_lean_pq (e03316df), or the upstream 27c690a code with its own Keccak;
- and not over the unpadded digest (27c690a);
- under PQAA_RULES=1d62dd5e, treehash_builder.verify_tx (#12845's own decoder and hashes, reference leanSPHINCS) accepts
  the rotation transaction.

    [PQAA_RULES=1d62dd5e] python frame/lean_signer_offline.py --pqaa-lean rust/target/release/pqaa-lean --out FILE

Run with the patched EELS virtualenv (py_lean_pq, execution_testing). Test keys only.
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
import lean_account as la  # noqa: E402
import lean_signer_e2e as e  # noqa: E402
import rules  # noqa: E402


def main(a):
    w, c = e.world()
    d = pathlib.Path(tempfile.mkdtemp())
    signer = d / "test-signer"
    signer.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{ROOT}/lean_test_signer.py" "$@"\n')
    signer.chmod(0o755)
    checks = []

    def check(what, ok, **detail):
        checks.append(dict(what=what, ok=bool(ok), **detail))
        print("ok " if ok else "BAD", what, detail or "")

    def cli(tag, *args, typed=""):
        p = subprocess.run([a.pqaa_lean, *map(str, args), "--test-signer", signer], input=typed, text=True,
                           capture_output=True, env=dict(os.environ, PQAA_TEST_KEY=tag, PQAA_TEST_LEAN=e.REVISION))
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout), p.stderr

    r, _ = cli("pqaa-lean-recovery", "init", "--dir", d / "rec", "--role", "recovery", "--lean-sphincs", e.REVISION)
    cli("pqaa-lean-op-2", "init", "--dir", d / "op", "--role", "operational", "--lean-sphincs", e.REVISION)
    nk, shown = cli("pqaa-lean-op-2", "prove-key", "--dir", d / "op", "--chain-id", w.p.chain_id,
                    "--account", "0x" + c.account.hex())
    rec, new = bytes.fromhex(r["publicKey"][2:]), bytes.fromhex(nk["newKey"]["key"][2:])
    check("the stores hold World's recovery and second operational keys", rec == w.rec.key and new == w.k2.key,
          leanSphincs=r["leanSphincs"], key_bytes=len(rec))

    now, s = int(time.time()), c.slots
    at = lambda n, t: dict(number=n, timestamp=t, slot2="0x" + la.word(s[2]).hex())  # noqa: E731
    state = dict(chainId=w.p.chain_id, account="0x" + c.account.hex(), code=c.rec["code"],
                 slot0="0x" + la.word(s[0]).hex(), slot1="0x" + la.word(s[1]).hex(), head=at(10, now - 5),
                 finalized=at(5, now - 60))
    (d / "state.json").write_text(json.dumps(state))
    (d / "new.json").write_text(json.dumps(nk))
    out, _ = cli("pqaa-lean-recovery", "sign", "--dir", d / "rec", "--state", d / "state.json", "--new-key",
                 d / "new.json", typed=shown.split()[-1] + "\n")
    x = out["signed"][0]
    claim, sig, digest = (bytes.fromhex(x[k][2:]) for k in ("claim", "proof", "digest"))
    msg = digest.ljust(e.MSG, b"\0")
    check("the claim is k || m || recovery key || Drot padded to m",
          claim == bytes([e.KEY, e.MSG]) + rec + msg, claim_bytes=len(claim), signature_bytes=len(sig))
    if rules.D1:
        import leansphincs_27c690a as lean
        check("the signature verifies (lean-sphincs 27c690a, its own Keccak)", lean.verify(rec, msg, sig, reference=True))
        check("control: not over the unpadded digest", not lean.verify(rec, digest + digest[:8], sig))
    else:
        import py_lean_pq
        check("the signature verifies (py_lean_pq, e03316df)", py_lean_pq.sphincs_verify(rec, msg + bytes(4), sig) is not False)

    p = e.Proof(out)
    c.submit(p.call[4:], (p, p.digest), "ok", new=(w.k2.verifier, w.k2.key), calldata=p.call)
    raw = bytes.fromhex(c.txs[-1]["raw"][2:])
    check("the rotation transaction carries the claim and the signature", claim + sig in raw, tx_bytes=len(raw))
    if rules.D1:
        import treehash_builder as tb
        hashes, tests = ref = tb.reference()
        tx = tests.frame_transaction(raw)
        want = {"sigHash": "0x" + hashes.compute_sig_hash(tx).hex(), "wideSigHash": "0x" + hashes.compute_sig_hash_40(tx).hex(),
                "txHash": "0x" + hashes.compute_tx_hash(tx).hex()}
        bad = tb.verify_tx(raw, want, ref)
        check("#12845's reference accepts the rotation transaction", not bad, problems=bad)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(dict(rules=rules.RULES, leanSphincs=e.REVISION, checks=checks), indent=1) + "\n")
    print(f"{sum(x['ok'] for x in checks)}/{len(checks)} as expected")
    return all(x["ok"] for x in checks)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pqaa-lean", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    sys.exit(0 if main(ap.parse_args()) else 1)
