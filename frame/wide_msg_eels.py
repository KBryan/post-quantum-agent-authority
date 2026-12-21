#!/usr/bin/env python3
"""PqaaLeanAccount with lean_account_run.WIDE_MSG (the account change for #12845 @ 1d62dd5e), executed on EELS.

No client runs 1d62dd5e. EELS (c1f411a6 rules) already resolves a zero 40-byte claim msg to the 40-byte signature
hash, so the account change can run there with 40-byte keys at a contract verifier that holds every claim
(ACCEPT_ALL): what is tested is the claim the account asks for, not a signature. Cases:
- a 40-byte key: transfer, rotation by a sponsor (recovery key also 40 bytes), old key refused, new key;
- a 40-byte key whose proof claims a 32-byte msg: refused; a 40-byte recovery key over the bare 32-byte digest: reverted;
- 32- and 64-byte keys keep a 32-byte msg under the change;
- the account deployed from frame/out/PqaaLeanAccountWide.hex with 40-byte keys: its code is the patched runtime, and a
  transfer, a rotation and the new key work;
- control: the change without its zeroing of the msg's last 8 bytes; the same rotation then reverts, because rotate
  leaves the new key's bytes in that memory.

    PQAA_RULES=c1f411a6 python frame/wide_msg_eels.py --run-dir DIR     # DIR/plan.json, DIR/eels.json

Needs the patched EELS virtualenv and solc 0.8.30, as lean_account_run.py.
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import lean_account_run as lr  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import rules  # noqa: E402
import sponsor_sender as ss  # noqa: E402
import txid  # noqa: E402

assert rules.RULES == "c1f411a6", "runs on EELS with c1f411a6 rules"
NO_ZEROING = "wide msg: last 8 bytes not zeroed"
lr.MUTANTS[NO_ZEROING] = [("mstore(add(0x122, k), 0) // the last 8 bytes of a 40-byte msg\n            ", "")]


def signer(w, tag, k, msg_len):
    """A key of k bytes at ACCEPT_ALL; its proof is any 65 bytes, its claim msg msg_len bytes."""
    s = ss.Signer("secp256k1", tag, w.p)
    s.verifier, s.limit, s.msg_len = nz.ACCEPT_ALL, 10_000, msg_len
    s.key = txid.keccak(tag.encode())[:k] if k <= 32 else (txid.keccak(tag.encode()) * 2)[:k]
    s._sign = lambda h: txid.keccak(h) * 2 + b"\x01"
    return s


def cases():
    w = lr.World(wide=True)
    k1, k2 = signer(w, "wide-op-1", 40, 40), signer(w, "wide-op-2", 40, 40)
    w.rec = signer(w, "wide-recovery", 40, 40)
    k1_short, rec_short = signer(w, "wide-op-1", 40, 32), signer(w, "wide-recovery", 40, 32)
    long_key = signer(w, "wide-long", 64, 32)

    c = w.case("40-byte keys: transfer, rotation, old key, new key", op=k1)
    c.transfer(k1, "ok")
    c.rotate(k2)
    c.transfer(k1, "refused", what="transfer, old key")
    c.transfer(k2, "ok", what="transfer, new key")
    w.case("40-byte key, proof claims a 32-byte msg", op=k1).transfer(k1_short, "refused")
    c = w.case("40-byte recovery key over the bare 32-byte digest", op=k1)
    args = lr.la.args(k2.verifier, k2.key, lr.FAR)
    c.submit(args, (rec_short, c.sign(args)[1]), "reverted")
    c = w.case("32- and 64-byte keys keep a 32-byte msg", op=w.secp)
    c.transfer(w.secp, "ok", what="transfer, secp256k1")
    c.rotate(long_key)
    c.transfer(long_key, "ok", what="transfer, 64-byte key")
    c = w.case("40-byte keys: deployed from PqaaLeanAccountWide's init code, then used", op=k1, balance=0, deployed=False)
    c.deploy(lr.la.constructor(k1.verifier, k1.key, w.rec.verifier, w.rec.key), lr.TOP_UP, "ok")
    c.transfer(k1, "ok")
    c.rotate(k2)
    c.transfer(k2, "ok", what="transfer, new key")
    c = w.case("control: no zeroing", mutant=NO_ZEROING, op=k1)
    c.transfer(k1, "ok", what="transfer (VERIFY memory is clean)")
    c.rotate(k2, "reverted")
    for x in w.out:
        x.update(initial=[hex(v) for v in x["initial"]], balance=hex(x["balance"]))
    return w.out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=pathlib.Path, required=True)
    a = ap.parse_args()
    a.run_dir.mkdir(parents=True, exist_ok=True)
    out = cases()
    (a.run_dir / "plan.json").write_text(json.dumps(dict(chain_id=lr.pf.CHAIN_ID, cases=out), indent=1) + "\n")
    print(len(out), "cases,", sum(len(c["txs"]) for c in out), "transactions")
    lr.deadline_boundary = lambda: True  # lean_account_run's own run covers it; nothing here changes it
    lr.run_eels(a)
