#!/usr/bin/env python3
"""sponsor_sender.py's fixture for #12845 @ 1d62dd5e, yul/RecoveryFixtureSWide.yul, executed on EELS.

No client runs 1d62dd5e. EELS (c1f411a6 rules) already resolves a zero 40-byte claim msg to the 40-byte signature
hash, so the fixture can run there as wide_msg_eels.py runs PqaaLeanAccount: the leanSPHINCS recovery keys are
40-byte keys at a contract verifier that holds every claim (ACCEPT_ALL), with 40-byte claim msgs. What is tested is
the claim the fixture asks for, not a signature, so the two cases in which only a signature check refuses the
transaction (a corrupt proof; rotateByTx's new key changed after signing) are left out for those keys. Cases:
- 40-byte keys and msgs: sponsor_sender.CASES on RecoveryFixtureSWide, less those two;
- secp256k1 recovery keys (32-byte msg, real signatures): all of sponsor_sender.CASES on the same fixture;
- control: RecoveryFixtureS, which puts a 32-byte message in a claim's last 32 bytes, with 40-byte msgs. rotateByTx
  (zero msg) still rotates; rotateByDigest does not, because the digest lands 8 bytes late.

    PQAA_RULES=c1f411a6 python frame/sponsor_sender_wide_eels.py --run-dir DIR     # DIR/plan.json, DIR/eels.json

Needs the patched EELS virtualenv, as lean_account_run.py.
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import lean_account_run as lr  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import rules  # noqa: E402
import sponsor_sender as ss  # noqa: E402
import txid  # noqa: E402

assert rules.RULES == "c1f411a6", "runs on EELS with c1f411a6 rules"
SIGNATURE_ONLY = ("by tx, corrupt recovery proof", "by tx, new key changed after signing")


def make(scheme, tag, p):
    """secp256k1 as sponsor_sender has it; for leanSPHINCS, a 40-byte key at ACCEPT_ALL whose claim msg is 40 bytes."""
    s = ss.Signer("secp256k1", tag, p)
    if scheme == "leanSPHINCS":
        s.verifier, s.limit, s.msg_len = nz.ACCEPT_ALL, 10_000, 40
        s.key, s.size = (txid.keccak(tag.encode()) * 2)[:40], 65
        s._sign = lambda h: txid.keccak(h) * 2 + b"\x01"
    return s


def cases():
    p = ss.Profile("nethermind", pf.CHAIN_ID, fixture="RecoveryFixtureSWide")
    lean = [c for c in ss.CASES if c[0] not in SIGNATURE_ONLY]
    old = bytes.fromhex((ROOT / "out" / "RecoveryFixtureS.hex").read_text().strip())
    control = [("control, RecoveryFixtureS: by tx", [dict(mode="tx", expect="rotated")], old),
               ("control, RecoveryFixtureS: by digest", [dict(mode="digest", expect="unchanged")], old)]
    out = []
    for scheme, cs in (("leanSPHINCS", lean + control), ("secp256k1", ss.CASES)):
        pl = ss.plan(p, make=make, schemes=(scheme,), cases=cs, first=len(out))
        out += pl["cases"]
    pl["cases"] = out
    return pl


def run(a, pl):
    import eels_claim_key as base
    cs = pl["cases"]
    pre = {ss.RELAY: (ss.RELAY_CODE, 0, 0, {}), nz.ACCEPT_ALL: (b"\0", 0, 0, {})}
    for c in cs:
        pre[bytes.fromhex(c["account"][2:])] = (bytes.fromhex(c["code"][2:]), c["nonce"], 0, {i: v for i, v in enumerate(c["initial"]) if v})
        for s in c["sponsors"]:
            pre[bytes.fromhex(s[2:])] = (b"", 0, ss.BAL, {})
    alloc = base.Alloc({base.Address(k): base.Account(code=code, nonce=n, balance=b, storage=st) for k, (code, n, b, st) in pre.items()})
    slots = [int(s, 16) for s in pl["slots"]]
    rows = []
    for i, step in lr.steps(cs):
        res, alloc = lr.eels_block(alloc, [lr.eels_tx(bytes.fromhex(c["txs"][i]["raw"][2:])) for c in step])
        rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
        receipts = iter(res.receipts)
        for j, c in enumerate(step):
            t = c["txs"][i]
            r = dict(label=c["label"], step=i, expect=t["expect"])
            if j in rejected:
                r.update(got="refused", error=rejected[j])
            else:
                status = [int(f.status) for f in next(receipts).frame_receipts]
                r.update(got="rotated" if all(status) else "unchanged" if all(status[:-1]) else "wrong frame failed", frame_status=status)
            acct = alloc.root.get(base.Address(bytes.fromhex(c["account"][2:])))
            st = {int(k): int(v) for k, v in acct.storage.root.items()} if acct else {}
            got = [st.get(s, 0) for s in slots]
            r["ok"] = r["got"] == r["expect"] and got == t["storage"]
            rows.append(r)
            print("ok " if r["ok"] else "BAD", c["label"], i, "|", r["got"], r.get("error") or "", "" if r["ok"] else got)
    (a.run_dir / "eels.json").write_text(json.dumps(dict(client="EELS #4209 @ 23830a199 + frame/eels-patches/", transactions=rows),
                                                    indent=1) + "\n")
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=pathlib.Path, required=True)
    a = ap.parse_args()
    a.run_dir.mkdir(parents=True, exist_ok=True)
    pl = cases()
    (a.run_dir / "plan.json").write_text(json.dumps(pl, indent=1, default=hex) + "\n")
    print(len(pl["cases"]), "cases,", sum(len(c["txs"]) for c in pl["cases"]), "transactions")
    run(a, pl)
