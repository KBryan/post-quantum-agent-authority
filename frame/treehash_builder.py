#!/usr/bin/env python3
"""PqaaLeanAccount transactions for EIPs PR #12845 @ 1d62dd5e, for the devnet of devnet/treehash/.

The cases and signers are those of lean_account_run.py. They run under PQAA_RULES=1d62dd5e, which changes four
things (frame/rules.py):
- every frame target is explicit;
- the signature hash is the SHAKE256/320 tree hash of ssz_transaction(tx), and the transaction hash equals it;
- the floor counts 70 bytes per frame plus its data;
- leanSPHINCS is lean-sphincs 27c690a (leansphincs_27c690a.py): a 40-byte key signs the 40-byte wide signature hash,
  or a rotation digest padded with 8 zero bytes, in 6,772 bytes, verified for 23,500 gas. The account gives a 40-byte
  key a 40-byte claim msg (lean_account_run.WIDE_MSG).
Until 2026-12-21 this was c3fefb29_builder.py, for #12845 @ c3fefb29 (results/c3fefb29-builder/).

TEST KEYS ONLY: every key comes from a public name.

    build --out DIR [--chain-id N]      # DIR/plan.json (preload, then transactions in order), devnet-1-pqaa.yaml
    check --plan DIR/plan.json          # independent check, then controls that must each fail
    send --plan DIR/plan.json --rpc URL # send them in order to a node; DIR/devnet-run.json

`check` uses neither txid.py nor rules.py. It decodes each raw transaction with #12845's own tests.py, hashes it with
its frame_tx_hashes.py (both pinned in upstream/eip-8141-pr12845-1d62dd5e/), and verifies every proof against the
reference signature hash: leanSPHINCS with lean-sphincs' own Python verifier and its own Keccak (no hashlib),
secp256k1 with EELS's recover. It also checks the frame and claim rules that #12845 changed. Then it breaks one thing
at a time and requires the check to notice.

Run with the patched EELS virtualenv (it has execution_testing) and solc 0.8.30, as lean_account_run.py.
"""
import argparse
import importlib
import json
import os
import pathlib
import sys

HEAD = "1d62dd5e"
if os.environ.setdefault("PQAA_RULES", HEAD) != HEAD:
    sys.exit(f"treehash_builder.py builds for PQAA_RULES={HEAD} only")

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import lean_account as la  # noqa: E402
import leansphincs_27c690a as lean  # noqa: E402
import lean_account_run as run  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402

assert rules.C3 and rules.D1
REF = ROOT / "upstream" / f"eip-8141-pr12845-{HEAD}"
CHAIN_ID = 3151908  # ethereum-package's default network_id
ETH = 10**18
VERIFY, SENDER, PROOF, LEAN, SECP = 1, 2, 3, pf.LEAN, pf.SECP
FLAG_BITS = 0x07  # since c3fefb29: flag bits 0 to 2 are defined, 3 and up are reserved (ELIDED_FLAG 0x40 is gone)
APPROVE_PAYMENT, APPROVE_EXECUTION = 0x1, 0x2
NOT_SENDER = "approves execution, but its target is not the sender"  # EIP-8141's static rule; a payer may be anyone


# ------------------------------------------------------------------------------------------------ build

def scenario(chain_id):
    """One account, its whole operational life: transfer, rotation by a sponsor, the old key refused, the new key."""
    w = run.World()
    w.p.chain_id = chain_id
    c = w.case(f"devnet-1: PqaaLeanAccount on #12845 @ {HEAD}")
    c.transfer(w.k1, "ok", what="transfer, operational key 1")
    c.rotate(w.k2, what="rotation to key 2, signed by the recovery key, sent and paid by a sponsor")
    c.transfer(w.k1, "refused", what="transfer, old key 1")
    c.transfer(w.k2, "ok", what="transfer, new key 2")
    return w, c


def eth(wei):
    assert wei % ETH == 0, wei
    return f"{wei // ETH}ETH"


def preload(c):
    """network_params.additional_preloaded_contracts of ethereum-package: the account, its sponsors, the recipient."""
    out = {"0x" + c.account.hex(): dict(
        balance=eth(c.rec["balance"]), code=c.rec["code"], nonce=c.rec["nonce"],
        storage={"0x" + la.word(i).hex(): "0x" + la.word(v).hex() for i, v in enumerate(c.rec["initial"]) if v})}
    for s in c.rec["sponsors"]:
        out[s] = dict(balance=eth(run.START), code="0x", nonce=0, storage={})
    out["0x" + nz.RECIPIENT.hex()] = dict(balance="1ETH", code="0x", nonce=0, storage={})
    return out


def build(a):
    w, c = scenario(a.chain_id)
    txs = []
    for t in c.txs:
        r = txid.RlpTx.decode(bytes.fromhex(t["raw"][2:]))
        s40 = txid.c3_sig_hash_40(r)
        txs.append(dict(what=t["what"], expect=t["expect"], raw=t["raw"], sender="0x" + r.sender.hex(), nonce=txid.num(r.nonce),
                        sigHash="0x" + s40[:32].hex(), wideSigHash="0x" + s40.hex(), txHash="0x" + txid.c3_tx_hash(r).hex(),
                        payloadHash="0x" + txid.c3_payload_hash(r).hex(), slots=t["slots"],
                        intrinsic=t.get("intrinsic"), floor=t.get("floor"), bytes=len(r.encode())))
    plan = dict(rules=f"EIPs#12845 @ {HEAD}", chain_id=a.chain_id, account="0x" + c.account.hex(),
                note="TEST KEYS ONLY", preload=preload(c), transactions=txs)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "plan.json").write_text(json.dumps(plan, indent=1) + "\n")
    (a.out / "preload.json").write_text(json.dumps(plan["preload"]) + "\n")
    base = (ROOT.parent / "devnet" / "treehash" / "devnet-1-treehash.yaml").read_text()
    assert base.count("\nnetwork_params:\n") == 1
    (a.out / "devnet-1-pqaa.yaml").write_text(
        "# devnet-1-treehash.yaml with PqaaLeanAccount, its sponsors and the recipient preloaded (frame/treehash_builder.py).\n"
        + base.replace("\nnetwork_params:\n", "\nnetwork_params:\n  network_id: \"%d\"\n  additional_preloaded_contracts: '%s'\n"
                       % (a.chain_id, json.dumps(plan["preload"])), 1))
    for t in txs:
        print(f"{t['expect']:8} {t['txHash']}  {t['bytes']:>6} B  {t['what']}")
    print(f"wrote {a.out}/plan.json, preload.json and devnet-1-pqaa.yaml (Etan's recipe with the preload)")


# ------------------------------------------------------------------------------------------------ check

def reference():
    sys.path.insert(0, str(REF))
    try:
        hashes = importlib.import_module("frame_tx_hashes")
        tests = importlib.import_module("tests")
    finally:
        sys.path.remove(str(REF))
    assert pathlib.Path(hashes.__file__).parent == REF and pathlib.Path(tests.__file__).parent == REF
    return hashes, tests


def claim_parts(data):
    k, m = data[0], data[1]
    assert 32 <= k <= 64 and 32 <= m <= 64 and len(data) >= 2 + k + m
    return data[2:2 + k], data[2 + k:2 + k + m], data[2 + k + m:]


def recover(msg, proof):
    from ethereum.crypto.elliptic_curve import secp256k1_recover
    from ethereum.crypto.hash import keccak256
    from ethereum_types.numeric import U256
    v, r, s = proof[0], int.from_bytes(proof[1:33], "big"), int.from_bytes(proof[33:65], "big")
    return bytes(keccak256(secp256k1_recover(U256(r), U256(s), U256(v), msg)))[12:]


def verify_tx(raw, want, ref):
    """Problems with one transaction, as strings; an empty list means it passes."""
    hashes, tests = ref
    bad = []
    try:
        tx = tests.frame_transaction(raw)
        s40 = hashes.compute_sig_hash_40(tx)
        sig, txh = hashes.compute_sig_hash(tx), hashes.compute_tx_hash(tx)
    except (AssertionError, ValueError, IndexError, OverflowError) as e:
        return [f"the reference cannot decode or hash it: {type(e).__name__} {e}"]
    if not (tx.fees.max_fee < 2**128 and tx.fees.max_priority_fee_per_gas < 2**128):
        bad.append("a fee field is 2**128 or more")
    for field, got in (("sigHash", sig), ("wideSigHash", s40), ("txHash", txh)):
        if "0x" + got.hex() != want[field]:
            bad.append(f"{field}: plan {want[field][:18]}.., reference 0x{got.hex()[:16]}..")
    for i, f in enumerate(tx.frames):
        if len(f.target) != 20:
            bad.append(f"frame {i}: target of {len(f.target)} bytes")
        if f.flags & ~FLAG_BITS:
            bad.append(f"frame {i}: reserved flag bits {f.flags:#x}")
        if f.flags & APPROVE_EXECUTION and f.target != tx.sender:
            bad.append(f"frame {i}: {NOT_SENDER}")
        if f.mode != PROOF:
            continue
        key, msg, proof = claim_parts(f.data)
        if len(msg) in (32, 40) and msg == bytes(len(msg)):
            msg = s40[:len(msg)]
        if f.target == LEAN:  # 40-byte key and message only, as leansphincs_verifier at 1d62dd5e
            ok = len(key) == lean.PK_LEN and len(msg) == lean.MSG_LEN and len(proof) == lean.SIG_LEN \
                and lean.verify(key, msg, proof, reference=True)
        elif f.target == SECP:
            ok = len(proof) == 65 and len(msg) == 32 and key == bytes(12) + recover(msg, proof)
        else:
            ok = False
        if not ok:
            bad.append(f"frame {i}: the proof does not verify against the reference signature hash")
    return bad


def control_cases(raw, signers):
    """(name, raw bytes, need, allowed): the check must reject each. Any change fails the plan's hashes, so a control
    for one rule names the problem it must produce (need) or must not produce (allowed)."""
    out = []

    def variant(name, fn, need=None, allowed=None):  # skipped where it changes nothing (a control for a proof this transaction lacks)
        t = txid.RlpTx.decode(raw)
        fn(t)
        if t.encode() != raw:
            out.append((name, t.encode(), need, allowed))

    def proof_frames(t):
        return [f for f in t.frames if txid.num(f[0]) == PROOF]

    def flip_proof(t):
        f = proof_frames(t)[0]
        f[5] = f[5][:-1] + bytes([f[5][-1] ^ 1])

    def raise_limit(t):
        f = t.frames[-1]
        f[3] = [txid.num(f[3][0]) + 1, f[3][1]]

    def implicit_target(t):
        next(f for f in t.frames if txid.num(f[0]) == VERIFY)[2] = b""

    def approver_elsewhere(t):  # the execution-approving frame aimed at another account
        next(f for f in t.frames if txid.num(f[1]) & APPROVE_EXECUTION)[2] = nz.RECIPIENT

    def payer_elsewhere(t):  # that frame approving payment only, from another account: a sponsor, which EIP-8141 allows
        f = next(f for f in t.frames if txid.num(f[1]) & APPROVE_EXECUTION)
        f[1], f[2] = APPROVE_PAYMENT, nz.RECIPIENT

    def elided_flag(t):
        f = proof_frames(t)[0]
        f[1] = txid.num(f[1]) | txid.ELIDED_FLAG

    def resign(t, message):
        """Every proof over the transaction re-signed with message(signer, claim msg length)."""
        for f in proof_frames(t):
            key, msg, _ = claim_parts(f[5])
            if msg == bytes(len(msg)):
                f[5] = f[5][:2 + len(key) + len(msg)] + signers[key].sign(message(signers[key], len(msg)))

    def c1_signature(t):  # master c1f411a6's signature hash, at the length each claim asks for
        h = txid.rlp_m2_sig_hash_40(t)
        resign(t, lambda s, n: h[:n])

    def padded_hash(t):  # leanSPHINCS over the 32-byte signature hash padded with zeros (c3fefb29 padded with 4)
        h = txid.c3_sig_hash_40(t)
        resign(t, lambda s, n: h[:32] + bytes(8) if n == 40 else h[:n])

    def short_claim(t):  # each leanSPHINCS claim with a 32-byte msg, as c3fefb29's account built: the verifier refuses it
        for f in proof_frames(t):
            key, msg, proof = claim_parts(f[5])
            if f[2] == LEAN:
                f[5] = bytes([len(key), 32]) + key + msg[:32] + proof

    def big_fee(t):
        t.fees = [2**128, t.fees[1]]

    variant("one bit of a proof flipped", flip_proof)
    variant("the last frame's execution limit raised by one", raise_limit)
    variant("a VERIFY frame with a null target (c1f411a6 encoding)", implicit_target)
    variant("an execution-approving frame that targets another account", approver_elsewhere, need=NOT_SENDER)
    variant("a payment-only VERIFY frame that targets another account (allowed)", payer_elsewhere, allowed=NOT_SENDER)
    variant("ELIDED_FLAG set on a proof frame (c1f411a6 flag)", elided_flag)
    variant("proofs signed over the c1f411a6 signature hash", c1_signature)
    variant("leanSPHINCS over the 32-byte signature hash, zero-padded", padded_hash)
    variant("leanSPHINCS claims with a 32-byte msg", short_claim)
    variant("max_fee of 2**128", big_fee)
    return out


def check(a):
    plan = json.loads(a.plan.read_text())
    ref = reference()
    rows, ok = [], True
    for t in plan["transactions"]:
        bad = verify_tx(bytes.fromhex(t["raw"][2:]), t, ref)
        rows.append(dict(kind="transaction", what=t["what"], ok=not bad, problems=bad))
        ok &= not bad
        print("ok  " if not bad else "BAD ", t["what"], *(f"\n      {b}" for b in bad))

    w, c = scenario(plan["chain_id"])  # the same test keys, for the re-signing control
    signers = {x.key: x for x in (w.k1, w.k2, w.k3, w.rec, *c.sponsors)}
    for t in plan["transactions"][:2]:  # a transfer, and a rotation with two proofs
        for name, broken, need, allowed in control_cases(bytes.fromhex(t["raw"][2:]), signers):
            bad = verify_tx(broken, t, ref)
            good = bool(bad) and (need is None or any(need in b for b in bad)) and not any(allowed and allowed in b for b in bad)
            rows.append(dict(kind="control", what=f"{t['what']}: {name}", ok=good, problems=bad))
            ok &= good
            shown = next((b for b in bad if need in b), bad[0]) if need and bad else bad[0] if bad else "no problem found"
            print("ok  " if good else "MISSED", f"control: {name} ({t['what'][:24]}..)", "->", shown)
    out = a.plan.parent / "check.json"
    out.write_text(json.dumps(dict(plan=str(a.plan.name), reference=str(REF.relative_to(ROOT)), ok=ok, rows=rows), indent=1) + "\n")
    print(("PASS" if ok else "FAIL"), f"{sum(r['ok'] for r in rows)}/{len(rows)}; wrote {out}")
    sys.exit(not ok)


# ------------------------------------------------------------------------------------------------ send

def send(a):
    """Send the plan's transactions in order to a node that runs #12845 @ 1d62dd5e. Checks each outcome, that the node
    reports our transaction hash, and the account's storage after each included transaction."""
    plan = json.loads(a.plan.read_text())
    rows = []
    for t in plan["transactions"]:
        r = nz.rpc(a.rpc, "eth_sendRawTransaction", [t["raw"]])
        row = dict(what=t["what"], expect=t["expect"], txHash=t["txHash"])
        if "error" in r:
            row.update(got="refused", detail=r["error"]["message"])
        else:
            rc = nz.wait_receipt(a.rpc, r["result"])
            fr = rc.get("frameReceipts")
            row.update(nodeHash=r["result"], hashAgrees=r["result"] == t["txHash"],
                       got=run.outcome(int(rc["status"], 16), [int(f["status"], 16) for f in fr] if fr else None),
                       gasUsed=int(rc["gasUsed"], 16))
            slots = [int(nz.rpc(a.rpc, "eth_getStorageAt", [plan["account"], hex(i), "latest"])["result"], 16) for i in range(3)]
            row["slotsAgree"] = slots == [int(x, 16) for x in t["slots"]]
        row["ok"] = row["got"] == t["expect"] and row.get("hashAgrees", True) and row.get("slotsAgree", True)
        rows.append(row)
        print("ok " if row["ok"] else "BAD", t["what"], "|", {k: v for k, v in row.items() if k not in ("what", "ok")})
    client = nz.rpc(a.rpc, "web3_clientVersion", [])["result"]
    (a.plan.parent / "devnet-run.json").write_text(json.dumps(dict(client=client, rows=rows), indent=1) + "\n")
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", type=pathlib.Path, required=True)
    b.add_argument("--chain-id", type=int, default=CHAIN_ID)
    c = sub.add_parser("check")
    c.add_argument("--plan", type=pathlib.Path, required=True)
    s = sub.add_parser("send")
    s.add_argument("--plan", type=pathlib.Path, required=True)
    s.add_argument("--rpc", required=True)
    args = ap.parse_args()
    dict(build=build, check=check, send=send)[args.cmd](args)
