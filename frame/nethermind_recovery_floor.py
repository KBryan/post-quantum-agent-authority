#!/usr/bin/env python3
"""Sponsored recovery on Nethermind with EIPs #12919, on the test-only account yul/RecoveryFixture.yul.

Client and rules: see nethermind_proof_floor.py. Frames of a sponsored recovery:
    0 PROOF   recovery signature (leanSPHINCS, LMS design D or secp256k1) over the signature hash
    1 PROOF   the sponsor EOA's secp256k1 signature over the same hash
    2 VERIFY  the account (balance 0) approves execution
    3 VERIFY  the sponsor (no code: protocol default code) approves payment
    4 SENDER  rotate(key, root), 68 bytes, on the account itself
Unsponsored: frames 0, 2 (approving both) and 4.

Under PQAA_RULES=1d62dd5e leanSPHINCS is lean-sphincs 27c690a (leansphincs_27c690a.py): a 40-byte key and claim msg,
the wide signature hash signed unpadded, a 6,772-byte signature and a 23,600 limit. RecoveryFixture holds any claim in
its code, so it is unchanged. No client implements these rules: prepare writes the plan, check-reference checks it
against #12845's own decoder, hashes and proofs, and run refuses it. The LMS limits come from EELS rows measured under
c1f411a6 and were not re-measured.

    prepare --spaceneth SPACENETH --run-dir DIR;  docker run ... (printed);  run --run-dir DIR
    PQAA_RULES=1d62dd5e: prepare ...;  check-reference --run-dir DIR   (DIR/reference.json)
"""
import argparse
import csv
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402

CODE = bytes.fromhex((ROOT / "out" / "RecoveryFixture.hex").read_text().strip())
SECP_LIMIT, ACCOUNT_VERIFY, SPONSOR_VERIFY = 3_100, 1_000, 3_000
ROTATE_EXEC, ROTATE_STATE = 100_000, 3 * 97_920  # three new slots: n0, floor, the retired tree
NONCE = 2
OLD_KEY, NEW_KEY = nz.make_key(5, 2, "pqaa-op-old"), nz.make_key(5, 2, "pqaa-op-new")
BAL = 10**21

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def padd(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = padd(r, pt)
        pt, k = padd(pt, pt), k >> 1
    return r


class Secp:
    """Test keys only: not constant time, and the nonce is a plain hash."""

    def __init__(self, tag):
        self.d = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") % N
        x, y = mul(self.d)
        self.address = txid.keccak(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:]

    def sign(self, h):
        k = int.from_bytes(hashlib.sha256(self.d.to_bytes(32, "big") + h).digest(), "big") % N
        x, y = mul(k)
        assert x < N
        s, v = pow(k, -1, N) * (int.from_bytes(h, "big") + x * self.d) % N, y & 1
        if s > N // 2:
            s, v = N - s, v ^ 1
        return bytes([v]) + x.to_bytes(32, "big") + s.to_bytes(32, "big")


def secp_claim(address):
    return bytes([32, 32]) + bytes(12) + address + bytes(32)


def lean_spec():
    """leanSPHINCS as the rules pin it. sign takes the 40-byte signature hash."""
    if rules.D1:  # lean-sphincs 27c690a: the wide hash, unpadded
        import leansphincs_27c690a as lean
        sk = lean.SecretKey.from_tag("pqaa-leansphincs-0")
        assert (len(sk.public_key), lean.MSG_LEN, lean.SIG_LEN) == (pf.PK, pf.MSG, pf.SIG)
        return dict(verifier=pf.LEAN, claim=bytes([pf.PK, pf.MSG]) + sk.public_key + bytes(pf.MSG), size=pf.SIG,
                    limit=pf.LEAN_LIMIT, sign=sk.sign)
    import py_lean_pq  # lean-sphincs e03316df: the 32-byte hash and 4 zero bytes
    sk = py_lean_pq.SphincsSecretKey.from_seed(b"pqaa-leansphincs-0".ljust(32, b"\0"))
    return dict(verifier=pf.LEAN, claim=bytes([36, 32]) + sk.public_key + bytes(32), size=pf.SIG_E03316DF, limit=21_300,
                sign=lambda h: sk.sign(h[:32] + bytes(4)))


def specs():
    rec = Secp("pqaa-recovery")
    rows = [r for r in csv.DictReader(open(pf.EELS)) if r["design"] == "D" and r["m"] == "32"]
    schemes = [("secp256k1", dict(verifier=pf.SECP, claim=secp_claim(rec.address), size=65, limit=SECP_LIMIT,
                                  sign=lambda h: rec.sign(h[:32]))),
               ("leanSPHINCS", lean_spec())]
    for ot, name, h, w in ((2, "LMS H10/W2", "10", "2"), (3, "LMS H10/W4", "10", "4")):
        key = nz.make_key(6, ot, "pqaa-recovery")
        sel = [r for r in rows if (r["h"], r["w"]) == (h, w)]
        fixed = max(int(r["proof_limit_needed"]) - pf.PER_HASH * int(r["chain_hashes"]) for r in sel)
        worst = next(int(r["proof_limit"]) for r in sel if r["pass"] != "probe")
        ck, q = nz.claim_key("D", key, NONCE), 8
        base = dict(verifier=nz.VERIFIER["D"], claim=bytes([64, 32]) + ck + bytes(32), size=key.signature_length(),
                    sign=lambda h, key=key, q=q: key.sign(q, h[:32], key.randomiser(q)))
        need = (lambda h, key=key, q=q, fixed=fixed: fixed + pf.PER_HASH * key.chain_hashes(q, h, key.randomiser(q)))
        schemes.append((name + ", exact limit", dict(base, limit=fixed, need=need)))
        schemes.append((name + ", worst-case limit", dict(base, limit=worst)))
    out = []
    for name, s in schemes:
        out.append(dict(s, label=name + ": drained, sponsored", sponsored=True, drained=True, expect="included"))
        out.append(dict(s, label=name + ": funded, self-paid", sponsored=False, drained=False, expect="included"))
        out.append(dict(s, label=name + ": drained, self-paid", sponsored=False, drained=True, expect="refused"))
    for name, s in (schemes[1], schemes[2]):
        out.append(dict(s, label=name + ": sponsor proof by another key", sponsored=True, drained=True,
                        wrong_sponsor=True, expect="refused"))
        out.append(dict(s, label=name + ": corrupt recovery proof", sponsored=True, drained=True, corrupt=True,
                        expect="refused"))
        out.append(dict(s, label=name + ": no sponsor proof", sponsored=True, drained=True, no_sponsor_proof=True,
                        expect="refused"))
    for i, s in enumerate(out):
        s["account"] = (0x9FB0 << 144 | i + 1).to_bytes(20, "big")
        s["sponsor"] = Secp(f"pqaa-sponsor-{i}")
    return out


def build(s):
    sponsor, signer = s["sponsor"], Secp("pqaa-not-the-sponsor") if s.get("wrong_sponsor") else s["sponsor"]
    call = bytes.fromhex("5b0b1d1c") + nz.k0_of(NEW_KEY) + NEW_KEY.root

    def tx(limit, proof, sponsor_proof):
        fr = [[txid.PROOF, 0, s["verifier"], [limit, 0], 0, s["claim"] + proof]]
        if s["sponsored"]:
            if not s.get("no_sponsor_proof"):
                fr.append([txid.PROOF, 0, pf.SECP, [SECP_LIMIT, 0], 0, secp_claim(sponsor.address) + sponsor_proof])
            fr += [[txid.VERIFY, 2, b"", [ACCOUNT_VERIFY, 0], 0, b""],
                   [txid.VERIFY, 1, sponsor.address, [SPONSOR_VERIFY, 0], 0, b""]]
        else:
            fr.append([txid.VERIFY, 3, b"", [ACCOUNT_VERIFY, 0], 0, b""])
        fr.append([txid.SENDER, 0, s["account"], [ROTATE_EXEC, ROTATE_STATE], 0, call])
        return txid.RlpTx(pf.CHAIN_ID, [], NONCE, s["account"], rules.frames(fr, s["account"]), [nz.MAX_FEE, nz.PRIO], [])

    def digest(limit):  # the 40-byte signature hash; a 32-byte claim msg resolves to its first 32 bytes
        return rules.sig_hash_40(tx(limit, bytes(s["size"]), bytes(65)))
    lim = s["limit"]
    while "need" in s and s["need"](digest(lim)[:32]) > lim:
        lim += pf.PER_HASH
    wide = digest(lim)
    h = wide[:32]
    proof = s["sign"](wide)
    assert len(proof) == s["size"]
    if s.get("corrupt"):
        proof = proof[:100] + bytes([proof[100] ^ 1]) + proof[101:]
    return tx(lim, proof, signer.sign(h)), lim


def prepare(a):
    d = a.run_dir.resolve()
    d.mkdir(parents=True, exist_ok=True)
    chain = json.loads(a.spaceneth.read_text())
    chain["name"] = "PqaaRecoveryFloor"
    for eip in nz.EXTRA_TIMESTAMP_EIPS:
        chain["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    acc = chain["accounts"]
    acc.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    acc["0x" + nz.VERIFIER["D"].hex()] = {"balance": "0x0", "code": "0x" + nz.VERIFIER_CODE["D"].hex()}
    plan = []
    for s in specs():
        t, lim = build(s)
        tail = s["verifier"] + s["claim"] + bytes([len(s["claim"])])
        acc["0x" + s["account"].hex()] = {
            "balance": "0x0" if s["drained"] else hex(BAL), "nonce": hex(NONCE), "code": "0x" + (CODE + tail).hex(),
            "storage": {"0x0": "0x" + nz.k0_of(OLD_KEY).hex(), "0x1": "0x" + OLD_KEY.root.hex()}}
        acc["0x" + s["sponsor"].address.hex()] = {"balance": hex(BAL)}
        prefix = sum(f[3][0] for f in t.frames if f[0] in (txid.PROOF, txid.VERIFY))
        plan.append(dict(label=s["label"], expect=s["expect"], sponsored=s["sponsored"], drained=s["drained"],
                         proof_limit=lim, declared_prefix=prefix, account="0x" + s["account"].hex(),
                         sponsor="0x" + s["sponsor"].address.hex(), **pf.pricing(t), tx_hash=nz.tx_hash(t),
                         raw="0x" + t.encode().hex()))
    (d / "chainspec.json").write_text(json.dumps(chain, indent=2) + "\n")
    (d / "plan.json").write_text(json.dumps(plan, indent=1) + "\n")
    print(len(plan), "cases prepared")
    if pf.IMAGE is None:
        print("no Nethermind build implements leanSPHINCS at lean-sphincs 27c690a: plan only")
        return
    print(f"docker run --rm -d --name pqaa-nm-recovery -p 127.0.0.1:8547:8545 -v {d}:/pqaa {pf.IMAGE} --config spaceneth "
          "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool")


def run(a):
    assert not rules.D1, "no Nethermind build implements 1d62dd5e"
    def get(method, *p):
        return int(nz.rpc(a.rpc, method, [*p, "latest"])["result"], 16)
    client = nz.rpc(a.rpc, "web3_clientVersion", [])["result"]
    retired = "0x" + txid.keccak(bytes(16) + OLD_KEY.I + (6).to_bytes(32, "big")).hex()
    want = [int.from_bytes(nz.k0_of(NEW_KEY), "big"), int.from_bytes(NEW_KEY.root, "big"), NONCE + 1, 1, 1]
    rows = json.loads((a.run_dir / "plan.json").read_text())
    for r in rows:
        resp = nz.rpc(a.rpc, "eth_sendRawTransaction", [r.pop("raw")])
        rec = None if "error" in resp else nz.wait_receipt(a.rpc, resp["result"])
        if rec is None:
            r.update(got="refused" if "error" in resp else "not included", error=resp.get("error", {}).get("message"))
            r["ok"] = r["got"] == r["expect"]
            continue
        fr = rec["frameReceipts"]
        r.update(got="included", tx_gas=int(rec["gasUsed"], 16), hash_matches=resp["result"] == r["tx_hash"],
                 frame_gas=[int(f["executionGasUsed"], 16) for f in fr],
                 frame_state_gas=[int(f["stateGasUsed"], 16) for f in fr],
                 frame_status=[int(f["status"], 16) for f in fr])
        state = sum(r["frame_state_gas"])
        r["execution_side"] = r["intrinsic"] + sum(r["frame_gas"])
        r["binds"] = "floor" if r["floor"] > r["execution_side"] else "execution"
        r["charged_if_all_at_64"] = max(r["execution_side"], r["floor_all_at_64"]) + state  # [ARITH]
        paid = int(rec["gasUsed"], 16) * int(rec["effectiveGasPrice"], 16)
        r["sponsor_paid_all"] = BAL - get("eth_getBalance", r["sponsor"]) == (paid if r["sponsored"] else 0)
        r["account_balance_ok"] = get("eth_getBalance", r["account"]) == (0 if r["drained"] else BAL - paid)
        r["rotated"] = [get("eth_getStorageAt", r["account"], x) for x in ("0x0", "0x1", "0x2", "0x5", retired)] == want
        r["ok"] = (r["expect"] == "included" and all(r["frame_status"]) and r["hash_matches"] and r["rotated"]
                   and state == ROTATE_STATE and r["sponsor_paid_all"] and r["account_balance_ok"]
                   and r["tx_gas"] == max(r["execution_side"], r["floor"]) + state)
    (a.run_dir / "nethermind-recovery-floor.json").write_text(
        json.dumps(dict(client=client, image=pf.IMAGE, cases=rows), indent=1) + "\n")
    for r in rows:
        print("ok " if r["ok"] else "BAD", r["label"], "|", r["got"], r.get("tx_gas", ""), "| exec",
              r.get("execution_side", ""), "floor", r["floor"], "at64", r.get("charged_if_all_at_64", ""),
              "prefix", r["declared_prefix"], r.get("binds", ""), r.get("frame_gas", ""), r.get("error") or "",
              "" if r["ok"] else {k: r.get(k) for k in ("rotated", "sponsor_paid_all", "account_balance_ok", "frame_status", "frame_state_gas")})
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")


def check_reference(a):
    """Each transaction of a 1d62dd5e plan against #12845's decoder, hashes and proof checks (treehash_builder.verify_tx).
    That check evaluates leanSPHINCS and secp256k1 proofs and reports any other as failing, so each LMS recovery proof
    (design D, a contract verifier) is checked here instead with lms.verify_hss, RFC 8554's algorithm, over the
    signature hash: the public key is in the claim key. A proof fails only in the cases built to fail one: a corrupt
    recovery proof and a sponsor proof by another key (frame 1). The protocol refuses the other refused cases for
    state the check does not see: an empty account paying for itself, or a sponsor with no proof of its key."""
    assert rules.D1, "the reference is #12845 @ 1d62dd5e"
    import lms
    import treehash_builder as tb
    hashes, tests = ref = tb.reference()
    fails = "the proof does not verify against the reference signature hash"
    rows = []
    for r in json.loads((a.run_dir / "plan.json").read_text()):
        raw = bytes.fromhex(r["raw"][2:])
        tx = tests.frame_transaction(raw)
        s40 = hashes.compute_sig_hash_40(tx)
        want = {"sigHash": "0x" + hashes.compute_sig_hash(tx).hex(), "wideSigHash": "0x" + s40.hex(),
                "txHash": "0x" + hashes.compute_tx_hash(tx).hex()}
        bad = tb.verify_tx(raw, want, ref)
        corrupt, is_lms = r["label"].endswith(": corrupt recovery proof"), r["label"].startswith("LMS")
        expected = [f"frame 0: {fails}"] if corrupt or is_lms else []
        expected += [f"frame 1: {fails}"] if r["label"].endswith(": sponsor proof by another key") else []
        row = dict(label=r["label"], tx_hash=want["txHash"], reference=bad, expected=expected)
        good = want["txHash"] == r["tx_hash"] and bad == expected
        if is_lms:
            f = tx.frames[0]
            key, msg, proof = tb.claim_parts(f.data)
            assert bytes(f.target) == nz.VERIFIER["D"] and len(key) == 64 and msg == bytes(32)
            row["lms_verifies"] = lms.verify_hss((1).to_bytes(4, "big") + key[:56], proof, s40[:32])
            good &= row["lms_verifies"] != corrupt
        row["ok"] = good
        rows.append(row)
        print("ok " if good else "BAD", r["label"], "|", "; ".join(bad) or "passes",
              "" if not is_lms else f"| LMS {'verifies' if row['lms_verifies'] else 'fails'}")
    (a.run_dir / "reference.json").write_text(json.dumps(dict(reference="EIPs #12845 @ 1d62dd5e, treehash_builder.verify_tx; "
                                                              "LMS: lms.verify_hss", cases=rows), indent=1) + "\n")
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p, r, k = sub.add_parser("prepare"), sub.add_parser("run"), sub.add_parser("check-reference")
    p.add_argument("--spaceneth", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    for x in (p, r, k):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    dict(prepare=prepare, run=run)[a.cmd](a) if a.cmd != "check-reference" else check_reference(a)
