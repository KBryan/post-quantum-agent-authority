#!/usr/bin/env python3
"""leanSPHINCS and LMS transfers on Nethermind with EIPs #12919 (PROOF_FLOOR_GAS_PER_BYTE = 48).

Client and rules: frame/rules.py. By default Nethermind PR #17101 @ cd4c64c9fb (EIP-8141 c1f411a6). With
PQAA_RULES=d2bd6d42, the client of the first run: a local, unpublished merge of NethermindEth/nethermind master 888e47a1 (intrinsic 9,000, protocol
verifier proofs floored at 48) with open PR #17051 @ d0304560 (40-byte SHAKE256 signature hash, length-prefixed
claims, zero-msg HASCLAIM). Together these are the rules of EIP-8141 cb3cde07 that the transactions here meet.
Not cb3cde07: the pool's verify budget is 300,000 (the EIP's MAX_VERIFY_GAS is 100,000).

With PQAA_RULES=1d62dd5e (EIPs #12845 @ 1d62dd5e, which carries master 9d3f9505): leanSPHINCS at lean-sphincs 27c690a,
signed with leansphincs_27c690a.py (a 40-byte key and claim msg, the wide signature hash unpadded, a 6,772-byte
signature, 23,500 gas), and the leanSPHINCS cases of eels_leansphincs.py at 23,500, 23,599 and 23,600. No client
implements it yet, so prepare prints no docker command and the plan is ARITH until a client runs it. Its LMS rows are
not checked against the EELS gas, which was measured under other rules.

    python3 frame/nethermind_proof_floor.py prepare --spaceneth SPACENETH --run-dir DIR   # needs py_lean_pq
    docker run ... (printed)
    python3 frame/nethermind_proof_floor.py run --run-dir DIR [--rpc URL]

prepare signs every transaction and writes DIR/chainspec.json and DIR/plan.json, which holds each expected
outcome and gas [ARITH] before the node sees anything. run writes DIR/nethermind-proof-floor.json [TEST].
"""
import argparse
import csv
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import nethermind_claim_z as nz  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402

IMAGE = None if rules.D1 else rules.pick(rules.IMAGE, "pqaa-nethermind:master-888e47a1-pr17051")
CHAIN_ID = 99  # spaceneth; run() checks it
LEAN = (0x81A3).to_bytes(20, "big")
SECP = (0x81A1).to_bytes(20, "big")
CALLEE = bytes.fromhex("9A9A0000000000000000000000000000000000CC")
CALL68 = bytes.fromhex("a9059cbb") + bytes(12) + nz.RECIPIENT + (1).to_bytes(32, "big")
SIG_E03316DF = 5_646  # leanSPHINCS at lean-sphincs e03316df (EIPs 2a8d5a46 to c1f411a6), as py_lean_pq signs it
# leanSPHINCS as the rules pin it: public key, claim msg, signature, verifier gas
PK, MSG, SIG, LEAN_GAS = (40, 40, 6_772, 23_500) if rules.D1 else (36, 32, SIG_E03316DF, 21_200)
LEAN_LIMIT = LEAN_GAS + 100  # the frame's limit also pays the warm access to the verifier (eels-leansphincs-4175)
INTRINSIC, PER_FRAME, VALUE, FLOOR, PROOF_FLOOR = 9_000, 475, 6_000, 64, 48
EELS = rules.pick(rules.EELS_ROWS, ROOT / "results" / "eels-claim-z-4209-12958-12966" / "claim-key-frames.csv")
K, PER_HASH = 4, 267


def lean_account_code(pk):
    """VERIFY: HASCLAIM(0x81a3, claim) on PK || MSG || pk || 0^MSG copied from the code's tail, then APPROVE(3)."""
    claim = bytes([PK, MSG]) + pk + bytes(MSG)
    n = f"{len(claim):02x}"
    head = bytes.fromhex(f"60{n} 60 1f 6000 39 60{n} 6000 61 81a3 b4 15 60 1a 57 6003 6000 6000 aa 5b 6000 6000 fd"
                         .replace(" ", ""))
    fail = head.index(b"\x5b\x60\x00\x60\x00\xfd")
    head = bytearray(head)
    head[3], head[head.index(b"\x15\x60") + 2] = len(head), fail
    return bytes(head) + claim


def pricing(t):
    """Intrinsic and floor of cb3cde07 (or c3fefb29, whose floor counts 70 bytes per frame plus data), from the frames alone."""
    tokens = content = proof48 = value = 0
    for frame in t.frames:
        mode, _flags, target, _limits, val, data = frame
        content += rules.frame_bytes(frame)
        head = data
        if mode == txid.PROOF:
            end = txid.claim_length(data)
            head = data[:end]
            tokens += 4 * (len(data) - end)
            if target in (LEAN, SECP):
                proof48 += len(data) - end
        tokens += sum(4 if b else 1 for b in head)
        value += VALUE if val and target != t.sender else 0
    base = INTRINSIC + PER_FRAME * len(t.frames) + value
    return dict(frame_bytes=content, proof_bytes_at_48=proof48, intrinsic_without_data=base,
                standard_data_gas=4 * tokens, intrinsic=base + 4 * tokens,
                floor=INTRINSIC + FLOOR * (content - proof48) + PROOF_FLOOR * proof48,
                floor_all_at_64=INTRINSIC + FLOOR * content)


def build(spec):
    """Sign one case; returns (tx, genesis account, extra fields)."""
    n, acct, lim = spec["nonce"], spec["account"], spec["limit"]
    call = spec.get("sender_frame") == "call68"
    last = [txid.SENDER, 0, CALLEE if call else nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 0 if call else 1,
            CALL68 if call else b""]

    def tx(proof, limit):
        frames = [[txid.PROOF, 0, spec["verifier"], [limit, 0], 0, spec["claim"] + proof]]
        if spec.get("extra_contract_proof"):
            frames.append([txid.PROOF, 0, nz.ACCEPT_ALL, [10_000, 0], 0, spec["claim"] + b"\xa5" * SIG])
        frames += [[txid.VERIFY, 3, b"", [spec["verify_limit"], nz.STATE_LIMIT], 0, b""], last]
        return txid.RlpTx(CHAIN_ID, [], n, acct, rules.frames(frames, acct), [nz.MAX_FEE, nz.PRIO], [])

    if spec["scheme"] == "leanSPHINCS":
        h = rules.sig_hash_40(tx(bytes(SIG), lim))
        sig = spec["key"].sign(h if rules.D1 else h[:32] + bytes(4))  # 27c690a: the wide hash; e03316df: 32 + 4 zero
        assert len(sig) == SIG
        if spec.get("corrupt"):
            sig = sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
        return tx(sig, lim), {"balance": hex(10**21), "nonce": hex(n),
                              "code": "0x" + lean_account_code(spec["key"].public_key).hex()}, {}
    key, q, d = spec["key"], spec["q"], spec["design"]
    blank = bytes(len(nz.proof_of(d, key, bytes(key.signature_length()))))
    if lim == "exact":  # count before signing: the first limit that covers the signature it produces
        lim = spec["fixed"]
        while True:
            msg = rules.sig_hash_40(tx(blank, lim))[:32]
            need = spec["fixed"] + PER_HASH * key.chain_hashes(q, msg, key.randomiser(q))
            if need <= lim:
                break
            lim += PER_HASH
    msg = rules.sig_hash_40(tx(blank, lim))[:32]
    cr = key.randomiser(q)
    t = tx(nz.proof_of(d, key, key.sign(q, msg, cr)), lim)
    words = ([nz.pk_hash(key)] if d == "A" else [nz.k0_of(key), key.root]) + [bytes(12) + nz.VERIFIER[d]]
    tail = bytes([0 if d == "A" else 1, 32, 0 if spec["src"] == "storage" else 1, 0])
    e = {"balance": hex(10**21), "nonce": hex(n)}
    if spec["src"] == "storage":
        e.update(code="0x" + (nz.CODE["Z"] + tail).hex(), storage={hex(i): "0x" + w.hex() for i, w in enumerate(words)})
    else:
        e.update(code="0x" + (nz.CODE["Z"] + b"".join(words) + tail).hex())
    return t, e, dict(limit=lim, chain_hashes=key.chain_hashes(q, msg, cr))


def specs():
    if rules.D1:
        import leansphincs_27c690a
        sk = leansphincs_27c690a.SecretKey.from_tag("pqaa-leansphincs-0")
        assert (len(sk.public_key), leansphincs_27c690a.MSG_LEN, leansphincs_27c690a.SIG_LEN) == (PK, MSG, SIG)
    else:
        import py_lean_pq
        sk = py_lean_pq.SphincsSecretKey.from_seed(b"pqaa-leansphincs-0".ljust(32, b"\0"))
    claim = bytes([PK, MSG]) + sk.public_key + bytes(MSG)
    out = []

    def lean(label, expect="included", limit=LEAN_LIMIT, **kw):
        out.append(dict(label=label, scheme="leanSPHINCS", key=sk, claim=claim, verifier=LEAN, limit=limit, nonce=1,
                        verify_limit=6_000, expect=expect, **kw))
    lean("leanSPHINCS transfer")
    lean("leanSPHINCS call, 68 B", sender_frame="call68")
    lean("leanSPHINCS transfer + same-length proof to a contract verifier", extra_contract_proof=True)
    lean(f"leanSPHINCS limit {LEAN_LIMIT - 1:,}", "refused", LEAN_LIMIT - 1)
    lean("leanSPHINCS corrupt signature", "refused", corrupt=True)
    if rules.D1:  # the rest of eels_leansphincs.py's cases: the verifier's own cost is not enough
        lean(f"leanSPHINCS limit {LEAN_GAS:,} (the verifier's cost)", "refused", LEAN_GAS)
        lean(f"leanSPHINCS call, 68 B, limit {LEAN_LIMIT - 1:,}", "refused", LEAN_LIMIT - 1, sender_frame="call68")
    rows = list(csv.DictReader(open(EELS)))
    for lt, ot, name in ((5, 2, "H5/W2"), (6, 2, "H10/W2"), (5, 3, "H5/W4"), (6, 3, "H10/W4")):
        key = nz.make_key(lt, ot)
        for d, src in (("D", "code"), ("A", "storage")):
            sel = [r for r in rows if (r["design"], r["m"], r["h"], r["w"]) ==
                   (d, "32", "5" if lt == 5 else "10", "2" if ot == 2 else "4")]
            fixed = max(int(r["proof_limit_needed"]) - PER_HASH * int(r["chain_hashes"]) for r in sel)
            for n in (2, 3):
                for lim in ("exact", "worst"):
                    e = next(r for r in sel if r["src"] == src and r["nonce"] == str(n) and r["pass"] != "probe")
                    vlim = 1_000 if src == "code" else 5_000  # measured VERIFY: 771 / 4,852
                    ck = nz.claim_key(d, key, n)
                    out.append(dict(label=f"LMS {name} {d} key in {src}, {lim} limit, nonce {n}", scheme="LMS", key=key,
                                    set=name, design=d, src=src, limit_kind=lim, q=K * n + n % K, nonce=n, fixed=fixed,
                                    limit="exact" if lim == "exact" else int(e["proof_limit"]),
                                    claim=bytes([len(ck), 32]) + ck + bytes(32), verifier=nz.VERIFIER[d],
                                    verify_limit=vlim, expect="included", eels=e))
    for i, s in enumerate(out):
        s["account"] = (0x9FA0 << 144 | i + 1).to_bytes(20, "big")
    return out


def prepare(a):
    run_dir = a.run_dir.resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    chain = json.loads(a.spaceneth.read_text())
    chain["name"] = "PqaaProofFloor"
    for eip in nz.EXTRA_TIMESTAMP_EIPS:
        chain["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    acc = chain["accounts"]
    acc.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    for d in "AD":
        acc["0x" + nz.VERIFIER[d].hex()] = {"balance": "0x0", "code": "0x" + nz.VERIFIER_CODE[d].hex()}
    for x in (nz.ACCEPT_ALL, CALLEE):
        acc["0x" + x.hex()] = {"balance": "0x0", "code": "0x00"}
    acc["0x" + nz.RECIPIENT.hex()] = {"balance": "0x1"}
    plan = []
    for s in specs():
        t, entry, extra = build(s)
        acc["0x" + s["account"].hex()] = entry
        p = pricing(t)
        row = dict({k: s[k] for k in ("label", "scheme", "nonce", "limit", "verify_limit", "expect")}, **extra)
        row.update({k: s[k] for k in ("set", "design", "src", "limit_kind", "q") if k in s}, **p)
        if s["expect"] == "included":
            if s["scheme"] == "LMS":  # frame gas measured on EELS; the proof frame is charged its limit
                used = row["limit"] + int(s["eels"]["verify_gas"]) + int(s["eels"]["sender_gas"])
                row["expected_tx_gas"] = max(p["intrinsic"] + used, p["floor"])
                if s["limit_kind"] == "worst" and not rules.D1:  # EELS measured these under other rules
                    row["eels_tx_gas"] = int(s["eels"]["tx_gas"])
                    assert row["expected_tx_gas"] == row["eels_tx_gas"], (s["label"], row)
            else:
                assert p["intrinsic"] + sum(f[3][0] for f in t.frames) < p["floor"]  # floor binds at any frame use
                row["expected_tx_gas"] = p["floor"]
        row.update(raw="0x" + t.encode().hex(), tx_hash=nz.tx_hash(t))
        plan.append(row)
    (run_dir / "chainspec.json").write_text(json.dumps(chain, indent=2) + "\n")
    (run_dir / "plan.json").write_text(json.dumps(plan, indent=1) + "\n")
    print(f"{len(plan)} cases; chain id {int(str(chain['params'].get('chainID', chain['params'].get('networkID'))), 0)}")
    if IMAGE is None:
        print(f"no Nethermind build implements PQAA_RULES={rules.RULES} yet: run the plan on one when it exists")
        return
    print(f"docker run --rm -d --name pqaa-nm-floor -p 127.0.0.1:8547:8545 -v {run_dir}:/pqaa {IMAGE} --config spaceneth "
          "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool")


def run(a):
    client = nz.rpc(a.rpc, "web3_clientVersion", [])["result"]
    assert int(nz.rpc(a.rpc, "eth_chainId", [])["result"], 16) == CHAIN_ID
    rows = json.loads((a.run_dir / "plan.json").read_text())
    for r in rows:
        resp = nz.rpc(a.rpc, "eth_sendRawTransaction", [r.pop("raw")])
        if "error" in resp:
            r.update(got="refused", error=resp["error"].get("message"))
            continue
        r["hash_matches"] = resp["result"] == r["tx_hash"]
        rec = nz.wait_receipt(a.rpc, resp["result"])
        if rec is None:
            r["got"] = "not included"
            continue
        fr = rec["frameReceipts"]
        r.update(got="included", tx_gas=int(rec["gasUsed"], 16), block=int(rec["blockNumber"], 16),
                 frame_gas=[int(f["executionGasUsed"], 16) for f in fr], frame_status=[int(f["status"], 16) for f in fr])
        r["execution_side"] = r["intrinsic"] + sum(r["frame_gas"])
        r["binds"] = "floor" if r["floor"] > r["execution_side"] else "execution"
    for r in rows:
        r["ok"] = r["got"] == r["expect"] and (r["got"] != "included" or (
            r["tx_gas"] == r["expected_tx_gas"] == max(r["floor"], r["execution_side"]) and r["hash_matches"]
            and all(s == 1 for s in r["frame_status"]) and r.get("eels_tx_gas", r["tx_gas"]) == r["tx_gas"]))
    (a.run_dir / "nethermind-proof-floor.json").write_text(json.dumps(dict(client=client, image=IMAGE, cases=rows),
                                                                      indent=1) + "\n")
    print(client)
    for r in rows:
        print("ok " if r["ok"] else "BAD", r["label"], "|", r["got"], r.get("tx_gas", ""), "expected",
              r.get("expected_tx_gas", "-"), "| exec", r.get("execution_side", ""), "floor", r["floor"],
              r.get("binds", ""), r.get("frame_gas", ""), r.get("error", ""))
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--spaceneth", required=True, type=pathlib.Path)
    r = sub.add_parser("run")
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    for x in (p, r):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    prepare(a) if a.cmd == "prepare" else run(a)
