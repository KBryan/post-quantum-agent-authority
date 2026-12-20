#!/usr/bin/env python3
"""Phase 9 stage 6: the claim accounts (PqaaClaimAccountZ, verifiers A and D) on Nethermind.

Client and rules: frame/rules.py. By default Nethermind PR #17101 @ cd4c64c9fb, with the rules of EIP-8141
c1f411a6 and a pool verify budget of 300,000, compared with the rows of results/eels-claim-z-c1f411a6/.
The rest of this header describes the run of 2026-12-18 (PQAA_RULES=d2bd6d42).

Client: NethermindEth/nethermind PR #17051 @ a24e8a9956 (on PR #17037), then open. It implements
EIPs #12931 (length-prefixed claims), #12954 (SHAKE256 signature hash) and #12958 (TXPARAM 0x08/0x10
removed, HASCLAIM resolves a zero msg). Differences from EIP-8141 master d2bd6d42 that this run meets:
FRAME_TX_INTRINSIC_COST 12,000 (master 9,000 since #12966; EELS 4209 also 12,000) and a pool verify
budget of 300,000 (master MAX_VERIFY_GAS 100,000; the config cannot set less). PROOF is mode 3 and the
payload is [chain_id, nonce_keys, nonce, sender, frames, fees, blobs], as in master.

Transactions are encoded and hashed with frame/txid.py (independent of EELS and of the client):
signature hash = shake256(0x06 || rlp(elided), 40), D = its first m bytes; tx hash = master's.

    python3 -I frame/nethermind_claim_z.py chainspec --spaceneth SPACENETH --run-dir DIR   # prints docker run
    python3 -I frame/nethermind_claim_z.py run --run-dir DIR [--rpc http://127.0.0.1:8546]

Expected outcomes are written in plan() before any run. Gas of the controls is compared with the EELS
4209+12958 rows at the same (design, m, key source, H5/W2, nonce 2, leaf 10, declared limit): a proof
frame is charged its full limit and proof bytes are priced by length, so transaction gas does not
depend on the signature, and both run FRAME_TX_INTRINSIC_COST = 12,000.
Writes DIR/chainspec.json (chainspec) and DIR/nethermind-claim-z.json (run). Nothing else.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import rules  # noqa: E402
import txid  # noqa: E402
from lms import LmsKey  # noqa: E402

IMAGE = rules.pick(rules.IMAGE, "pqaa-nethermind:pr17051-a24e8a9")
OUT = ROOT / "out"
CODE = {"Z": bytes.fromhex((OUT / "PqaaClaimAccountZ.hex").read_text().strip()),
        "orig": bytes.fromhex((OUT / "PqaaClaimAccount.hex").read_text().strip())}
VERIFIER_CODE = {d: bytes.fromhex((OUT / f"LmsClaimVerifier{d}.hex").read_text().strip()) for d in "AD"}
VERIFIER = {"A": bytes.fromhex("9B9B0000000000000000000000000000000000A1"),
            "D": bytes.fromhex("9B9B0000000000000000000000000000000000D1")}
ACCEPT_ALL = bytes.fromhex("9B9B0000000000000000000000000000000000FF")  # code STOP: every claim holds
RECIPIENT = bytes.fromhex("9A9A0000000000000000000000000000000000BB")
K = 4
VERIFY_LIMIT = 10_000
SENDER_LIMIT = 30_000
STATE_LIMIT = 400_000
MAX_FEE, PRIO = 10**17, 10**9
EXTRA_TIMESTAMP_EIPS = [7594, 7823, 7825, 7883, 7918, 7934, 7939, 7951,  # Osaka (19_Osaka.cs @ a24e8a9)
                        2780, 7976, 7981, 7708, 7778, 7843, 7928, 7954, 8024, 8037, 8038, 8246, 8282,  # Amsterdam
                        8141]
EELS_ROWS = rules.pick(rules.EELS_ROWS, ROOT / "results" / "eels-claim-z-4209-12958" / "claim-key-frames.csv")


def make_key(lt=5, ot=2, tag="pqaa-frame"):
    t = f"{tag}-{lt}-{ot}".encode()  # eels_claim_key.make_key for the default tag
    return LmsKey(hashlib.sha256(t).digest(), hashlib.sha256(t + b"-id").digest()[:16], lt, ot)


KEY = make_key()
OTHER_KEY = make_key(tag="pqaa-other")


def k0_of(key):
    return key.lms_type.to_bytes(4, "big") + key.ots_type.to_bytes(4, "big") + key.I + bytes(8)


def pk_hash(key):
    return txid.keccak(k0_of(key) + key.root)


def claim_key(design, key, window):
    if design == "A":
        return txid.keccak(pk_hash(key) + window.to_bytes(32, "big"))
    return k0_of(key)[:24] + key.root + window.to_bytes(8, "big")


def proof_of(design, key, sig):
    return k0_of(key) + key.root + sig if design == "A" else sig


def ib(x):
    return x.to_bytes((x.bit_length() + 7) // 8, "big") if x else b""


def plan():
    """Every case, with the outcome expected before any run. Each case has its own account."""
    eels = {}
    for r in csv.DictReader(open(EELS_ROWS)):
        if r["pass"] == "declared_worst_case" and r["h"] == "5" and r["w"] == "2" and r["nonce"] == "2":
            eels[(r["design"], int(r["m"]), r["src"])] = r
    cases, seq = [], 0

    def add(label, group, expect, design="D", m=32, src="storage", code="Z", q=8, window=2, nonce=2,
            limit=200_000, **kw):
        nonlocal seq
        seq += 1
        cases.append(dict(label=label, group=group, expect=expect, design=design, m=m, src=src, code=code, q=q,
                          window=window, nonce=nonce, limit=limit, account=(0x9F9F << 144 | seq).to_bytes(20, "big"),
                          **kw))

    for d in "AD":
        for m in (32, 40):
            for src in ("storage", "code"):
                e = eels[(d, m, src)]
                add(f"control {d} m{m} {src}", "control", "included", d, m, src, q=int(e["q"]),
                    limit=int(e["proof_limit"]), eels=dict(tx_gas=int(e["tx_gas"]), verify_gas=int(e["verify_gas"]),
                                                          proof_frame_gas=int(e["proof_frame_gas"]),
                                                          sender_gas=int(e["sender_gas"])))
        add(f"TXPARAM account {d}", "control", "refused", d, code="orig")  # #12958: TXPARAM 0x08/0x10 halt
    for d in "AD":
        add("q_in_other_window", "negative", "refused", d, q=12, window=2)
        add("claim_for_other_nonce", "negative", "refused", d, q=12, window=3)
        add("corrupt_signature", "negative", "refused", d, corrupt=True)
        add("other_public_key", "negative", "refused", d, signer="other")
        add("accept_all_verifier", "negative", "refused", d, target="accept_all")
        add("zero_key", "negative", "refused", d, header_key="zero")
        add("k_below_32", "negative", "refused", d, header_key="k31")
        add("m_above_64", "negative", "refused", d, m_claim=65)
        add("padded_proof_1_zero_byte", "negative", "refused", d, pad=1)
        # 2 x 140,000 + VERIFY: under the node's 300,000 budget (these signatures need under 99,000 each)
        add("two_proof_frames_same_claim_leaves_8_9", "negative", "included", d, second_leaf=9, limit=140_000)
    # Pool replacement. Expected: Y (same payload, leaf 9) refused as a replacement without a fee bump;
    # Z (fees x1.25, re-signed on leaf 9) replaces X; the fee bump without re-signing is refused.
    add("R1 X: leaf 8", "replace-same-fee", "included")
    add("R1 Y: same payload, leaf 9", "replace-same-fee", "refused", q=9, same_account_as=-1)
    add("R2 X: leaf 8", "replace-fee-bump", "not included")
    add("R2 Z: fees x1.25, leaf 9", "replace-fee-bump", "included", q=9, bump=True, same_account_as=-1)
    add("R3 X: leaf 8", "replace-unsigned-bump", "included")
    add("R3 W: fees x1.25, old proof", "replace-unsigned-bump", "refused", bump=True, stale_proof=True,
        same_account_as=-1)
    if rules.NEW:
        # One transaction hash, two payload hashes: a variant that fails must not block the valid one.
        add("R4 X': corrupt proof, sent first", "variant", "refused", corrupt=True)
        add("R4 X: valid proof, same tx hash", "variant", "included", same_account_as=-1)
        add("ELIDED_FLAG set, complete data", "elided", "refused", elided="flag")
        add("proof stripped (elided form)", "elided", "refused", elided="strip")
    for i, c in enumerate(cases):
        if "same_account_as" in c:
            c["account"] = cases[i + c["same_account_as"]]["account"]
    return cases


def build(c, chain_id):
    """(raw tx, sig hash 40, chain hashes) in master's encoding."""
    d, m = c["design"], c["m"]
    key = OTHER_KEY if c.get("signer") == "other" else KEY
    ck = claim_key(d, key, c["window"])
    if c.get("header_key") == "zero":
        ck = bytes(len(ck))
    elif c.get("header_key") == "k31":
        ck = ck[:31]
    m_claim = c.get("m_claim", m)
    target = ACCEPT_ALL if c.get("target") == "accept_all" else VERIFIER[d]
    plen = len(proof_of(d, key, bytes(key.signature_length()))) + c.get("pad", 0)
    claim = bytes([len(ck), m_claim]) + ck + bytes(m_claim)
    fees = [MAX_FEE * 5 // 4, PRIO * 5 // 4] if c.get("bump") else [MAX_FEE, PRIO]

    def tx(fs, proofs):
        frames = [[txid.PROOF, 0, target, [c["limit"], 0], 0, claim + p] for p in proofs]
        frames += [[txid.VERIFY, 3, b"", [VERIFY_LIMIT, STATE_LIMIT], 0, b""],
                   [txid.SENDER, 0, RECIPIENT, [SENDER_LIMIT, STATE_LIMIT], 1, b""]]
        return txid.RlpTx(chain_id, [], c["nonce"], c["account"], frames, fs, [])

    leaves = [c["q"]] + ([c["second_leaf"]] if "second_leaf" in c else [])
    sign_fees = [MAX_FEE, PRIO] if c.get("stale_proof") else fees
    try:
        sh = rules.sig_hash_40(tx(sign_fees, [bytes(plen)] * len(leaves)))
    except AssertionError:  # malformed claim (zero key, k < 32, m > 64): no signature hash is defined
        sh = bytes(40)
    msg = sh[:min(m_claim, 64)]
    proofs, hashes = [], []
    for q in leaves:
        cr = key.randomiser(q)
        sig = key.sign(q, msg, cr)
        hashes.append(key.chain_hashes(q, msg, cr))
        if c.get("corrupt"):
            sig = bytearray(sig)
            sig[100] ^= 1
            sig = bytes(sig)
        proofs.append(proof_of(d, key, sig) + bytes(c.get("pad", 0)))
    t = tx(fees, proofs)
    if c.get("elided") == "flag":
        t.frames[0][1] |= txid.ELIDED_FLAG
    elif c.get("elided") == "strip":
        t.frames[0] = txid.rlp_m2_elide(t.frames[0])
    return t.encode(), sh, hashes, t


def tx_hash(t):
    try:
        return "0x" + rules.tx_hash(t).hex()
    except AssertionError:
        return None


def account_entry(c):
    d = c["design"]
    words = ([pk_hash(KEY)] if d == "A" else [k0_of(KEY), KEY.root]) + [bytes(12) + VERIFIER[d]]
    tail = bytes([0 if d == "A" else 1, c["m"], 0 if c["src"] == "storage" else 1, 0])
    code = CODE[c["code"]]
    e = {"balance": hex(10**21), "nonce": hex(c["nonce"])}
    if c["src"] == "storage":
        e.update(code="0x" + (code + tail).hex(), storage={hex(i): "0x" + w.hex() for i, w in enumerate(words)})
    else:
        e.update(code="0x" + (code + b"".join(words) + tail).hex())
    return e


def chainspec(spaceneth, run_dir, rpc_port):
    spec = json.loads(spaceneth.read_text())
    spec["name"] = "PqaaClaimZ"
    for eip in EXTRA_TIMESTAMP_EIPS:
        spec["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    acc = spec["accounts"]
    acc.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    for d in "AD":
        acc["0x" + VERIFIER[d].hex()] = {"balance": "0x0", "code": "0x" + VERIFIER_CODE[d].hex()}
    acc["0x" + ACCEPT_ALL.hex()] = {"balance": "0x0", "code": "0x00"}
    acc["0x" + RECIPIENT.hex()] = {"balance": "0x1"}
    for c in plan():
        acc.setdefault("0x" + c["account"].hex(), account_entry(c))
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "chainspec.json").write_text(json.dumps(spec, indent=2) + "\n")
    print(f"docker run --rm -d --name pqaa-nm-claimz -p 127.0.0.1:{rpc_port}:8545 -v {run_dir}:/pqaa {IMAGE} "
          "--config spaceneth --Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 "
          "--JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace")


def rpc(url, method, params):
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                       "params": params}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def wait_receipt(url, h, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        r = rpc(url, "eth_getTransactionReceipt", [h]).get("result")
        if r:
            return r
        time.sleep(0.5)
    return None


def run(url, run_dir):
    client = rpc(url, "web3_clientVersion", [])["result"]
    chain_id = int(rpc(url, "eth_chainId", [])["result"], 16)
    rows = []
    for c in plan():
        raw, sh, hashes, t = build(c, chain_id)
        want = tx_hash(t)
        resp = rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex()])
        row = {k: v for k, v in c.items() if k not in ("account",)}
        row.update(account="0x" + c["account"].hex(), sig_hash_40="0x" + sh.hex(), chain_hashes=hashes,
                   txid_hash=want)
        if "error" in resp:
            row.update(pool="refused", error=resp["error"].get("message"))
        else:
            row.update(pool="admitted", tx_hash=resp["result"], hash_matches_txid=resp["result"] == want)
        rows.append(row)
    for row in rows:
        if row["pool"] != "admitted":
            row["got"] = "refused"
            continue
        r = wait_receipt(url, row["tx_hash"])
        if r is None:
            row["got"] = "not included"
            row["lookup"] = rpc(url, "eth_getTransactionByHash", [row["tx_hash"]]).get("result")
            continue
        fr = r.get("frameReceipts", [])
        row.update(got="included" if int(r["status"], 16) == 1 else "failed", block=int(r["blockNumber"], 16),
                   tx_gas=int(r["gasUsed"], 16), frames=[int(f["executionGasUsed"], 16) for f in fr],
                   frame_status=[int(f["status"], 16) for f in fr])
        got = rpc(url, "eth_getTransactionByHash", [row["tx_hash"]]).get("result") or {}
        row["rpc_hash_equal"] = got.get("hash") == row["txid_hash"]
        if "eels" in row:
            e = row["eels"]
            row["gas_equal_eels"] = (row["tx_gas"] == e["tx_gas"] and row["frames"][1] == e["verify_gas"]
                                     and row["frames"][0] == e["proof_frame_gas"] and row["frames"][2] == e["sender_gas"])
    for row in rows:
        row["ok"] = row["got"] == row["expect"]
    (run_dir / "nethermind-claim-z.json").write_text(json.dumps(dict(client=client, image=IMAGE, chain_id=chain_id,
                                                                     cases=rows), indent=1, default=str) + "\n")
    print(client)
    for r in rows:
        extra = (f"tx {r.get('tx_gas')} frames {r.get('frames')} eels-equal {r.get('gas_equal_eels')}"
                 if r["got"] == "included" else (r.get("error") or ""))
        print(f"{'ok ' if r['ok'] else 'BAD'} {r['group']:22} {r['design']} {r['label']:42} {r['got']:12} {extra}")
    adm = [r for r in rows if r["pool"] == "admitted"]
    print(f"\n{sum(r['ok'] for r in rows)}/{len(rows)} as expected; tx hash = txid's: "
          f"{sum(1 for r in adm if r['hash_matches_txid'])}/{len(adm)}; gas equal to EELS: "
          f"{sum(1 for r in rows if r.get('gas_equal_eels'))}/{sum(1 for r in rows if 'gas_equal_eels' in r)}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chainspec")
    c.add_argument("--spaceneth", required=True, type=pathlib.Path)
    c.add_argument("--run-dir", required=True, type=pathlib.Path)
    c.add_argument("--rpc-port", type=int, default=8546)
    r = sub.add_parser("run")
    r.add_argument("--run-dir", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8546")
    a = ap.parse_args()
    if a.cmd == "chainspec":
        chainspec(a.spaceneth, a.run_dir.resolve(), a.rpc_port)
    else:
        run(a.rpc, a.run_dir.resolve())


if __name__ == "__main__":
    main()
