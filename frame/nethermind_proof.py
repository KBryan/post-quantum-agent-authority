"""LMS under EIP-8141 proof frames on Nethermind (branch bogota-devnet-3).

Run with the EELS virtualenv of a forks/bogota checkout (it provides eels_proof.py's imports):
    <eels>/.venv/bin/python frame/nethermind_proof.py chainspec --spaceneth SPACENETH --run-dir DIR
    docker run ... (printed by the command above)
    <eels>/.venv/bin/python frame/nethermind_proof.py run --run-dir DIR [--rpc http://127.0.0.1:8546]

No Nethermind release implements EIP-8141 at d44d2fd4, the revision eels_proof.py runs. The closest
is the bogota-devnet-3 branch (3491aba), which follows EIPs#12714 @ 040e94a4. Two differences
matter to the encoding, and this script writes the transactions as that branch reads them:
- PROOF is frame mode 4 (3 in d44d2fd4), and PROOF_COMMIT_FLAG (0x8) still exists. These proofs
  do not set it, so the signature hash elides each proof to [claim, len], as in d44d2fd4.
- The payload has no nonce_keys field on a plain-nonce transaction (d44d2fd4 reserves an empty
  list). EIP-8250 is left off in the chainspec, so the nonce is a plain nonce, as in d44d2fd4.
The chain enables the EIPs of Nethermind's Eip8141Prototype fork, as nethermind_run.py does.

Transactions, accounts and verifier are those of eels_proof.py (same LMS keys, same Yul). The
proof limits are the bounds EELS derived, read from results/eels-proof-frames.csv: each parameter
set at its p99.99 bound and at its worst case. The signature hash differs from EELS's (the
encoding differs), so the signatures differ too; the gas a signature needs is not compared
signature by signature, but every frame's charge and every transaction's gas is.

Also: the three negative cases of eels_proof.py and a control; W8, whose prefix is far above the
node's 300,000 budget; and two H5/W4 transactions whose declared prefix is exactly 300,000 and
300,001. Nethermind's pool floor is Eip8141Constants.MaxVerifyGas = 300,000, and the config cannot
set a lower budget (it raises lower values to the floor), so a 100k cap is not tested here.

Writes DIR/chainspec.json (chainspec) and DIR/nethermind-proof.json (run). Nothing else.
"""

import argparse
import csv
import json
import pathlib
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_proof as ep  # noqa: E402
from ethereum_rlp import rlp  # noqa: E402

IMAGE = "pqaa-nethermind:devnet3-3491aba"  # built from NethermindEth/nethermind bogota-devnet-3 @ 3491aba
PROOF_MODE = 4  # bogota-devnet-3; d44d2fd4 uses 3
STATE_LIMIT = 400_000  # the execution_testing default eels_proof.py's VERIFY and SENDER frames get
EXTRA_TIMESTAMP_EIPS = [
    7594, 7823, 7825, 7883, 7918, 7934, 7939, 7951,  # Osaka
    2780, 7708, 7778, 7843, 7928, 7954, 7976, 7981, 8024, 8037, 8038, 8246, 8282,  # Amsterdam
    8141,
]  # bogota-devnet-3 Forks/19_Osaka.cs, 25_Amsterdam.cs, Eip8141Prototype.cs; the list of nethermind_run.py
OTS_OF_W = {1: 1, 2: 2, 4: 3, 8: 4}


def ib(x: int) -> bytes:
    return x.to_bytes((x.bit_length() + 7) // 8, "big") if x else b""


def eels_limits() -> dict:
    """(h, w, pass) -> declared proof limit, from the EELS run."""
    out = {}
    with open(ROOT / "results" / "eels-proof-frames.csv") as f:
        for r in csv.DictReader(f):
            if r["pass"] != "probe":
                out[(int(r["h"]), int(r["w"]), r["pass"])] = int(r["proof_limit"])
    return out


def eels_tx_gas() -> dict:
    """(h, w, pass) -> sorted set of the EELS transaction gas values."""
    out = {}
    with open(ROOT / "results" / "eels-proof-frames.csv") as f:
        for r in csv.DictReader(f):
            if r["pass"] != "probe" and r["tx_gas"]:
                out.setdefault((int(r["h"]), int(r["w"]), r["pass"]), set()).add(int(r["tx_gas"]))
    return {k: sorted(v) for k, v in out.items()}


def plan() -> list:
    """Every case: one account each, deterministic, shared by chainspec and run."""
    limits = eels_limits()
    cases = []
    seq = 0

    def add(label, h, w, n, limit, expect, q=None, window=None, corrupt=None, group="measure", pass_=""):
        nonlocal seq
        seq += 1
        lt = 5 if h == 5 else 6
        cases.append(dict(label=label, group=group, pass_=pass_, h=h, w=w, lt=lt, ot=OTS_OF_W[w], nonce=n,
                          q=ep.K * n + (n % ep.K) if q is None else q, window=n if window is None else window,
                          corrupt=corrupt, limit=limit, expect=expect,
                          account=ep.Address(0x9E9E000000000000000000000000000000000000 + seq)))

    def flip(sig):
        s = bytearray(sig)
        s[100] ^= 1
        return bytes(s)

    add("control", 5, 2, 2, 200_000, "included", q=8, window=2, group="negative")
    add("q_in_other_window", 5, 2, 2, 200_000, "refused", q=12, window=2, group="negative")
    add("claim_for_other_nonce", 5, 2, 2, 200_000, "refused", q=12, window=3, group="negative")
    add("corrupt_signature", 5, 2, 2, 200_000, "refused", q=8, window=2, corrupt=flip, group="negative")
    for pass_ in ("declared_p99.99", "declared_worst_case"):
        for h in (5, 10):
            for w in (1, 2, 4):
                for n in (range(1, 8) if h == 5 else range(1, 9)):
                    add(f"H{h}/W{w} n={n}", h, w, n, limits[(h, w, pass_)], "included", pass_=pass_)
    for h in (5, 10):
        add(f"H{h}/W8 worst case", h, 8, 1, limits[(h, 8, "declared_worst_case")], "refused", group="cap",
            pass_="declared_worst_case")
    cap_proof = 300_000 - ep.VERIFY_LIMIT  # the node budget, Eip8141Constants.MaxVerifyGas
    add("H5/W4 prefix 300,000", 5, 4, 1, cap_proof, "included", group="cap")
    add("H5/W4 prefix 300,001", 5, 4, 2, cap_proof + 1, "refused", group="cap")
    return cases


def frame(mode, flags, target, execution, state, value, data):
    return [ib(mode), ib(flags), bytes(target) if target is not None else b"", [ib(execution), ib(state)], ib(value),
            data]


def build(case, chain_id: int) -> tuple:
    """(raw transaction bytes, signature hash, signer) in the bogota-devnet-3 encoding."""
    key = ep.make_key(case["lt"], case["ot"])
    signer = ep.LmsProofSigner(key, case["q"], case["window"], case["corrupt"])
    claim = bytes(signer) + bytes(32)  # zero msg: the canonical signature hash

    def payload(proof_data):
        return [
            ib(chain_id), ib(case["nonce"]), bytes(case["account"]),
            [frame(PROOF_MODE, 0, ep.VERIFIER, case["limit"], 0, 0, proof_data),
             frame(1, 3, None, ep.VERIFY_LIMIT, STATE_LIMIT, 0, b""),
             frame(2, 0, ep.RECIPIENT, ep.SENDER_LIMIT, STATE_LIMIT, 1, b"")],
            [ib(10**17), ib(1)],
            [],
        ]

    sig_hash = ep.keccak(b"\x06" + rlp.encode(payload([claim, ib(signer.signature_length)])))
    proof = bytes(signer.sign_message(sig_hash))
    assert len(proof) == signer.signature_length
    raw = b"\x06" + rlp.encode(payload(claim + proof))
    return raw, sig_hash, signer


def account_entry(case) -> dict:
    key = ep.make_key(case["lt"], case["ot"])
    return {
        "balance": hex(10**21),
        "nonce": hex(case["nonce"]),
        "code": "0x" + ep.ACCOUNT_CODE.hex(),
        "storage": {"0x0": "0x" + ep.pk_hash(key).hex(), "0x1": "0x" + bytes(ep.VERIFIER).rjust(32, b"\0").hex()},
    }


def chainspec(spaceneth: pathlib.Path, run_dir: pathlib.Path, rpc_port: int) -> None:
    spec = json.loads(spaceneth.read_text())
    spec["name"] = "PqaaProofFrames"
    for eip in EXTRA_TIMESTAMP_EIPS:
        spec["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    accounts = spec["accounts"]
    accounts.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    accounts[str(ep.VERIFIER)] = {"balance": "0x0", "code": "0x" + ep.VERIFIER_CODE.hex()}
    accounts[str(ep.RECIPIENT)] = {"balance": "0x1"}
    for c in plan():
        accounts[str(c["account"])] = account_entry(c)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "chainspec.json").write_text(json.dumps(spec, indent=2) + "\n")
    print("wrote", run_dir / "chainspec.json")
    print(f"docker run --rm -d --name pqaa-nm-proof -p 127.0.0.1:{rpc_port}:8545 -v {run_dir}:/pqaa {IMAGE} "
          "--config spaceneth --Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 "
          "--JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace")


def rpc(url: str, method: str, params: list):
    req = urllib.request.Request(
        url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def wait_receipt(url: str, tx_hash: str, timeout: float = 60.0):
    end = time.time() + timeout
    while time.time() < end:
        r = rpc(url, "eth_getTransactionReceipt", [tx_hash]).get("result")
        if r:
            return r
        time.sleep(0.5)
    return None


def nethermind_verifier_gas(url: str, tx_hash: str, limit: int) -> tuple:
    """(entry charge, needed) of the proof frame, from debug_traceTransaction: frame 0 runs from the
    first opcode to the one before the next frame's pc 0 at depth 1."""
    res = rpc(url, "debug_traceTransaction",
              [tx_hash, {"disableStack": True, "disableMemory": True, "disableStorage": True}])["result"]
    logs = res["structLogs"]
    nxt = next(i for i, x in enumerate(logs) if i > 0 and x["depth"] == 1 and x["pc"] == 0)
    first, last = logs[0], logs[nxt - 1]
    assert last["op"] == "STOP", last
    return limit - first["gas"], limit - last["gas"]


def eels_verifier_gas(cases_built) -> dict:
    """Runs each verifier input in EELS: a proof frame with the same key and proof, and msg set
    explicitly to Nethermind's signature hash, so the verifier's calldata is the same bytes.
    The transaction itself then fails in EELS (the account tests EELS's own hash), which does not
    matter: the tracer reads the verifier's gas when it stops. Returns sig_hash -> (entry, needed)."""
    entries, limits = [], {}
    for c, sig_hash, proof in cases_built:
        key = ep.make_key(c["lt"], c["ot"])
        claim_key = ep.claim_key(key, c["window"])
        tx = ep.Transaction(
            chain_id=ep.CHAIN_ID, sender=c["account"], nonce=c["nonce"],
            frames=[ep.Frame.proof(key=claim_key, msg=sig_hash, proof=proof, target=ep.VERIFIER,
                                   gas_limit=c["limit"]),
                    ep.Frame.verify(gas_limit=ep.VERIFY_LIMIT),
                    ep.Frame.sender(target=ep.RECIPIENT, value=1, gas_limit=ep.SENDER_LIMIT)],
            max_fee=10**17, max_priority_fee_per_gas=1)
        tx.sign()
        entries.append((tx, c["account"], c["nonce"], key))
        limits[claim_key + sig_hash] = c["limit"]
    _, _, runs = ep.run_block(entries)
    return {claim[32:]: (limits[claim] - start, limits[claim] - end) for claim, (start, end) in runs.items()}


def run(url: str, run_dir: pathlib.Path) -> None:
    client = rpc(url, "web3_clientVersion", [])["result"]
    chain_id = int(rpc(url, "eth_chainId", [])["result"], 16)  # spaceneth: 99
    eels_gas = eels_tx_gas()
    rows, built = [], {}
    for c in plan():
        raw, sig_hash, signer = build(c, chain_id)
        built[c["label"] + c["pass_"]] = (c, sig_hash, raw)
        t0 = time.perf_counter()
        resp = rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex()])
        ms = (time.perf_counter() - t0) * 1000
        row = {k: c[k] for k in ("label", "group", "pass_", "h", "w", "nonce", "q", "window", "limit", "expect")}
        row.update(account=str(c["account"]), prefix=c["limit"] + ep.VERIFY_LIMIT, chain_hashes=signer.last_hashes,
                   sig_hash="0x" + sig_hash.hex(), send_ms=round(ms, 1))
        if "error" in resp:
            row.update(pool="refused", error=resp["error"].get("message"))
        else:
            row.update(pool="admitted", tx_hash=resp["result"])
        rows.append(row)
    for row in rows:
        if row["pool"] != "admitted":
            row["got"] = "refused"
            continue
        r = wait_receipt(url, row["tx_hash"])
        if r is None:
            row["got"] = "not included"
            continue
        fr = r.get("frameReceipts", [])
        row.update(got="included" if int(r["status"], 16) == 1 else "failed", block=int(r["blockNumber"], 16),
                   tx_gas=int(r["gasUsed"], 16), frames=[int(f["executionGasUsed"], 16) for f in fr],
                   frame_status=[int(f["status"], 16) for f in fr])
        eg = eels_gas.get((row["h"], row["w"], row["pass_"]))
        if eg and row["group"] == "measure":
            row.update(eels_tx_gas=eg, gas_matches_eels=row["tx_gas"] in eg if len(eg) == 1 else
                       min(eg) - 20 <= row["tx_gas"] <= max(eg) + 20)
    # Verifier gas, signature by signature: Nethermind's trace against EELS on the same calldata.
    measured = [r for r in rows if r["group"] == "measure" and r["got"] == "included"]
    for row in measured:
        row["nethermind_entry"], row["nethermind_needed"] = nethermind_verifier_gas(url, row["tx_hash"], row["limit"])
    inputs = []
    for row in measured:
        c, sig_hash, raw = built[row["label"] + row["pass_"]]
        proof = bytes(ep.LmsProofSigner(ep.make_key(c["lt"], c["ot"]), c["q"], c["window"]).sign_message(sig_hash))
        inputs.append((c, sig_hash, proof))
    eels = eels_verifier_gas(inputs)
    for row in measured:
        e = eels.get(bytes.fromhex(row["sig_hash"][2:]))
        row["eels_entry"], row["eels_needed"] = e if e else (None, None)
        row["verifier_gas_equal"] = (row["eels_entry"], row["eels_needed"]) == (row["nethermind_entry"],
                                                                                row["nethermind_needed"])
    for row in rows:
        row["ok"] = row["got"] == row["expect"]
    out = dict(client=client, chain_id=chain_id, image=IMAGE, rpc=url, cases=rows)
    (run_dir / "nethermind-proof.json").write_text(json.dumps(out, indent=1) + "\n")
    print(client)
    for row in rows:
        extra = f"frames {row.get('frames')} tx {row.get('tx_gas')}" if row["got"] == "included" else row.get("error", "")
        print(f"{'ok ' if row['ok'] else 'BAD'} {row['group']:8} {row['pass_']:20} {row['label']:24} "
              f"prefix {row['prefix']:>9,} {row['got']:9} {row['send_ms']:7.1f} ms  {extra}")
    print(f"\n{sum(r['ok'] for r in rows)}/{len(rows)} as expected; "
          f"{sum(1 for r in rows if r.get('gas_matches_eels'))}/{sum(1 for r in rows if 'gas_matches_eels' in r)} "
          "transaction gas equal to EELS; "
          f"{sum(1 for r in rows if r.get('verifier_gas_equal'))}/{len(measured)} verifier gas equal to EELS "
          "on the same calldata")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chainspec")
    c.add_argument("--spaceneth", required=True, type=pathlib.Path)
    c.add_argument("--run-dir", required=True, type=pathlib.Path)
    c.add_argument("--rpc-port", type=int, default=8546)
    r = sub.add_parser("run")
    r.add_argument("--run-dir", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8546")
    args = ap.parse_args()
    if args.cmd == "chainspec":
        chainspec(args.spaceneth, args.run_dir.resolve(), args.rpc_port)
    else:
        run(args.rpc, args.run_dir.resolve())


if __name__ == "__main__":
    main()
