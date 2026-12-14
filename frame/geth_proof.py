"""LMS under EIP-8141 proof frames on geth (ethereum/go-ethereum, branch hegota-devnet-0), dev mode.

Run with the EELS virtualenv of a forks/bogota checkout (it provides eels_proof.py's imports):
    geth --dev dumpgenesis > DEV_GENESIS          (the command is printed by `genesis` below)
    <eels>/.venv/bin/python frame/geth_proof.py genesis --dev-genesis DEV_GENESIS --run-dir DIR
    docker run ... init; docker run ... --dev (both printed by the command above)
    <eels>/.venv/bin/python frame/geth_proof.py run --run-dir DIR [--rpc http://127.0.0.1:8547]

geth hegota-devnet-0 @ 94a7e8fa45 follows the encoding of EELS forks/bogota, so the transactions
are written as eels_proof.py writes them (run checks this byte for byte against execution_testing):
- PROOF is frame mode 3 (core/types/tx_frame.go ModeProof); there is no PROOF_COMMIT_FLAG
  (FlagsLimit = 0x8: bits 0-1 approval scope, bit 2 atomic batch).
- The payload is [chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes], with
  nonce_keys an empty list (FrameTx.NonceKeys, reserved, must be empty). nethermind_proof.py has
  no nonce_keys and uses mode 4.
- The signature hash elides each proof to [claim, len(proof)], as in EELS.
- fees = [max_fee, max_priority_fee_per_gas]; max_fee is a total wei budget.

The pool budget is core/txpool/framepool/prefix.go MaxVerifyGas = 100,000, a Go constant: no flag
or config sets it. ClassifyPrefix sums the declared execution limits of the proof frames and every
frame up to the payment-approving VERIFY, and refuses with "frame validation prefix exceeds gas
limit" before any proof is verified. Prefix = proof limit + VERIFY limit (6,000).

Cases (one genesis account each; accounts, verifier and LMS keys of eels_proof.py; limits from
results/eels-proof-frames.csv): every W1, W2 and W4 set at p99.99 and worst case, W8 at worst
case, all expected refused by the 100k budget; H5/W2 at a declared proof limit of 94,000 (prefix
exactly 100,000), expected included, and at 94,001 (prefix 100,001), expected refused; and the
three negative cases of eels_proof.py with a control, at 94,000 as well. A transaction at 94,000
must carry a signature that needs less than 94,000; the H5/W2 signatures are chosen so by varying
max_priority_fee_per_gas (which changes the signature hash) until the chain-hash count, through
the EELS fit of needed gas on chain hashes, leaves at least MARGIN gas. That is grinding over a fee
field, which PQAA spec §3.3 does not cover; it is test-only, to place a transaction at the boundary.

Included transactions are re-run in EELS: the same bytes (chain id 1337), from the same pre-state,
and the transaction gas and per-frame gas are compared; the verifier's gas is read on geth with
debug_traceTransaction (as nethermind_proof.py does on Nethermind) and compared with EELS's tracer.

Writes DIR/genesis.json (genesis) and DIR/geth-proof.json (run). Nothing else.
"""

import argparse
import csv
import json
import pathlib
import statistics
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_proof as ep  # noqa: E402
from ethereum_rlp import rlp  # noqa: E402

GETH_COMMIT = "94a7e8fa45a739957559a82d39a26afea4389969"  # ethereum/go-ethereum hegota-devnet-0
IMAGE = "pqaa-geth:hegota-devnet-0-94a7e8f"  # docker build of the repo's Dockerfile at GETH_COMMIT
PROOF_MODE = 3  # core/types/tx_frame.go ModeProof
STATE_LIMIT = 400_000  # the execution_testing default eels_proof.py's VERIFY and SENDER frames get
MAX_VERIFY_GAS = 100_000  # core/txpool/framepool/prefix.go
MAX_FEE = 10**17
CHAIN_ID = 1337  # geth --dev
BOUNDARY_PROOF = MAX_VERIFY_GAS - ep.VERIFY_LIMIT  # 94,000: prefix exactly 100,000
MARGIN = 1_000  # gas a ground signature leaves under its limit, by the EELS fit
OTS_OF_W = {1: 1, 2: 2, 4: 3, 8: 4}


def ib(x: int) -> bytes:
    return x.to_bytes((x.bit_length() + 7) // 8, "big") if x else b""


def eels_rows() -> list:
    with open(ROOT / "results" / "eels-proof-frames.csv") as f:
        return [{k: v.strip() for k, v in r.items()} for r in csv.DictReader(f)]


def eels_limits() -> dict:
    """(h, w, pass) -> declared proof limit, from the EELS run."""
    return {(int(r["h"]), int(r["w"]), r["pass"]): int(r["proof_limit"]) for r in eels_rows() if r["pass"] != "probe"}


def needed_fit(h: int, w: int) -> tuple:
    """(a, b, max residual) of needed = a + b * chain_hashes over the EELS probe rows."""
    pts = [(int(r["chain_hashes"]), int(r["proof_limit_needed"])) for r in eels_rows()
           if r["pass"] == "probe" and (int(r["h"]), int(r["w"])) == (h, w)]
    mx, my = statistics.fmean(x for x, _ in pts), statistics.fmean(y for _, y in pts)
    b = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
    a = my - b * mx
    return a, b, max(abs(y - (a + b * x)) for x, y in pts)


def frame(mode, flags, target, execution, state, value, data):
    return [ib(mode), ib(flags), bytes(target) if target is not None else b"", [ib(execution), ib(state)], ib(value),
            data]


def payload(case, chain_id, proof_data):
    return [
        ib(chain_id), [], ib(case["nonce"]), bytes(case["account"]),
        [frame(PROOF_MODE, 0, ep.VERIFIER, case["limit"], 0, 0, proof_data),
         frame(1, 3, None, ep.VERIFY_LIMIT, STATE_LIMIT, 0, b""),
         frame(2, 0, ep.RECIPIENT, ep.SENDER_LIMIT, STATE_LIMIT, 1, b"")],
        [ib(MAX_FEE), ib(case["tip"])],
        [],
    ]


def signer_of(case):
    return ep.LmsProofSigner(ep.make_key(case["lt"], case["ot"]), case["q"], case["window"], case["corrupt"])


def sig_hash_of(case, chain_id) -> bytes:
    signer = signer_of(case)
    claim = bytes(signer) + bytes(32)  # zero msg: the canonical signature hash
    return ep.keccak(b"\x06" + rlp.encode(payload(case, chain_id, [claim, ib(signer.signature_length)])))


def build(case, chain_id: int) -> tuple:
    """(raw transaction bytes, signature hash, signer) in the hegota-devnet-0 encoding."""
    signer = signer_of(case)
    claim = bytes(signer) + bytes(32)
    sig_hash = sig_hash_of(case, chain_id)
    proof = bytes(signer.sign_message(sig_hash))
    assert len(proof) == signer.signature_length
    return b"\x06" + rlp.encode(payload(case, chain_id, claim + proof)), sig_hash, signer


def grind(case, chain_id) -> None:
    """Sets case["tip"] to the smallest tip >= 1 whose signature, by the EELS fit, needs at most
    limit - MARGIN. Records the chain hashes and the estimate."""
    a, b, resid = needed_fit(case["h"], case["w"])
    key = ep.make_key(case["lt"], case["ot"])
    c = key.randomiser(case["q"])
    for tip in range(1, 10_000):
        case["tip"] = tip
        hashes = key.chain_hashes(case["q"], sig_hash_of(case, chain_id), c)
        est = a + b * hashes + resid
        if est <= case["limit"] - MARGIN:
            case["ground"] = dict(tip=tip, chain_hashes=hashes, est_needed_upper=round(est))
            return
    raise RuntimeError("no tip found")


def plan(chain_id: int = CHAIN_ID, ground: bool = True) -> list:
    """Every case: one account each, deterministic, shared by genesis and run."""
    limits = eels_limits()
    cases = []
    seq = 0

    def add(label, h, w, n, limit, expect, q=None, window=None, corrupt=None, group="measure", pass_="",
            grind_=False):
        nonlocal seq
        seq += 1
        lt = 5 if h == 5 else 6
        c = dict(label=label, group=group, pass_=pass_, h=h, w=w, lt=lt, ot=OTS_OF_W[w], nonce=n,
                 q=ep.K * n + (n % ep.K) if q is None else q, window=n if window is None else window,
                 corrupt=corrupt, limit=limit, expect=expect, tip=1, ground=None,
                 account=ep.Address(0x9F9F000000000000000000000000000000000000 + seq))
        if grind_ and ground:
            grind(c, chain_id)
        cases.append(c)

    def flip(sig):
        s = bytearray(sig)
        s[100] ^= 1
        return bytes(s)

    bp = BOUNDARY_PROOF
    add("control", 5, 2, 2, bp, "included", q=8, window=2, group="negative", grind_=True)
    add("q_in_other_window", 5, 2, 2, bp, "refused", q=12, window=2, group="negative", grind_=True)
    add("claim_for_other_nonce", 5, 2, 2, bp, "refused", q=12, window=3, group="negative", grind_=True)
    add("corrupt_signature", 5, 2, 2, bp, "refused", q=8, window=2, corrupt=flip, group="negative", grind_=True)
    for pass_ in ("declared_p99.99", "declared_worst_case"):
        for h in (5, 10):
            for w in (1, 2, 4):
                for n in (range(1, 8) if h == 5 else range(1, 9)):
                    add(f"H{h}/W{w} n={n}", h, w, n, limits[(h, w, pass_)], "refused", pass_=pass_)
    for h in (5, 10):
        add(f"H{h}/W8 worst case", h, 8, 1, limits[(h, 8, "declared_worst_case")], "refused", group="cap",
            pass_="declared_worst_case")
    for n in range(1, 4):
        add(f"H5/W2 prefix 100,000 n={n}", 5, 2, n, bp, "included", group="cap", grind_=True)
    add("H5/W2 prefix 100,001", 5, 2, 4, bp + 1, "refused", group="cap", grind_=True)
    return cases


def account_entry(case) -> dict:
    key = ep.make_key(case["lt"], case["ot"])
    return {
        "balance": hex(10**21),
        "nonce": hex(case["nonce"]),
        "code": "0x" + ep.ACCOUNT_CODE.hex(),
        "storage": {"0x" + "00" * 32: "0x" + ep.pk_hash(key).hex(),
                    "0x" + "00" * 31 + "01": "0x" + bytes(ep.VERIFIER).rjust(32, b"\0").hex()},
    }


def genesis(dev_genesis: pathlib.Path, run_dir: pathlib.Path, rpc_port: int) -> None:
    g = json.loads(dev_genesis.read_text())
    alloc = g["alloc"]
    alloc[str(ep.VERIFIER)] = {"balance": "0x0", "code": "0x" + ep.VERIFIER_CODE.hex()}
    alloc[str(ep.RECIPIENT)] = {"balance": "0x1"}
    for c in plan(ground=False):
        alloc[str(c["account"])] = account_entry(c)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "genesis.json").write_text(json.dumps(g, indent=1) + "\n")
    print("wrote", run_dir / "genesis.json")
    vol = f"-v {run_dir}:/pqaa:ro -v pqaa-geth-proof-data:/data"  # chain data in a docker volume
    print(f"docker run --rm {vol} {IMAGE} --datadir /data init /pqaa/genesis.json")
    print(f"docker run --rm -d --name pqaa-geth-proof -p 127.0.0.1:{rpc_port}:8545 {vol} {IMAGE} --dev "
          "--datadir /data --http --http.addr 0.0.0.0 --http.vhosts '*' --http.api eth,net,web3,txpool,debug")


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


def geth_verifier_gas(url: str, tx_hash: str, limit: int) -> tuple:
    """(entry charge, needed) of the proof frame, from debug_traceTransaction: frame 0 runs from the
    first opcode to the one before the next frame's pc 0 at depth 1."""
    res = rpc(url, "debug_traceTransaction",
              [tx_hash, {"disableStack": True, "disableMemory": True, "disableStorage": True}])["result"]
    logs = res["structLogs"]
    nxt = next(i for i, x in enumerate(logs) if i > 0 and x["depth"] == 1 and x["pc"] == 0)
    first, last = logs[0], logs[nxt - 1]
    assert last["op"] == "STOP", last
    return limit - first["gas"], limit - last["gas"]


def eels_case(case, chain_id, raw):
    """The same transaction in execution_testing; asserts it encodes to the bytes sent to geth."""
    signer = signer_of(case)
    tx = ep.Transaction(
        chain_id=chain_id, sender=case["account"], nonce=case["nonce"],
        frames=[ep.Frame.proof(signer, target=ep.VERIFIER, gas_limit=case["limit"]),
                ep.Frame.verify(gas_limit=ep.VERIFY_LIMIT),
                ep.Frame.sender(target=ep.RECIPIENT, value=1, gas_limit=ep.SENDER_LIMIT)],
        max_fee=MAX_FEE, max_priority_fee_per_gas=case["tip"])
    tx.sign()
    same = bytes(tx.rlp()) == raw
    return tx, signer, same


def run(url: str, run_dir: pathlib.Path) -> None:
    client = rpc(url, "web3_clientVersion", [])["result"]
    chain_id = int(rpc(url, "eth_chainId", [])["result"], 16)
    rows, built = [], {}
    for c in plan(chain_id):
        raw, sig_hash, signer = build(c, chain_id)
        built[c["label"] + c["pass_"]] = (c, raw)
        t0 = time.perf_counter()
        resp = rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex()])
        ms = (time.perf_counter() - t0) * 1000
        row = {k: c[k] for k in ("label", "group", "pass_", "h", "w", "nonce", "q", "window", "limit", "expect",
                                 "tip", "ground")}
        row.update(account=str(c["account"]), prefix=c["limit"] + ep.VERIFY_LIMIT, chain_hashes=signer.last_hashes,
                   sig_hash="0x" + sig_hash.hex(), raw_bytes=len(raw), send_ms=round(ms, 1))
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
                   frames_state=[int(f["stateGasUsed"], 16) for f in fr],
                   frame_status=[int(f["status"], 16) for f in fr])
    # Every transaction against execution_testing's encoding; included ones re-run in EELS.
    ep.CHAIN_ID = chain_id
    for row in rows:
        c, raw = built[row["label"] + row["pass_"]]
        tx, _, same = eels_case(c, chain_id, raw)
        row["same_bytes_as_eels"] = same
        if row["got"] != "included":
            continue
        receipts, rejected, runs = ep.run_block([(tx, c["account"], c["nonce"], ep.make_key(c["lt"], c["ot"]))])
        if 0 in rejected:
            row.update(eels_status="rejected", eels_error=rejected[0])
            continue
        er, gas = receipts[0]
        start, end = next(iter(runs.values()))
        row.update(eels_status="included", eels_tx_gas=gas,
                   eels_frames=[int(f.gas_used) for f in er.frame_receipts],
                   eels_entry=c["limit"] - start, eels_verifier_gas=start - end, eels_needed=c["limit"] - end)
        row["gas_matches_eels"] = gas == row["tx_gas"]
        row["frames_match_eels"] = row["eels_frames"] == row["frames"]
        row["geth_entry"], row["geth_needed"] = geth_verifier_gas(url, row["tx_hash"], c["limit"])
        row["verifier_gas_equal"] = (row["geth_entry"], row["geth_needed"]) == (row["eels_entry"], row["eels_needed"])
    for row in rows:
        row["ok"] = row["got"] == row["expect"]
    out = dict(client=client, geth_commit=GETH_COMMIT, image=IMAGE, chain_id=chain_id, rpc=url,
               max_verify_gas=MAX_VERIFY_GAS, cases=rows)
    (run_dir / "geth-proof.json").write_text(json.dumps(out, indent=1) + "\n")
    print(client)
    for row in rows:
        extra = (f"frames {row.get('frames')} tx {row.get('tx_gas')} eels {row.get('eels_tx_gas')} "
                 f"needed geth {row.get('geth_needed')} eels {row.get('eels_needed')}" if row["got"] == "included" else row.get("error", ""))
        print(f"{'ok ' if row['ok'] else 'BAD'} {row['group']:8} {row['pass_']:20} {row['label']:26} "
              f"prefix {row['prefix']:>9,} {row['got']:9} {row['send_ms']:7.1f} ms  {extra}")
    inc = [r for r in rows if r["got"] == "included"]
    print(f"\n{sum(r['ok'] for r in rows)}/{len(rows)} as expected; "
          f"{sum(r['same_bytes_as_eels'] for r in rows)}/{len(rows)} byte-identical to execution_testing; "
          f"{sum(1 for r in inc if r.get('gas_matches_eels'))}/{len(inc)} included with EELS's gas; "
          f"{sum(1 for r in inc if r.get('frames_match_eels'))}/{len(inc)} with EELS's frame gas; "
          f"{sum(1 for r in inc if r.get('verifier_gas_equal'))}/{len(inc)} with EELS's verifier gas")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("genesis")
    g.add_argument("--dev-genesis", required=True, type=pathlib.Path,
                   help=f"output of: docker run --rm {IMAGE} --dev dumpgenesis")
    g.add_argument("--run-dir", required=True, type=pathlib.Path)
    g.add_argument("--rpc-port", type=int, default=8547)
    r = sub.add_parser("run")
    r.add_argument("--run-dir", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    args = ap.parse_args()
    if args.cmd == "genesis":
        genesis(args.dev_genesis, args.run_dir.resolve(), args.rpc_port)
    else:
        run(args.rpc, args.run_dir.resolve())


if __name__ == "__main__":
    main()
