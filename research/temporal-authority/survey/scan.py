#!/usr/bin/env python3
"""Find contracts that emit the ERC-8001 events, and replay their executions with one acceptor's account changed.

  python3 scan.py scan ethereum|base|sepolia|base-sepolia     writes results/scan-<chain>.json (2 to 12 minutes)
  python3 scan.py replay <chain>                              writes results/replay-<chain>.json (under a minute)

Read-only: eth_getLogs, eth_call and lookups on a public RPC, within its published block ranges. No key, no transaction.
The replay runs each recorded execution in the state of the block before it. For each recorded acceptor, it then runs it again with
the acceptor's code replaced by a contract that refuses every ERC-1271 signature, and by one that approves every signature."""
import concurrent.futures as cf, datetime, json, pathlib, sys, time, urllib.request
P = "0xacde37a8bdf1b4e8d860c0bc7761700998c645538e0b0e82d4ddb849408becc9"  # CoordinationProposed(bytes32,address,bytes32,uint256,uint256)
A = "0x4a2ab4d283695ba88a29902489ba60a30360715a4c78d7bbd0d8a32832f2827a"  # CoordinationAccepted(bytes32,address,bytes32,uint256,uint256)
X = "0x043fce3906c170ea7e42dc454dc9505fde973726bf40487d684a5c6ec0baa1d7"  # CoordinationExecuted(bytes32,address,bool,uint256,bytes)
C = "0x8a9a765a352797a4de9716a03da2d64133c867373b5ac29ada8edd7350e94b14"  # CoordinationCancelled(bytes32,address,string,uint8)
NAME = {P: "proposed", A: "accepted", X: "executed", C: "cancelled"}
CHAINS = {"ethereum": ("mainnet", 1500), "base": ("base", 10000), "sepolia": ("sepolia", 1400), "base-sepolia": ("base-sepolia", 90000)}
APPROVES, REFUSES = "0x631626ba7e60e01b5f5260205ff3", "0x5f5f5260205ff3"
START = int(datetime.datetime(2025, 8, 1, tzinfo=datetime.timezone.utc).timestamp())    # ERC-8001 was created on 2 August 2025
OUT = pathlib.Path(__file__).resolve().parent / "results"
mode, chain = sys.argv[1:3]
host, span = CHAINS[chain]


def rpc(method, *params):
    """The result, or {"err": ...} for an error of the call itself. Rate limits and network errors are retried."""
    err = ""
    for i in range(7):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(f"https://{host}.gateway.tenderly.co", body, {"content-type": "application/json", "user-agent": "curl/8"})
        try:
            d = json.load(urllib.request.urlopen(req, timeout=40))
            if "result" in d:
                return d["result"]
            err = d["error"].get("message", "")
            if "revert" in err:
                return {"err": err}
        except Exception as e:
            err = str(e)
        time.sleep(1.5 * 2 ** i if "429" in err or "limit" in err else 1 + i)
    return {"err": "no answer: " + err[:150]}


def scan():
    head = int(rpc("eth_blockNumber"), 16)
    lo, hi = 0, head
    while hi - lo > span:
        mid = (lo + hi) // 2
        if int(rpc("eth_getBlockByNumber", hex(mid), False)["timestamp"], 16) < START:
            lo = mid
        else:
            hi = mid

    def one(a):
        r = rpc("eth_getLogs", {"fromBlock": hex(a), "toBlock": hex(min(a + span - 1, head)), "topics": [[P, A, X, C]]})
        time.sleep(.15)
        return a, r
    found, failed, ranges = {}, [], range(lo, head + 1, span)
    with cf.ThreadPoolExecutor(3) as ex:
        for a, r in ex.map(one, ranges):
            if isinstance(r, dict):
                failed.append([a, r["err"]])
                continue
            for l in r:
                c = found.setdefault(l["address"], {"first": int(l["blockNumber"], 16), "n": {}, "execTx": []})
                n = NAME[l["topics"][0]]
                c["n"][n] = c["n"].get(n, 0) + 1
                c["last"] = int(l["blockNumber"], 16)
                if n == "executed":
                    c["execTx"].append(l["transactionHash"])
    return {"chain": chain, "fromBlock": lo, "toBlock": head, "span": span, "requests": len(ranges), "failed": failed, "contracts": found}


def replay():
    found = json.loads((OUT / f"scan-{chain}.json").read_text())["contracts"]

    def run(tx, block, override=None):
        call = {"from": tx["from"], "to": tx["to"], "data": tx["input"], "value": tx["value"]}
        r = rpc("eth_call", call, hex(block), *([override] if override else []))
        return r["err"] if isinstance(r, dict) else "executes"

    def one(job):
        address, h = job
        tx, receipt = rpc("eth_getTransactionByHash", h), rpc("eth_getTransactionReceipt", h)
        block = int(tx["blockNumber"], 16) - 1
        intent = next(l["topics"][1] for l in receipt["logs"] if l["topics"][0] == X and l["address"] == address)
        logs = [l for a in range(found[address]["first"], block + 1, span)
                for l in rpc("eth_getLogs", {"fromBlock": hex(a), "toBlock": hex(min(a + span - 1, block)), "address": address, "topics": [[A], intent]})]
        rows = []
        for who in sorted({"0x" + l["topics"][2][26:] for l in logs}):
            rows.append({"acceptor": who, "hadCode": rpc("eth_getCode", who, hex(block)) != "0x",
                         "refuses": run(tx, block, {who: {"code": REFUSES}}), "approves": run(tx, block, {who: {"code": APPROVES}})})
        return {"contract": address, "tx": h, "unchanged": run(tx, block), "acceptors": rows}
    with cf.ThreadPoolExecutor(4) as ex:
        return list(ex.map(one, [(a, t) for a, c in found.items() for t in dict.fromkeys(c["execTx"])]))


OUT.mkdir(exist_ok=True)
result = scan() if mode == "scan" else replay()
(OUT / f"{mode}-{chain}.json").write_text(json.dumps(result, indent=1) + "\n")
if mode == "scan":
    print(chain, result["requests"], "ranges,", len(result["failed"]), "failed,", len(result["contracts"]), "contracts")
else:
    for r in result:
        print(r["contract"], r["unchanged"], *[f"| {a['acceptor'][:8]} refuses: {a['refuses']}, approves: {a['approves']}" for a in r["acceptors"]])
