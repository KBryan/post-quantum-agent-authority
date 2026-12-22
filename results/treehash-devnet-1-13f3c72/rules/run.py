#!/usr/bin/env python3
"""Send plan.json (copy a to RPC_A, copy b to RPC_B), stage by stage, and check receipts and state on both clients.
usage: run.py PLAN RPC_A RPC_B OUT"""
import json, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
def rpc(url, m, *p):
    r = urllib.request.Request(url, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20))
plan, U = json.load(open(sys.argv[1])), dict(a=sys.argv[2], b=sys.argv[3])
ex, rows, bad = ThreadPoolExecutor(8), [], 0
builders = {}
def strip(r):
    return dict(status=r["status"], gasUsed=r["gasUsed"], blockHash=r["blockHash"], contract=r.get("contractAddress"),
        logs=[(l["address"], l["topics"], l["data"]) for l in r["logs"]], frames=[{k: v for k, v in f.items() if k in ("status", "gasUsed")} for f in r.get("frameReceipts") or []])
for stage in sorted({c["stage"] for c in plan["cases"]}):
    cs = [c for c in plan["cases"] if c["stage"] == stage]
    if len(sys.argv) > 5:  # beacon API: send everything to RPC_B in the slot before one that B's validators (128-255) propose
        cl = lambda p: json.load(urllib.request.urlopen(sys.argv[5] + p, timeout=10))["data"]
        slot_s = int(cl("/eth/v1/config/spec").get("SECONDS_PER_SLOT", 6)); t0 = int(cl("/eth/v1/beacon/genesis")["genesis_time"])
        while True:
            s = int((time.time() - t0) // slot_s); nxt = [d for d in cl(f"/eth/v1/validator/duties/proposer/{(s + 1) // 8}") if int(d["slot"]) == s + 1]
            if nxt and int(nxt[0]["validator_index"]) >= 128 and time.time() - t0 - s * slot_s < slot_s / 2: break
            time.sleep(.5)
        for c in cs: c["copy_sent_to"] = "b"
    for c, r in zip(cs, ex.map(lambda c: rpc(U[c.get("copy_sent_to", c["copy"])], "eth_sendRawTransaction", c["raw"]), cs)): c["sent"] = r
    end = time.time() + 60
    todo = [c for c in cs if "result" in c["sent"]]
    while time.time() < end and any("got" not in c for c in todo):
        for c in [c for c in todo if "got" not in c]:
            rs = {k: rpc(u, "eth_getTransactionReceipt", c["sent"]["result"]).get("result") for k, u in U.items()}
            if all(rs.values()): c["got"] = {k: strip(r) for k, r in rs.items()}; c["block"] = int(rs["a"]["blockNumber"], 16)
        time.sleep(1)
    for c in cs:
        p = []
        if "got" not in c: p.append(f"not on both clients: {str(c['sent'])[:300]}")
        else:
            g = c["got"]["a"]
            if g != c["got"]["b"]: p.append(f"CLIENTS DIFFER: a={g} b={c['got']['b']}")
            if c["txHash"] and c["sent"]["result"] != c["txHash"]: p.append("tx hash")
            if c["frames"] is not None and [int(f["status"], 16) for f in g["frames"]] != c["frames"]: p.append(f"frames {[f['status'] for f in g['frames']]} want {c['frames']}")
            if c["status"] is not None and int(g["status"], 16) != c["status"]: p.append(f"status {g['status']}")
            logs = [l[2] for l in g["logs"]]
            if c["logs"] is not None and logs != c["logs"]: p.append(f"logs {logs} want {c['logs']}")
            for a, d in c.get("lastlog", {}).items():
                if d not in [l[2] for l in g["logs"] if l[0].lower() == a]: p.append(f"log of {a} missing: {g['logs']}")
            if c["block"] not in builders: builders[c["block"]] = bytes.fromhex(rpc(U["a"], "eth_getBlockByNumber", hex(c["block"]), False)["result"]["extraData"][2:]).decode(errors="replace")
        bad += bool(p); c["problems"] = p; c.pop("raw")
        print("BAD" if p else "ok ", stage, c["copy"], c["name"], "| block", c.get("block"), builders.get(c.get("block")), "| gas", "got" in c and int(c["got"]["a"]["gasUsed"], 16), *(f"\n     {x}" for x in p), flush=True)
head = hex(min(int(rpc(u, "eth_blockNumber")["result"], 16) for u in U.values()))
sb = 0
for s in plan["state"]:
    s["problems"] = []; vals = {}
    for k, u in U.items():
        v = dict(code=rpc(u, "eth_getCode", s["address"], head)["result"], nonce=int(rpc(u, "eth_getTransactionCount", s["address"], head)["result"], 16),
                 balance=int(rpc(u, "eth_getBalance", s["address"], head)["result"], 16),
                 slots={x: rpc(u, "eth_getStorageAt", s["address"], x, head)["result"] for x in s.get("slots", {})}); vals[k] = v
        for f in ("code", "nonce", "balance", "slots"):
            if f in s and s[f] != v[f]: s["problems"].append(f"{k} {f}: {v[f]} want {s[f]}")
    if vals["a"] != vals["b"]: s["problems"].append(f"CLIENTS DIFFER {vals}")
    sb += bool(s["problems"])
    for p in s["problems"]: print("BAD state", s["copy"], s["address"], p)
print(f"transactions {len(plan['cases'])-bad}/{len(plan['cases'])}, state {len(plan['state'])-sb}/{len(plan['state'])} at block {int(head,16)}")
json.dump(dict(cases=plan["cases"], state=plan["state"], builders=builders), open(sys.argv[4], "w"), indent=1)
sys.exit(bool(bad or sb))
