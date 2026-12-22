#!/usr/bin/env python3
"""Compare two ELs block by block and transaction by transaction. usage: compare.py RPC_A RPC_B
Prints the heads, every block whose hash differs, header fields that differ at the first such block, and for all
transactions present on both chains the receipts that differ. Exits 1 on any difference."""
import collections, json, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor

def rpc(url, m, *p):
    r = urllib.request.Request(url, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(), {"Content-Type": "application/json"})
    d = json.load(urllib.request.urlopen(r, timeout=20))
    if "error" in d: raise RuntimeError(f"{url} {m} {p}: {d['error']}")
    return d["result"]

A, B = sys.argv[1:3]
ex = ThreadPoolExecutor(8)
print("clients:", rpc(A, "web3_clientVersion"), "|", rpc(B, "web3_clientVersion"))
na, nb = (int(rpc(u, "eth_blockNumber"), 16) for u in (A, B))
top = min(na, nb)
ba, bb = (list(ex.map(lambda n: rpc(u, "eth_getBlockByNumber", hex(n), True), range(top + 1))) for u in (A, B))
diff = [n for n in range(top + 1) if ba[n]["hash"] != bb[n]["hash"]]
print(f"heads {na} {nb}; compared blocks 0-{top}; different hashes: {diff or 'none'}")
if diff:
    n = diff[0]
    print("first different block", n)
    for k in sorted(set(ba[n]) | set(bb[n])):
        if k != "transactions" and ba[n].get(k) != bb[n].get(k): print("  ", k, str(ba[n].get(k))[:70], "|", str(bb[n].get(k))[:70])
ta, tb = ({t["hash"]: t for b in bs for t in b["transactions"]} for bs in (ba, bb))
common = [h for h in ta if h in tb]
ra, rb = (list(ex.map(lambda h: rpc(u, "eth_getTransactionReceipt", h), common)) for u in (A, B))
seen, bad = collections.Counter(), 0
frames = lambda r: [(f["status"], f.get("gasUsed")) for f in r.get("frameReceipts") or []]
for h, x, y in zip(common, ra, rb):
    t, d = ta[h], int(y["gasUsed"], 16) - int(x["gasUsed"], 16)
    shape = "/".join(f["mode"] for f in t.get("frames") or [])
    logs = [[(l["address"], l["topics"], l["data"]) for l in r["logs"]] for r in (x, y)]
    differs = d or x["status"] != y["status"] or frames(x) != frames(y) or logs[0] != logs[1]
    bad += bool(differs)
    key = (t["type"], shape, x["status"], y["status"], d); seen[key] += 1
    if differs and seen[key] == 1: print("receipt differs", h, key, "\n   A", frames(x), "\n   B", frames(y))
print(f"transactions A {len(ta)} B {len(tb)} common {len(common)}; receipts that differ: {bad}")
print("type, frame modes, status A, status B, gas B-A:")
for k, v in sorted(seen.items()): print(f"  {v:5}", k)
sys.exit(bool(diff or bad))
