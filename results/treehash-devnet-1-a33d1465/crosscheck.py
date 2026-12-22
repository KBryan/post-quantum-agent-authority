#!/usr/bin/env python3
"""After treehash_builder.py send against one EL, ask a second EL whether it agrees: each included tx's receipt
(status, gasUsed, block hash), the account's storage, and the head block hash at a common height.
usage: crosscheck.py PLAN RUN_JSON RPC_A RPC_B"""
import json, sys, urllib.request

def rpc(url, m, p):
    req = urllib.request.Request(url, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=20))

plan, run, a, b = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3], sys.argv[4]
ok = True
for row in run["rows"]:
    h = row.get("nodeHash")
    if not h:
        print("skip (not included):", row["what"]); continue
    ra, rb = rpc(a, "eth_getTransactionReceipt", [h])["result"], rpc(b, "eth_getTransactionReceipt", [h]).get("result")
    same = rb is not None and all(ra.get(k) == rb.get(k) for k in ("status", "gasUsed", "blockHash", "blockNumber"))
    fa, fb = ra.get("frameReceipts"), (rb or {}).get("frameReceipts")
    print("ok " if same else "BAD", row["what"], "| A", ra["status"], int(ra["gasUsed"], 16), ra["blockNumber"],
          "| B", rb and (rb["status"], int(rb["gasUsed"], 16), rb["blockNumber"]), "| frames A/B", fa is not None, fb is not None)
    ok &= same
sa = [rpc(a, "eth_getStorageAt", [plan["account"], hex(i), "latest"])["result"] for i in range(3)]
sb = [rpc(b, "eth_getStorageAt", [plan["account"], hex(i), "latest"])["result"] for i in range(3)]
print("ok " if sa == sb else "BAD", "account storage", sa == sb)
ok &= sa == sb
na, nb = int(rpc(a, "eth_blockNumber", [])["result"], 16), int(rpc(b, "eth_blockNumber", [])["result"], 16)
n = min(na, nb)
ha = rpc(a, "eth_getBlockByNumber", [hex(n), False])["result"]["hash"]
hb = rpc(b, "eth_getBlockByNumber", [hex(n), False])["result"]["hash"]
print("ok " if ha == hb else "BAD", f"block {n} hash", ha[:18], hb[:18])
ok &= ha == hb
print("clients:", rpc(a, "web3_clientVersion", [])["result"], "|", rpc(b, "web3_clientVersion", [])["result"])
print("AGREE" if ok else "DISAGREE")
sys.exit(not ok)
