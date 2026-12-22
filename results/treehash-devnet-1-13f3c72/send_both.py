#!/usr/bin/env python3
"""Send the plan to two ELs and check every outcome on both. usage: send_both.py PLAN RPC_A RPC_B OUT
Transactions 1 and 2 go to A, the retired-key transaction to both while its nonce is current, the last one to B.
Checks: outcome, transaction hash, account storage after each inclusion, identical receipts on both clients."""
import json, sys, time, urllib.request

def rpc(url, m, *p):
    r = urllib.request.Request(url, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20))

plan, urls, rows = json.load(open(sys.argv[1])), dict(A=sys.argv[2], B=sys.argv[3]), []
clients = {k: rpc(u, "web3_clientVersion")["result"] for k, u in urls.items()}
print(clients)

def receipts(h):
    end = time.time() + 90
    while time.time() < end:
        rs = {k: rpc(u, "eth_getTransactionReceipt", h).get("result") for k, u in urls.items()}
        if all(rs.values()): return rs
        time.sleep(1)
    return rs

for i, t in enumerate(plan["transactions"]):
    to = "AB" if t["expect"] == "refused" else "B" if i == len(plan["transactions"]) - 1 else "A"
    nonce = {k: rpc(u, "eth_getTransactionCount", plan["account"], "latest")["result"] for k, u in urls.items()}
    row = dict(what=t["what"], expect=t["expect"], sentTo=[clients[k] for k in to], accountNonce=nonce)
    res = {k: rpc(urls[k], "eth_sendRawTransaction", t["raw"]) for k in to}
    if all("error" in r for r in res.values()):
        row.update(got="refused", detail={k: r["error"]["message"] for k, r in res.items()}, ok=t["expect"] == "refused")
    elif t["expect"] == "refused":
        row.update(got=res, ok=False)
    else:
        h = next(r["result"] for r in res.values()); rs = receipts(h)
        if not all(rs.values()): row.update(got={k: bool(r) for k, r in rs.items()}, detail="no receipt in 90 s", ok=False)
        else:
            per = {k: dict(status=r["status"], frames=[f["status"] for f in r.get("frameReceipts") or []], gasUsed=int(r["gasUsed"], 16),
                           block=int(r["blockNumber"], 16), blockHash=r["blockHash"]) for k, r in rs.items()}
            slots = {k: [int(rpc(u, "eth_getStorageAt", plan["account"], hex(j), "latest")["result"], 16) for j in range(3)] for k, u in urls.items()}
            want = [int(x, 16) for x in t["slots"]]
            row.update(hashAgrees=h == t["txHash"], slotsAgree={k: v == want for k, v in slots.items()}, receipt=per["A"], receiptsAgree=per["A"] == per["B"])
            row["ok"] = row["hashAgrees"] and all(row["slotsAgree"].values()) and row["receiptsAgree"] and per["A"]["status"] == "0x1"
    rows.append(row); print("ok " if row["ok"] else "BAD", json.dumps(row))
json.dump(dict(clients=clients, rows=rows), open(sys.argv[4], "w"), indent=1)
sys.exit(not all(r["ok"] for r in rows))
