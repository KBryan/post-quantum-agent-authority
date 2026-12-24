import json, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
U = dict(ethrex="http://127.0.0.1:32955", nethermind="http://127.0.0.1:32961", nimbus="http://127.0.0.1:32958")
ex = ThreadPoolExecutor(24)
def rpc(k, m, *p):
    r = urllib.request.Request(U[k], json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20))
def every(m, *p): return dict(zip(U, ex.map(lambda k: rpc(k, m, *p), U)))
def strip(r):
    return dict(status=int(r["status"], 16), gasUsed=int(r["gasUsed"], 16), blockHash=r["blockHash"], contract=r.get("contractAddress"), type=r.get("type"),
        logs=[(l["address"].lower(), l["topics"], l["data"]) for l in r["logs"]],
        frames=[dict(status=int(f["status"], 16), gasUsed=f.get("gasUsed")) for f in r.get("frameReceipts") or []])
def receipts(h, secs):
    end = time.time() + secs
    while True:
        g = {k: v.get("result") for k, v in every("eth_getTransactionReceipt", h).items()}
        if all(g.values()) or time.time() > end: return g
        time.sleep(1)
G, CL = 1798153004, "http://127.0.0.1:32965"
def before_ethrex():
    """Return in the first half of a slot whose next slot is proposed by ethrex's validators (0-127)."""
    cl = lambda p: json.load(urllib.request.urlopen(CL + p, timeout=10))["data"]
    while True:
        s = int((time.time() - G) // 6)
        if s >= 16 and time.time() - G - s * 6 < 3:
            d = [x for x in cl(f"/eth/v1/validator/duties/proposer/{(s + 1) // 8}") if int(x["slot"]) == s + 1]
            if d and int(d[0]["validator_index"]) < 128: return
        time.sleep(.3)
