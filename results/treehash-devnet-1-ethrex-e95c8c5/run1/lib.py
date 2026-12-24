import json, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
U = dict(ethrex="http://127.0.0.1:32936", nethermind="http://127.0.0.1:32942", nimbus="http://127.0.0.1:32939")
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
