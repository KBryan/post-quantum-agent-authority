import json, urllib.request, sys
def rpc(p, m, a):
    r = urllib.request.Request(f"http://127.0.0.1:{p}", json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=a)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20)).get("result")
A, B = 32792, 32796
na, nb = int(rpc(A,"eth_blockNumber",[]),16), int(rpc(B,"eth_blockNumber",[]),16)
print("heads", na, nb)
for n in range(0, max(na, nb)+1):
    ba, bb = rpc(A,"eth_getBlockByNumber",[hex(n),False]), rpc(B,"eth_getBlockByNumber",[hex(n),False])
    f = lambda b: None if b is None else (b["hash"][:12], len(b["transactions"]), b["parentHash"][:12], b.get("stateRoot","")[:12], b["miner"][:8] if b.get("miner") else "")
    mark = "  " if (ba and bb and ba["hash"] == bb["hash"]) else "!!"
    if n >= 15 or mark == "!!": print(mark, n, "N", f(ba), "| E", f(bb))
