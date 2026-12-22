import json, urllib.request, collections
def rpc(p, m, a):
    r = urllib.request.Request(f"http://127.0.0.1:{p}", json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=a)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20)).get("result")
c = collections.Counter()
for n in range(17, 24):
    for t in rpc(32792, "eth_getBlockByNumber", [hex(n), True])["transactions"]:
        for f in t.get("frames") or []:
            if f.get("mode") == "0x3": c[(f["target"], (len(f["data"])-2)//2)] += 1
print("shared blocks 17-23, proof frames (target, data bytes):", dict(c))
b = rpc(32792, "eth_getBlockByNumber", [hex(24), True])
t = b["transactions"][10]
print("ours, block 24 idx 10:", t["hash"][:14], [(f["mode"], f["target"], (len(f["data"])-2)//2) for f in t["frames"]])
print("frame keys:", list(t["frames"][0].keys()))
