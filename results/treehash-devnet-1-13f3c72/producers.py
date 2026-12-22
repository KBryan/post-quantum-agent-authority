import collections, json, sys, urllib.request
def rpc(u, m, *p):
    r = urllib.request.Request(u, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20))["result"]
u, c, ft = sys.argv[1], {}, collections.Counter()
for n in range(16, int(rpc(u,"eth_blockNumber"),16)+1):
    b = rpc(u,"eth_getBlockByNumber",hex(n),True); who = bytes.fromhex(b["extraData"][2:]).decode(errors="replace")
    c.setdefault(who, []).append(n); ft[who] += sum(t["type"]=="0x6" for t in b["transactions"])
print("Heze blocks by producer:", c); print("frame transactions in them:", dict(ft))
print("finalized:", int(rpc(u,"eth_getBlockByNumber","finalized",False)["number"],16))
