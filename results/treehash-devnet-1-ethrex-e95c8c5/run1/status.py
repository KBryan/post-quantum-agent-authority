"""Heads, and block hashes at the common heights, on all three clients."""
from lib import *
print({k: v["result"] for k, v in every("web3_clientVersion").items()})
h = {k: int(v["result"], 16) for k, v in every("eth_blockNumber").items()}
top = min(h.values()); print("heads", h)
hs = list(ex.map(lambda a: rpc(a[0], "eth_getBlockByNumber", hex(a[1]), False)["result"]["hash"], [(k, n) for n in range(top + 1) for k in U]))
bad = [n for n in range(top + 1) if len(set(hs[3*n:3*n+3])) > 1]
print("blocks 0 -", top, "different:", bad or "none")
if bad: print(dict(zip(U, hs[3*bad[0]:3*bad[0]+3])))
