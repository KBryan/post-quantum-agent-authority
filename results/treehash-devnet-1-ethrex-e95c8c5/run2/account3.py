"""Account lifecycle on three clients. usage: account3.py PLAN OUT"""
import sys
from lib import *
plan, rows = json.load(open(sys.argv[1])), []
dest = [["ethrex"], ["ethrex"], ["ethrex", "nethermind"], ["ethrex"]]
for t, to in zip(plan["transactions"], dest):
    before_ethrex()
    res = {k: rpc(k, "eth_sendRawTransaction", t["raw"]) for k in to}
    row = dict(what=t["what"], expect=t["expect"], sent=res)
    if t["expect"] == "refused": row["ok"] = all("error" in r for r in res.values())
    elif not any("result" in r for r in res.values()): row["ok"] = False
    else:
        g = receipts(t["txHash"], 90); s = {k: r and strip(r) for k, r in g.items()}; row["receipts"] = s
        want = [int(x, 16) for x in t["slots"]]
        row["slots"] = {k: [int(rpc(k, "eth_getStorageAt", plan["account"], hex(j), "latest")["result"], 16) for j in range(3)] == want for k in U}
        row["hash"] = all(r.get("result") == t["txHash"] for r in res.values())
        v = list(s.values()); row["agree"] = v[0] == v[1] == v[2]
        row["ok"] = bool(row["hash"] and row["agree"] and v[0] and v[0]["status"] == 1 and all(row["slots"].values()))
        if v[0]: row["block"] = int(next(iter(g.values()))["blockNumber"], 16)
    rows.append(row); print("ok " if row["ok"] else "BAD", json.dumps(row)[:1500], flush=True)
json.dump(rows, open(sys.argv[2], "w"), indent=1); sys.exit(not all(r["ok"] for r in rows))
