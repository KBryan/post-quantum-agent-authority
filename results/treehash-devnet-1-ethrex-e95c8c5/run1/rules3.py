"""Targeted cases on three clients: copy a to ethrex, copy b to nethermind. usage: rules3.py PLAN OUT"""
import sys
from lib import *
plan, bad, builders = json.load(open(sys.argv[1])), 0, {}
for stage in sorted({c["stage"] for c in plan["cases"]}):
    cs = [c for c in plan["cases"] if c["stage"] == stage]
    for c, r in zip(cs, ex.map(lambda c: rpc(dict(a="ethrex", b="nethermind")[c["copy"]], "eth_sendRawTransaction", c["raw"]), cs)): c["sent"] = r
    end, todo = time.time() + 75, [c for c in cs if "result" in c["sent"]]
    while todo and time.time() < end:
        for c in list(todo):
            g = {k: v.get("result") for k, v in every("eth_getTransactionReceipt", c["sent"]["result"]).items()}
            if all(g.values()): c["got"] = {k: strip(r) for k, r in g.items()}; c["block"] = int(g["ethrex"]["blockNumber"], 16); todo.remove(c)
        time.sleep(1)
    for c in cs:
        p = []
        if "got" not in c: p.append(f"not on all clients: {str(c['sent'])[:300]}")
        else:
            g = c["got"]["nethermind"]
            for k, v in c["got"].items():
                if v != g: p.append(f"DIFFER {k}={v} nethermind={g}")
            if c["txHash"] and c["sent"]["result"] != c["txHash"]: p.append("tx hash")
            if c["frames"] is not None and [f["status"] for f in g["frames"]] != c["frames"]: p.append(f"frames {g['frames']} want {c['frames']}")
            if c["status"] is not None and g["status"] != c["status"]: p.append(f"status {g['status']}")
            logs = [l[2] for l in g["logs"]]
            if c["logs"] is not None and logs != c["logs"]: p.append(f"logs {logs} want {c['logs']}")
            for a, d in c.get("lastlog", {}).items():
                if d not in [l[2] for l in g["logs"] if l[0] == a]: p.append(f"log of {a} missing")
            if c["block"] not in builders: builders[c["block"]] = bytes.fromhex(rpc("nethermind", "eth_getBlockByNumber", hex(c["block"]), False)["result"]["extraData"][2:]).decode(errors="replace")
        bad += bool(p); c["problems"] = p; c.pop("raw")
        print("BAD" if p else "ok ", stage, c["copy"], c["name"][:70], "| block", c.get("block"), builders.get(c.get("block")), *(f"\n     {x[:700]}" for x in p), flush=True)
head = hex(min(int(v["result"], 16) for v in every("eth_blockNumber").values())); sb = 0
def look(s):
    v = {k: dict(code=rpc(k, "eth_getCode", s["address"], head)["result"], nonce=int(rpc(k, "eth_getTransactionCount", s["address"], head)["result"], 16),
        balance=int(rpc(k, "eth_getBalance", s["address"], head)["result"], 16),
        slots={x: "0x" + rpc(k, "eth_getStorageAt", s["address"], x, head)["result"][2:].rjust(64, "0") for x in s.get("slots", {})}) for k in U}
    return [f"{k} {f}: {str(v[k][f])[:200]} want {str(s[f])[:200]}" for k in U for f in ("code", "nonce", "balance", "slots") if f in s and s[f] != v[k][f]] + ([] if v["ethrex"] == v["nethermind"] == v["nimbus"] else [f"DIFFER {str(v)[:600]}"])
from concurrent.futures import ThreadPoolExecutor as T
for s, p in zip(plan["state"], T(8).map(look, plan["state"])):
    s["problems"] = p; sb += bool(p)
    for x in p: print("BAD state", s["copy"], s["address"], x)
print(f"transactions {len(plan['cases'])-bad}/{len(plan['cases'])}, state {len(plan['state'])-sb}/{len(plan['state'])} at block {int(head,16)}")
json.dump(dict(cases=plan["cases"], state=plan["state"], builders=builders), open(sys.argv[2], "w"), indent=1); sys.exit(bool(bad or sb))
