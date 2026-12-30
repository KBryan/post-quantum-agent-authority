#!/usr/bin/env python3
"""Does a higher priority fee put a transaction first? Read from recent blocks (docs/agent-card-freeze-race.md).

For every pair of transactions in a block from different senders, whose tips differ by at least a factor of two, it
counts how often the higher tip comes first. 50% would mean that the tip does not matter. "Close" pairs are at most 20 places apart.
Nothing is sent.   python3 bench/tx_order.py      # under a minute; writes bench/tx-order.json
"""
import concurrent.futures as cf
import json
import pathlib
import subprocess
import time

CHAINS = {
    "base": "https://mainnet.base.org",
    "optimism": "https://mainnet.optimism.io",
    "arbitrum": "https://arbitrum-one-rpc.publicnode.com",
    "ethereum": "https://ethereum-rpc.publicnode.com",
}
SAMPLES, STEP = 60, 97


def rpc(url, *calls):
    body = json.dumps([dict(jsonrpc="2.0", id=i, method=m, params=p) for i, (m, p) in enumerate(calls)])
    for wait in (2, 4, 8, 16, 0):
        p = subprocess.run(["curl", "-s", "-m", "60", "-H", "content-type: application/json", url, "-d", "@-"],
                           input=body, capture_output=True, text=True)
        try:
            out = json.loads(p.stdout)
            if isinstance(out, list) and all(x.get("result") for x in out) and len(out) == len(calls):
                return [x["result"] for x in out]
        except ValueError:
            pass
        time.sleep(wait)
    raise RuntimeError(f"{url}: {p.stdout[:200]}")


def measure(name):
    url = CHAINS[name]
    head = int(rpc(url, ("eth_blockNumber", []))[0], 16) - 5
    n = txs = 0
    pairs, close = [0, 0], [0, 0]
    for i in range(0, SAMPLES, 5):
        for b in rpc(url, *[("eth_getBlockByNumber", [hex(head - k * STEP), True]) for k in range(i, i + 5)]):
            base = int(b["baseFeePerGas"], 16)
            # Leave out deposits and the network's own transactions, which pay no fee.
            t = [(x["from"], int(x["gasPrice"], 16) - base) for x in b["transactions"]
                 if x["type"] in ("0x0", "0x1", "0x2", "0x4") and int(x.get("gasPrice", "0x0"), 16) >= base]
            n, txs = n + 1, txs + len(t)
            for a in range(len(t)):
                for z in range(a + 1, len(t)):
                    (s1, f1), (s2, f2) = t[a], t[z]
                    lo, hi = sorted((f1, f2))
                    if s1 == s2 or hi < 2 * max(lo, 1):
                        continue
                    for c in (pairs, close) if z - a <= 20 else (pairs,):
                        c[0] += f1 > f2
                        c[1] += 1
    r = lambda c: round(c[0] / c[1], 4) if c[1] else None
    return dict(headBlock=head, blocks=n, transactions=txs, pairs=pairs[1], higherTipFirst=r(pairs), closePairs=close[1],
                higherTipFirstClose=r(close))


if __name__ == "__main__":
    with cf.ThreadPoolExecutor(4) as ex:
        out = dict(zip(CHAINS, ex.map(measure, CHAINS)))
    pathlib.Path(__file__).with_name("tx-order.json").write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out.items():
        print(k, json.dumps(v))
