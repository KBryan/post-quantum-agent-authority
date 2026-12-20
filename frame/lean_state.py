#!/usr/bin/env python3
"""Writes the chain state that `pqaa-lean sign --state` needs, from a node's JSON-RPC. Standard library only.

    python3 frame/lean_state.py --rpc URL --account 0xA > state.json

The signer is offline and trusts this file, so ask a node you run. docs/lean-recovery-signer.md lists what a wrong one can do.
"""
import argparse
import json
import urllib.request


def fetch(url, account, final_tag="finalized"):
    def rpc(method, *params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        rq = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(rq, timeout=30) as r:
            out = json.load(r)
        if out.get("error") or out.get("result") is None:
            raise SystemExit(f"{method}: {out.get('error', 'no result')}")
        return out["result"]

    def slot(i, number):
        return "0x" + rpc("eth_getStorageAt", account, hex(i), number)[2:].zfill(64)

    # The final block first: it cannot then be ahead of the head. Everything else is read at one of the two blocks.
    final, head = (rpc("eth_getBlockByNumber", tag, False) for tag in (final_tag, "latest"))
    state = dict(chainId=int(rpc("eth_chainId"), 16), account=account.lower(), code=rpc("eth_getCode", account, head["number"]),
                 slot0=slot(0, head["number"]), slot1=slot(1, head["number"]))
    for name, b in ("head", head), ("finalized", final):
        state[name] = dict(number=int(b["number"], 16), timestamp=int(b["timestamp"], 16), slot2=slot(2, b["number"]))
    if rpc("eth_getBlockByNumber", head["number"], False)["hash"] != head["hash"]:
        raise SystemExit("the head was replaced while reading: run this again")
    return state


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--account", required=True)
    a = ap.parse_args()
    print(json.dumps(fetch(a.rpc, a.account), indent=1))
