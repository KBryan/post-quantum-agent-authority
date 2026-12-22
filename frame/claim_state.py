#!/usr/bin/env python3
"""Writes the chain state that `pqaa-lean sign-claim-r --state` needs, from a node's JSON-RPC. Standard library only.

    python3 frame/claim_state.py --rpc URL --account 0xA --new-tree NEW_TREE.json > state.json

NEW_TREE.json is `pqaa pubkey` of the new tree: the state holds the account's record of whether that tree was retired.
For `pqaa claim-sign`, the operational signer, give it the tree that signs. The signers are offline and trust this file,
so ask a node you run. docs/claim-recovery-signer.md and docs/claim-operational-signer.md list what a wrong one can do.
"""
import argparse
import json
import urllib.request

_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
       0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def keccak256(data):
    """Keccak-256 as Ethereum uses it (the system Python's hashlib has no Keccak)."""
    def rol(v, n):
        return ((v << n) | (v >> (64 - n))) & _M if n else v
    a = [[0] * 5 for _ in range(5)]
    data = bytearray(data) + b"\x01"
    data += bytes(-len(data) % 136)
    data[-1] |= 0x80
    for off in range(0, len(data), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(data[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], _ROT[x][y])
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def retired_slot(public_key):
    """keccak256(I as a word || 6), I from an LMS (56-byte) or one-level HSS (60-byte) public key."""
    lms = public_key[4:] if len(public_key) == 60 else public_key
    if len(lms) != 56:
        raise SystemExit("the new tree's public key has neither 56 nor 60 bytes")
    return keccak256(bytes(16) + lms[8:24] + (6).to_bytes(32, "big"))


def fetch(url, account, public_key, final_tag="finalized"):
    def rpc(method, *params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        rq = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(rq, timeout=30) as r:
            out = json.load(r)
        if out.get("error") or out.get("result") is None:
            raise SystemExit(f"{method}: {out.get('error', 'no result')}")
        return out["result"]

    def word(x):
        return "0x" + x[2:].zfill(64)

    retired = retired_slot(public_key)
    # The final block first: it cannot then be ahead of the head. Everything else is read at one of the two blocks.
    final, head = (rpc("eth_getBlockByNumber", tag, False) for tag in (final_tag, "latest"))
    state = dict(chainId=int(rpc("eth_chainId"), 16), account=account.lower(), code=rpc("eth_getCode", account, head["number"]),
                 retiredSlot="0x" + retired.hex())
    for name, b in ("head", head), ("finalized", final):
        n = b["number"]
        state[name] = dict(number=int(n, 16), hash=b["hash"], timestamp=int(b["timestamp"], 16),
                           nonce=int(rpc("eth_getTransactionCount", account, n), 16),
                           **{f"slot{i}": word(rpc("eth_getStorageAt", account, hex(i), n)) for i in range(3)},
                           retired=word(rpc("eth_getStorageAt", account, "0x" + retired.hex(), n)))
    for b in final, head:
        if rpc("eth_getBlockByNumber", b["number"], False)["hash"] != b["hash"]:
            raise SystemExit("a block was replaced while reading: run this again")
    return state


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--account", required=True)
    ap.add_argument("--new-tree", required=True, help="`pqaa pubkey` of the new tree")
    a = ap.parse_args()
    pk = bytes.fromhex(json.load(open(a.new_tree))["publicKey"][2:])
    print(json.dumps(fetch(a.rpc, a.account, pk), indent=1))
