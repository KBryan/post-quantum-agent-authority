#!/usr/bin/env python3
"""Stands in for leanSPHINCS in tests/lean_recovery.rs: the same interface and sizes, NO security (anyone can sign)."""
import hashlib
import json
import os
import sys


def sig(key, msg):
    return hashlib.shake_256(bytes.fromhex(key[2:]) + bytes.fromhex(msg[2:])).hexdigest(5646)


key = "0x" + hashlib.shake_256(os.environ.get("TOY_SEED", "").encode()).hexdigest(36)
q = json.load(sys.stdin)
print(json.dumps({
    "public-key": lambda: {"publicKey": key},
    "sign": lambda: {"signature": "0x" + sig(key, q["message"])},
    "verify": lambda: {"valid": q["signature"] == "0x" + sig(q["publicKey"], q["message"])},
}[sys.argv[1]]()))
