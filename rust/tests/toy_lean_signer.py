#!/usr/bin/env python3
"""Stands in for leanSPHINCS in tests/lean_recovery.rs: the same interface and sizes, NO security (anyone can sign).

TOY_LEAN picks the sizes: e03316df (default: 36-byte key, 32-byte messages, 5,646-byte signature) or 27c690a (40,
40, 6,772). A message of the wrong length is refused, as the real verifier would refuse it."""
import hashlib
import json
import os
import sys

KEY, MSG, SIG = {"e03316df": (36, 32, 5646), "27c690a": (40, 40, 6772)}[os.environ.get("TOY_LEAN", "e03316df")]


def sig(key, msg):
    m = bytes.fromhex(msg[2:])
    if len(m) != MSG:
        sys.exit(f"a message has {MSG} bytes, not {len(m)}")
    return hashlib.shake_256(bytes.fromhex(key[2:]) + m).hexdigest(SIG)


key = "0x" + hashlib.shake_256(os.environ.get("TOY_SEED", "").encode()).hexdigest(KEY)
q = json.load(sys.stdin)
print(json.dumps({
    "public-key": lambda: {"publicKey": key},
    "sign": lambda: {"signature": "0x" + sig(key, q["message"])},
    "verify": lambda: {"valid": q["signature"] == "0x" + sig(q["publicKey"], q["message"])},
}[sys.argv[1]]()))
