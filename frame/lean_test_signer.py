#!/usr/bin/env python3
"""leanSPHINCS for `pqaa-lean --test-signer`, from EELS's test package. TEST KEYS ONLY: the key comes from a name.

    PQAA_TEST_KEY=name  <program> public-key|sign|verify     JSON on stdin and stdout, see rust/src/bin/pqaa-lean.rs

Run it with the patched EELS virtualenv (frame/rules.py), which has py_lean_pq.
"""
import json
import os
import sys

import py_lean_pq


def b(s):
    return bytes.fromhex(s[2:])


def secret():
    return py_lean_pq.SphincsSecretKey.from_seed(os.environ["PQAA_TEST_KEY"].encode().ljust(32, b"\0"))


def valid(q):
    try:  # the claim's 32-byte message, zero-padded to the scheme's 36
        return py_lean_pq.sphincs_verify(b(q["publicKey"]), b(q["message"]) + bytes(4), b(q["signature"])) is not False
    except (py_lean_pq.LeanPqError, ValueError):
        return False


if __name__ == "__main__":
    q = json.load(sys.stdin)
    print(json.dumps({
        "public-key": lambda: {"publicKey": "0x" + secret().public_key.hex()},
        "sign": lambda: {"signature": "0x" + secret().sign(b(q["message"]) + bytes(4)).hex()},
        "verify": lambda: {"valid": valid(q)},
    }[sys.argv[1]]()))
