#!/usr/bin/env python3
"""leanSPHINCS for `pqaa-lean --test-signer`. TEST KEYS ONLY: the key comes from a name.

    PQAA_TEST_KEY=name [PQAA_TEST_LEAN=e03316df|27c690a]  <program> public-key|sign|verify
        JSON on stdin and stdout, see rust/src/bin/pqaa-lean.rs

e03316df (the default, EIP-8141 c1f411a6) uses py_lean_pq from EELS's test package: a 36-byte key, and a 32-byte
message that the scheme pads with four zero bytes. Run it with the patched EELS virtualenv (frame/rules.py).
27c690a (master 9d3f9505) uses the vendored upstream signer, leansphincs_27c690a.py: a 40-byte key and message.
Both derive the key as sponsor_sender.Signer does, so the same name gives the same key.
"""
import json
import os
import pathlib
import sys

REVISION = os.environ.get("PQAA_TEST_LEAN", "e03316df")
if REVISION not in ("e03316df", "27c690a"):
    sys.exit(f"unknown PQAA_TEST_LEAN {REVISION}")
MSG = 40 if REVISION == "27c690a" else 32


def b(s):
    return bytes.fromhex(s[2:])


def message(q):
    m = b(q["message"])
    if len(m) != MSG:
        raise ValueError(f"a message for leanSPHINCS {REVISION} has {MSG} bytes, not {len(m)}")
    return m if REVISION == "27c690a" else m + bytes(4)


if REVISION == "27c690a":
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import leansphincs_27c690a as lean

    def secret():
        return lean.SecretKey.from_tag(os.environ["PQAA_TEST_KEY"])

    def valid(q):
        try:
            return lean.verify(b(q["publicKey"]), message(q), b(q["signature"]))
        except ValueError:
            return False
else:
    import py_lean_pq

    def secret():
        return py_lean_pq.SphincsSecretKey.from_seed(os.environ["PQAA_TEST_KEY"].encode().ljust(32, b"\0"))

    def valid(q):
        try:
            return py_lean_pq.sphincs_verify(b(q["publicKey"]), message(q), b(q["signature"])) is not False
        except (py_lean_pq.LeanPqError, ValueError):
            return False


if __name__ == "__main__":
    q = json.load(sys.stdin)
    print(json.dumps({
        "public-key": lambda: {"publicKey": "0x" + secret().public_key.hex()},
        "sign": lambda: {"signature": "0x" + secret().sign(message(q)).hex()},
        "verify": lambda: {"valid": valid(q)},
    }[sys.argv[1]]()))
