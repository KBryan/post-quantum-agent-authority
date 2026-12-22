#!/usr/bin/env python3
"""Vectors for rust/src/claim_tx.rs from frame/txid.py: frame transactions with proof frames, their wire form and their
signature hash under c1f411a6 (RLP-M2) and 1d62dd5e (the SSZ tree hash of #12845).

    <eels>/.venv/bin/python frame/claim_tx_vectors.py > rust/tests/data/claim_tx_vectors.json

Deterministic. Each transaction is valid for the signature hash of the rules it lists: 1d62dd5e has no empty target.
"""
import json
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import txid  # noqa: E402

R = random.Random(8141)


def b(n):
    return bytes(R.getrandbits(8) for _ in range(n))


def claim(k, m, zero_msg):
    key = b(k)
    key = key if any(key) else b"\x01" + key[1:]
    return bytes([k, m]) + key + (bytes(m) if zero_msg else b(m))


def frame(explicit, sender):
    mode = R.choice([txid.DEFAULT, txid.VERIFY, txid.SENDER, txid.PROOF, txid.PROOF])
    target = b(20) if explicit or R.random() < 0.6 else b""
    if explicit and R.random() < 0.3:
        target = sender
    limits = [R.choice([0, 1, 127, 128, 2**16, 2**63 - 1, R.getrandbits(40)]), R.choice([0, 97_920, R.getrandbits(30)])]
    value = R.choice([0, 1, 2**255, R.getrandbits(256)])
    if mode == txid.PROOF:
        data = claim(R.choice([32, 40, 64]), R.choice([32, 40, 64]), R.random() < 0.5) + b(R.choice([0, 1, 55, 56, 1_124, 2_180]))
        flags = R.choice([0, 1, 3])
    else:
        data = b(R.choice([0, 1, 4, 55, 56, 132, 300]))
        flags = R.choice([0, 1, 2, 3])
    return [mode, flags, target, limits, value, data]


def vectors():
    out = []
    for i in range(60):
        explicit = i % 2 == 1
        sender = b(20)
        frames = [frame(explicit, sender) for _ in range(R.choice([1, 2, 3, 5, 9]))]
        keys = [R.choice([0, 1, R.getrandbits(256)]) for _ in range(R.choice([0, 0, 1, 3]))]
        blobs = [b(32) for _ in range(R.choice([0, 0, 1, 2]))]
        fees = [R.choice([0, 10**17, R.getrandbits(128)]), R.choice([0, 1, 10**9])]
        tx = txid.RlpTx(R.choice([1, 1337, 2**40, 2**64 - 1]), keys, R.choice([0, 1, 127, 2**32, 2**64 - 2]), sender,
                        frames, fees, blobs)
        raw = tx.encode()
        assert txid.RlpTx.decode(raw).encode() == raw
        v = dict(raw="0x" + raw.hex(), c1f411a6="0x" + txid.rlp_m2_sig_hash_40(tx).hex())
        if explicit:
            v["1d62dd5e"] = "0x" + txid.c3_sig_hash_40(tx).hex()
        out.append(v)
    return out


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=1))
