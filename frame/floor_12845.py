#!/usr/bin/env python3
"""Calldata floor of the measured transactions under EIPs #12845 @ 0bbcebe8 [ARITH].

That revision counts 70 bytes for a frame's other fields plus its data, whatever the encoding. No client we ran
implements it. Input: the signed transactions in results/nethermind-*-floor-12919/plan.json.

    python3 frame/floor_12845.py     # needs hashlib keccak-256 only through txid's import
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import txid  # noqa: E402

PROTOCOL = {(0x81A1).to_bytes(20, "big"), (0x81A3).to_bytes(20, "big")}


def num(x):
    return x if isinstance(x, int) else int.from_bytes(x, "big")


def floor(tx):
    total = 9_000
    for mode, _flags, target, _limits, _value, data in tx.frames:
        proof = len(data) - txid.claim_length(data) if num(mode) == txid.PROOF and bytes(target) in PROTOCOL else 0
        total += 64 * (70 + len(data) - proof) + 48 * proof
    return total


seen = set()
for name in ("nethermind-proof-floor-12919", "nethermind-recovery-floor-12919"):
    for c in json.loads((ROOT / "results" / name / "plan.json").read_text()):
        if c["expect"] != "included":
            continue
        new = floor(txid.RlpTx.decode(bytes.fromhex(c["raw"][2:])))
        label = c["label"].split(", nonce")[0]
        if (label, new) not in seen:
            seen.add((label, new))
            print(f"{label}: floor on master {c['floor']:,}, at 0bbcebe8 {new:,} (+{new - c['floor']:,})")
