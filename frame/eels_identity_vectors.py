"""Check a patched EELS against the upstream transaction-hash vectors of EIP-8141 c1f411a6.

    <eels-4209 with the four patches>/.venv/bin/python frame/eels_identity_vectors.py

Every valid vector must decode and give the upstream hashes and claims; both vectors marked invalid must be refused
when decoded. Exits non-zero otherwise, as it does on an EELS without eels-patches/eels-4209-c1f411a6.patch.
"""
import json
import pathlib
import sys

from ethereum.forks.bogota.transactions import decode_transaction, get_transaction_hash
from ethereum.forks.bogota.transactions.frame_transaction import (
    FrameMode, compute_frame_signature_hash, compute_frame_signature_hash_40, resolve_claim,
)

FILE = pathlib.Path(__file__).resolve().parent / "upstream" / "eip-8141-c1f411a6-transaction-hash-vectors.json"


def check(v):
    raw = bytes.fromhex(v["rawTransaction"][2:])
    try:
        tx = decode_transaction(raw)
    except Exception as e:
        return [("refused when decoded" if not v.get("validTransaction", True) else f"decodes ({type(e).__name__})",
                 not v.get("validTransaction", True))]
    if not v.get("validTransaction", True):
        return [("refused when decoded", False)]
    s40 = compute_frame_signature_hash_40(tx)
    out = [("wideSigHash", "0x" + s40.hex() == v["wideSigHash"]),
           ("sigHash", "0x" + compute_frame_signature_hash(tx).hex() == v["sigHash"]),
           ("txHash", "0x" + get_transaction_hash(raw).hex() == v["txHash"])]
    if "resolvedClaims" in v:
        got = ["0x" + resolve_claim(f.data, s40).hex() for f in tx.frames if f.mode == FrameMode.PROOF]
        out.append(("resolvedClaims", got == v["resolvedClaims"]))
    return out


rows = [(v["name"], *r) for v in json.loads(FILE.read_text()) for r in check(v)]
for name, field, ok in rows:
    if not ok:
        print("MISMATCH", name, field)
print(f"{sum(ok for *_, ok in rows)}/{len(rows)} checks pass")
sys.exit(not all(ok for *_, ok in rows))
