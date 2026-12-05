"""Strategy B digest vectors for rust/tests/frame_strategy_b.rs, from frame/strategy_b.py.

    <eels>/.venv/bin/python frame/strategy_b_vectors.py

Writes rust/tests/data/frame_strategy_b.json: transactions in the `pqaa frame-hash` JSON form
with their fee-agnostic digest D (version 2), and transactions D must refuse, each with the
error the Rust encoder must give.
The on-chain encoder (PqaaFrameAccountB.yul) is checked against strategy_b.py on EELS by
frame/eels_strategy_b.py.
"""

import copy
import json
import pathlib

import strategy_b as sb

OUT = pathlib.Path(__file__).resolve().parent.parent / "rust" / "tests" / "data" / "frame_strategy_b.json"
S = "0x9a9a000000000000000000000000000000000052"
R = "0x9a9a0000000000000000000000000000000000bb"


def frame(mode, flags, target, ex, st, value, data, ):
    return {"mode": mode, "flags": flags, "target": target, "executionGas": ex, "stateGas": st,
            "value": hex(value), "data": "0x" + data.hex()}


def arb(length):
    return {"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": length}


def secp(signer="0x"):
    return {"scheme": 1, "signer": signer, "msg": "0x", "signatureLength": 65}


def tx(nonce=2, frames=None, sigs=None, blobs=(), chain_id=1, max_fee=10**17, prio=1, sender=S):
    return {
        "chainId": chain_id, "nonce": nonce, "sender": sender,
        "frames": frames if frames is not None else [
            frame(1, 3, None, 290_000, 0, 0, (10**17).to_bytes(32, "big")),
            frame(2, 0, R, 30_000, 0, 1, b""),
        ],
        "signatures": sigs if sigs is not None else [arb(4464)],
        "maxFee": hex(max_fee), "maxPriorityFeePerGas": hex(prio),
        "blobVersionedHashes": ["0x" + b.hex() for b in blobs],
    }


V = frame(1, 3, None, 290_000, 0, 0, (10**17).to_bytes(32, "big"))
cases = {
    "pqaa_b_shape": tx(),
    "pqaa_b_shape_other_fees": tx(max_fee=1, prio=99),  # same D as pqaa_b_shape
    "explicit_target_equal_to_sender": tx(frames=[frame(1, 3, S, 290_000, 0, 0, (10**17).to_bytes(32, "big")),
                                                  frame(2, 0, R, 30_000, 0, 1, b"")]),  # same D: resolved
    "verify_execution_only_then_payer": tx(frames=[frame(1, 2, None, 140_000, 0, 0, bytes(32)),
                                                   frame(1, 1, R, 140_000, 0, 0, b"\x01"),
                                                   frame(2, 0, R, 30_000, 0, 1, b"")]),
    "atomic_batch_flags": tx(frames=[V, frame(2, 4, R, 1, 0, 0, b"a"), frame(2, 0, R, 2, 0, 0, b"b")]),
    "default_mode_frame": tx(frames=[V, frame(0, 0, "0x000000000000000000000000000000000000dead", 7, 9, 0, b"\x00")]),
    "explicit_msg_entry": tx(sigs=[arb(2352), {"scheme": 0, "signer": "0x", "msg": "0x" + "11" * 32,
                                                "signature": "0x" + "ab" * 65}]),
    "empty_msg_second_entry": tx(sigs=[arb(2352), arb(7)]),
    "blobs": tx(blobs=[b"\x01" + bytes(31), bytes([0x01, 0xAB]) + bytes(30)]),
    "max_values": tx(nonce=2**64 - 2, chain_id=2**64 - 1,
                     frames=[frame(1, 3, None, 2**64 - 1, 2**64 - 1, 2**256 - 1, b"\xff" * 300)]),
    "nonce_zero_one_frame": tx(nonce=0, frames=[V]),
    "eight_frames_long_data": tx(frames=[V] + [frame(2, 0, R, 1000 + i, i, i, bytes([i]) * (i * 100))
                                               for i in range(7)]),
    "no_signatures": tx(sigs=[]),
    # Version 2: protocol-validated entries commit their resolved signer, not their bytes.
    "secp_sponsor_entry": tx(sigs=[arb(4464), secp()]),  # empty signer: resolves to the sender
    "secp_sponsor_entry_signer_equal_to_sender": tx(sigs=[arb(4464), secp(S)]),  # same D: resolved
    "secp_sponsor_entry_other_fees": tx(sigs=[arb(4464), secp()], max_fee=7, prio=7),  # same D
    "secp_sponsor_entry_other_signer": tx(sigs=[arb(4464), secp("0x" + "e0" * 20)]),
    "secp_explicit_msg": tx(sigs=[arb(4464), {"scheme": 1, "signer": "0x" + "e0" * 20, "msg": "0x" + "22" * 32,
                                              "signature": "0x" + "01" * 65}]),
    "p256_entry": tx(sigs=[arb(4464), {"scheme": 2, "signer": "0x" + "e0" * 20, "msg": "0x",
                                       "signatureLength": 128}]),
}
vectors = [{"name": k, "tx": v, "digest": "0x" + sb.fee_agnostic_digest(v).hex()} for k, v in cases.items()]
d = {v["name"]: v["digest"] for v in vectors}
assert d["pqaa_b_shape"] == d["pqaa_b_shape_other_fees"]
assert d["pqaa_b_shape"] == d["explicit_target_equal_to_sender"]
assert d["secp_sponsor_entry"] == d["secp_sponsor_entry_signer_equal_to_sender"] == d["secp_sponsor_entry_other_fees"]
assert len(set(d.values())) == len(d) - 4

# Entries the protocol would refuse; the encoders refuse them too (Rust error, entry index).
refused = []
for name, entry, error in [
    ("arbitrary_with_signer", {"scheme": 0, "signer": "0x" + "07" * 20, "msg": "0x", "signatureLength": 9}, "BadSigner"),
    ("secp_signer_19_bytes", secp("0x" + "07" * 19), "BadSigner"),
    ("secp_length_64", {**secp(), "signatureLength": 64}, "BadSignatureLength"),
    ("p256_length_65", {"scheme": 2, "signer": "0x", "msg": "0x", "signatureLength": 65}, "BadSignatureLength"),
    ("unknown_scheme_3", {"scheme": 3, "signer": "0x", "msg": "0x", "signatureLength": 65}, "UnknownScheme"),
    ("all_zero_explicit_msg", {"scheme": 0, "signer": "0x", "msg": "0x" + "00" * 32, "signature": "0x" + "cd" * 7},
     "ZeroMsg"),
    ("secp_all_zero_explicit_msg", {"scheme": 1, "signer": "0x", "msg": "0x" + "00" * 32, "signature": "0x" + "01" * 65},
     "ZeroMsg"),
    ("empty_msg_with_raw_bytes", {"scheme": 1, "signer": "0x", "msg": "0x", "signature": "0x" + "01" * 65},
     "ElisionMismatch"),
]:
    t = copy.deepcopy(tx())
    t["signatures"].append(entry)
    try:
        sb.fee_agnostic_digest(t)
        raise SystemExit(f"{name} was accepted")
    except ValueError:
        pass
    refused.append({"name": name, "tx": t, "error": error, "entry": 1})

OUT.write_text(json.dumps({"source": "frame/strategy_b.py (fee-agnostic digest v2)", "cases": vectors,
                           "refused": refused}, indent=1) + "\n")
print("wrote", OUT, len(vectors), "cases")
