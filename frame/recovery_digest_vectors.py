"""Recovery digest (Drec, G5 option 3) vectors for rust/tests/frame_recovery_digest.rs, from
frame/recovery_digest.py.

    <eels>/.venv/bin/python frame/recovery_digest_vectors.py

Writes rust/tests/data/frame_recovery_digest.json: rotations in the `pqaa frame-hash` JSON form,
each with the retiring key (the account's slot 0) and its Drec. Cases named `*_same_*` must give
the Drec of the case they name in `same_as`; the Rust test checks that too. The on-chain encoders
(recovery_digest.yul in PqaaFrameAccountR and PqaaFrameAccountRB) are checked against
recovery_digest.py on EELS by frame/eels_rotation.py and frame/eels_phase8_g5.py.
"""

import json
import pathlib

import recovery_digest as rd

OUT = pathlib.Path(__file__).resolve().parent.parent / "rust" / "tests" / "data" / "frame_recovery_digest.json"
S = "0x9a9a000000000000000000000000000000000052"
SPONSOR = "0x9a9a0000000000000000000000000000000000e1"
CAP = 10**17
K0 = bytes.fromhex("00000005000000020101010101010101010101010101010100000000" + "00" * 4)
K1 = bytes.fromhex("00000005000000020202020202020202020202020202020200000000" + "00" * 4)
ROTATE = bytes.fromhex("ed296e9c" + "00000005" + "00000002" + "03" * 16 + "00" * 8) + b"\x04" * 32


def frame(mode, flags, target, ex, st, value, data):
    return {"mode": mode, "flags": flags, "target": target, "executionGas": ex, "stateGas": st,
            "value": hex(value), "data": "0x" + data.hex()}


def arb(length):
    return {"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": length}


def rec(cap=CAP, flags=3):
    return frame(1, flags, None, 400_000, 0, 0, rd.recovery_data(cap))


def rot_frame(gas=61_776):
    return frame(2, 0, None, gas, 293_760, 0, ROTATE)


def tx(nonce=2, frames=None, sigs=None, blobs=(), chain_id=1, max_fee=CAP, prio=1, sender=S):
    return {
        "chainId": chain_id, "nonce": nonce, "sender": sender,
        "frames": frames if frames is not None else [rec(), rot_frame()],
        "signatures": sigs if sigs is not None else [arb(4464)],
        "maxFee": hex(max_fee), "maxPriorityFeePerGas": hex(prio),
        "blobVersionedHashes": ["0x" + b.hex() for b in blobs],
    }


# name: (tx, retiring, same_as)
cases = {
    "rotation": (tx(), K0, None),
    "rotation_same_other_nonce": (tx(nonce=33), K0, "rotation"),
    "rotation_same_other_fees": (tx(max_fee=CAP // 2, prio=7), K0, "rotation"),
    "rotation_same_explicit_targets": (tx(frames=[{**rec(), "target": S}, {**rot_frame(), "target": S}]), K0,
                                       "rotation"),
    "rotation_other_retiring_key": (tx(), K1, None),
    "rotation_zero_retiring_key": (tx(), bytes(32), None),
    "rotation_other_cap": (tx(frames=[rec(2 * CAP), rot_frame()]), K0, None),
    "rotation_other_rotate_gas": (tx(frames=[rec(), rot_frame(61_777)]), K0, None),
    "rotation_other_chain": (tx(chain_id=11155111), K0, None),
    "rotation_other_sender": (tx(sender="0x9a9a000000000000000000000000000000000053"), K0, None),
    "sponsored_rotation": (tx(frames=[rec(flags=2), frame(1, 1, SPONSOR, 10_000, 0, 0, b""), rot_frame()]), K0,
                           None),
    "sponsored_rotation_secp_entry": (
        tx(frames=[rec(flags=2), frame(1, 1, SPONSOR, 10_000, 0, 0, b""), rot_frame()],
           sigs=[arb(4464), {"scheme": 1, "signer": "0x9a9a0000000000000000000000000000000000a1", "msg": "0x",
                             "signatureLength": 65}]), K0, None),
    "rotation_with_blob": (tx(blobs=[b"\x01" + b"\x07" * 31]), K0, None),
}

vectors = []
for name, (t, retiring, same_as) in cases.items():
    vectors.append({"name": name, "tx": t, "retiring": "0x" + retiring.hex(),
                    "drec": "0x" + rd.recovery_digest(t, retiring).hex(), "sameAs": same_as})
by_name = {v["name"]: v["drec"] for v in vectors}
for v in vectors:
    if v["sameAs"] is not None:
        assert v["drec"] == by_name[v["sameAs"]], v["name"]
    elif v["name"] != "rotation":
        assert v["drec"] != by_name["rotation"], v["name"]

OUT.write_text(json.dumps({"source": "frame/recovery_digest.py (Drec v1, G5 option 3)",
                           "tagRec": "0x" + rd.TAG_REC.hex(), "cases": vectors}, indent=1) + "\n")
print("wrote", OUT, len(vectors), "cases")
