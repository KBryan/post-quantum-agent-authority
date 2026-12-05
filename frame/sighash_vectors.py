"""Frame-transaction signature-hash vectors from EELS, for rust/tests/frame_sighash.rs.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/sighash_vectors.py

Builds FrameTransaction objects with EELS's own dataclasses (eips/bogota/eip-8141 @ 52ca492)
and records compute_frame_signature_hash for each, with the fields in the JSON form that
`pqaa frame-hash` reads. Covers: empty and explicit msg, elided lengths around RLP length
boundaries, sender and explicit targets, zero and large values and fees, long data, several
frames and signatures, and blob hashes.
"""

import json
import pathlib

from ethereum.forks.bogota.transactions.frame_transaction import (
    Frame,
    FrameFlag,
    FrameMode,
    FrameSignature,
    FrameSignatureScheme,
    FrameTransaction,
    GasLimits,
    TransactionFees,
    compute_frame_signature_hash,
)
from ethereum_types.bytes import Bytes, Bytes0, Bytes20, Bytes32
from ethereum_types.numeric import U64, U256, Uint

OUT = pathlib.Path(__file__).resolve().parent.parent / "rust" / "tests" / "data" / "frame_sighash.json"


def addr(i: int) -> Bytes20:
    return Bytes20(i.to_bytes(20, "big"))


def frame(mode, flags, target, ex, st, value, data):
    return Frame(
        mode=FrameMode(mode),
        flags=FrameFlag(flags),
        to=Bytes0() if target is None else addr(target),
        gas_limits=GasLimits(execution=U64(ex), state=U64(st)),
        value=U256(value),
        data=Bytes(data),
    )


def sig(scheme, signer, msg, signature):
    return FrameSignature(
        scheme=FrameSignatureScheme(scheme),
        signer=Bytes(signer),
        message=Bytes0() if not msg else Bytes32(msg),
        signature=Bytes(signature),
    )


def case(name, chain_id, nonce, sender, frames, sigs, max_fee, prio, blobs=()):
    tx = FrameTransaction(
        chain_id=U64(chain_id),
        nonce=U256(nonce),
        sender=addr(sender),
        frames=tuple(frames),
        signatures=tuple(sigs),
        fees=TransactionFees(max_fee=Uint(max_fee), max_priority_fee_per_gas=Uint(prio)),
        blob_versioned_hashes=tuple(Bytes32(b) for b in blobs),
    )
    h = compute_frame_signature_hash(tx)
    jf = [
        {
            "mode": int(f.mode),
            "flags": int(f.flags),
            "target": None if isinstance(f.to, Bytes0) else "0x" + bytes(f.to).hex(),
            "executionGas": int(f.gas_limits.execution),
            "stateGas": int(f.gas_limits.state),
            "value": hex(int(f.value)),
            "data": "0x" + bytes(f.data).hex(),
        }
        for f in frames
    ]
    js = []
    for s in sigs:
        e = {"scheme": int(s.scheme), "signer": "0x" + bytes(s.signer).hex(), "msg": "0x" + bytes(s.message).hex()}
        if len(s.message) == 0:
            e["signatureLength"] = len(s.signature)
        else:
            e["signature"] = "0x" + bytes(s.signature).hex()
        js.append(e)
    return {
        "name": name,
        "tx": {
            "chainId": chain_id,
            "nonce": nonce,
            "sender": "0x" + addr(sender).hex(),
            "frames": jf,
            "signatures": js,
            "maxFee": hex(max_fee),
            "maxPriorityFeePerGas": hex(prio),
            "blobVersionedHashes": ["0x" + bytes(b).hex() for b in blobs],
        },
        "sigHash": "0x" + bytes(h).hex(),
    }


S = 0x9A9A000000000000000000000000000000000052
R = 0x9A9A0000000000000000000000000000000000BB
V = (1, 3, None, 290_000, 0, 0, b"")
W = (2, 0, R, 30_000, 0, 1, b"")
cases = [
    case("pqaa_w2_shape", 1, 2, S, [frame(*V), frame(*W)], [sig(0, b"", b"", bytes(4464))], 10**17, 1),
    case("pqaa_w4_shape", 0x63, 1, S, [frame(*V), frame(*W)], [sig(0, b"", b"", bytes(2352))], 10**17, 1),
    case("nonce_zero_fees_zero", 1, 0, S, [frame(*V)], [sig(0, b"", b"", bytes(1))], 0, 0),
    case("elided_len_0", 1, 5, S, [frame(*V)], [sig(0, b"", b"", b"")], 1, 1),
    case("elided_len_127_128_255_256", 1, 7, S, [frame(*V)],
         [sig(0, b"", b"", bytes(n)) for n in (127, 128, 255, 256)], 2**64, 2**32),
    case("explicit_msg", 1, 9, S, [frame(*V)],
         [sig(0, b"\x01\x02", bytes(range(32)), b"\x00\x7f\x80\xff" * 20)], 12345, 6),
    case("secp_signer_explicit", 1, 9, S, [frame(*V)], [sig(1, addr(7), bytes(32), bytes(65))], 1, 1),
    case("long_data_value_max", 10**9, 2**63, S,
         [frame(2, 0, R, 2**64 - 1, 2**40, 2**256 - 1, bytes(range(256)) * 3)],
         [sig(0, b"", b"", bytes(9328))], 2**256 - 1, 2**255),
    case("many_frames", 1, 3, S,
         [frame(1, 1, None, 1, 0, 0, b""), frame(0, 0, 0xDEAD, 0, 0, 0, b"\x00"),
          frame(2, 0, R, 55, 56, 2**8, b"x" * 55), frame(2, 0, R, 0, 0, 0, b"y" * 56)],
         [sig(0, b"", b"", bytes(4624)), sig(2, b"\x00" * 64, bytes([7]) * 32, bytes(64))], 99, 98),
    # An EOA-sponsored rotation (frame/ROTATION.md): recovery VERIFY with the tag, a payment-only
    # VERIFY on a code-less EOA, rotate(); entry 1 a secp256k1 entry over the canonical hash, so
    # its 65 signature bytes are elided to their length.
    case("rotation_eoa_sponsor_elided_secp", 1, 5, S,
         [frame(1, 2, None, 280_000, 0, 0, bytes.fromhex(
             "fd6397c73cdc4ab602922da23a7cca58c8a754a8943f31271c8da756a354ab98")),
          frame(1, 1, 0xF52B978D064A638E263AD7B397172E414C20BA84, 10_000, 0, 0, b""),
          frame(2, 0, None, 100_000, 400_000, 0, bytes.fromhex("ed296e9c") + bytes(64))],
         [sig(0, b"", b"", bytes(4464)), sig(1, addr(0xF52B978D064A638E263AD7B397172E414C20BA84), b"", bytes(65))],
         10**17, 1),
    case("blobs", 1, 4, S, [frame(*V), frame(*W)], [sig(0, b"", b"", bytes(2512))], 10**18, 10**9,
         blobs=[b"\x01" + bytes(31), bytes([0xAB]) * 32]),
]

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps({"source": "EELS eips/bogota/eip-8141 @ 52ca492, compute_frame_signature_hash",
                           "cases": cases}, indent=1) + "\n")
print("wrote", OUT, len(cases), "cases")
