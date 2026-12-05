"""Strategy B reference: the fee-agnostic digest D of a frame transaction (frame/STRATEGY_B.md).

D is what PqaaFrameAccountB.yul verifies the LMS signature over. This module computes it off
chain from the transaction JSON that `pqaa frame-hash` / `pqaa frame-sign` read (the format of
rust/tests/data/frame_sighash.json), so a wallet can sign it before the fees are known.

    D = keccak256(TAG, chainid, sender, nonce,
                  F, F x [mode, flags, resolvedTarget, executionGas, stateGas, value, keccak256(data)],
                  S, S x [scheme, msg, signatureLength],
                  B, B x blobVersionedHash)

Every item is one 32-byte big-endian word. resolvedTarget is the frame's target, or the sender if
the target is empty. msg is the 32-byte msg, or 0 if empty. maxFee and maxPriorityFeePerGas are
not in D. Only ARBITRARY (scheme 0) entries are accepted.
"""

from ethereum.crypto.hash import keccak256

TAG = keccak256(b"PQAA frame transaction, fee-agnostic digest, v1")
assert TAG.hex() == "855c67c0f33cd462a37e8076832757fa7afee743a027bdb627ac36fe6c21c1f4"


def _hex(s: str) -> bytes:
    assert s.startswith("0x"), s
    return bytes.fromhex(s[2:])


def _int(v) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


def _word(v: int) -> bytes:
    assert 0 <= v < 1 << 256, v
    return v.to_bytes(32, "big")


def _addr_word(a: str) -> bytes:
    b = _hex(a)
    assert len(b) == 20, a
    return bytes(12) + b


def fee_agnostic_digest(tx: dict) -> bytes:
    sender = tx["sender"]
    out = [TAG, _word(_int(tx["chainId"])), _addr_word(sender), _word(_int(tx["nonce"])),
           _word(len(tx["frames"]))]
    for f in tx["frames"]:
        out += [
            _word(_int(f["mode"])),
            _word(_int(f["flags"])),
            _addr_word(f["target"] if f.get("target") else sender),
            _word(_int(f["executionGas"])),
            _word(_int(f["stateGas"])),
            _word(_int(f["value"])),
            keccak256(_hex(f["data"])),
        ]
    out.append(_word(len(tx["signatures"])))
    for s in tx["signatures"]:
        if _int(s["scheme"]) != 0:
            raise ValueError("strategy B v1 accepts only ARBITRARY signature entries")
        msg = _hex(s["msg"])
        assert len(msg) in (0, 32), s["msg"]
        if "signatureLength" in s:
            assert len(msg) == 0, "signatureLength stands for the bytes of an empty-msg entry only"
            length = _int(s["signatureLength"])
        else:
            length = len(_hex(s["signature"]))
        out += [_word(0), msg if msg else bytes(32), _word(length)]
    out.append(_word(len(tx.get("blobVersionedHashes", []))))
    for h in tx.get("blobVersionedHashes", []):
        b = _hex(h)
        assert len(b) == 32
        out.append(b)
    return keccak256(b"".join(out))


def cap_data(cap: int) -> str:
    """The VERIFY frame's data for a fee cap of `cap` wei."""
    return "0x" + _word(cap).hex()
