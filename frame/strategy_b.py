"""Strategy B reference: the fee-agnostic digest D of a frame transaction (frame/STRATEGY_B.md).

D is what PqaaFrameAccountB.yul verifies the LMS signature over. This module computes it off
chain from the transaction JSON that `pqaa frame-hash` / `pqaa frame-sign` read (the format of
rust/tests/data/frame_sighash.json), so a wallet can sign it before the fees are known.

    D = keccak256(TAG, chainid, sender, nonce,
                  F, F x [mode, flags, resolvedTarget, executionGas, stateGas, value, keccak256(data)],
                  S, S x [scheme, resolvedSigner, msg, signatureLength],
                  B, B x blobVersionedHash)

Every item is one 32-byte big-endian word. resolvedTarget is the frame's target, or the sender if
the target is empty. msg is the 32-byte msg, or 0 if empty. maxFee and maxPriorityFeePerGas are
not in D.

The signature words are what SIGPARAM can read for the entry's scheme (EELS `sigparam`):
  - ARBITRARY (0): resolvedSigner 0 (the protocol assigns none; `signer` must be empty) and the
    signature length.
  - SECP256K1 (1), P256 (2): the resolved signer (`signer`, or the sender if empty) and length 0
    (fixed by the scheme: 65 or 128 bytes, and not introspectable). The signature bytes are not
    in D: the protocol validates them against the resolved signer and msg before any frame runs.
Version 1 refused every entry but ARBITRARY; version 2 has its own TAG.
"""

from ethereum.crypto.hash import keccak256

TAG = keccak256(b"PQAA frame transaction, fee-agnostic digest, v2")
PROTOCOL_SIGNATURE_LENGTH = {1: 65, 2: 128}  # SECP256K1, P256 (EELS validate_signature)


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
    return digest_with(tx, TAG, _word(_int(tx["nonce"])))


def digest_with(tx: dict, tag: bytes, word4: bytes) -> bytes:
    """D's encoding with its tag and fourth word given: D itself (TAG, the nonce) and the
    recovery digest Drec (frame/recovery_digest.py: its tag, the retiring key)."""
    assert len(tag) == 32 and len(word4) == 32
    sender = tx["sender"]
    out = [tag, _word(_int(tx["chainId"])), _addr_word(sender), word4, _word(len(tx["frames"]))]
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
        scheme = _int(s["scheme"])
        msg = _hex(s["msg"])
        signer = _hex(s["signer"])
        if len(msg) not in (0, 32):
            raise ValueError(f"msg must be empty or 32 bytes: {s['msg']}")
        if msg == bytes(32):
            raise ValueError("an explicit msg cannot be all zeros (EELS validate_signature)")
        # An empty-msg entry's bytes are elided (signatureLength), an explicit-msg entry's are
        # given (signature), as the canonical hash and the Rust encoder take them.
        if ("signatureLength" in s) != (not msg) or ("signature" in s) == (not msg):
            raise ValueError("an empty msg takes signatureLength, an explicit msg takes signature")
        length = _int(s["signatureLength"]) if not msg else len(_hex(s["signature"]))
        if scheme == 0:
            if signer:
                raise ValueError("an ARBITRARY entry's signer must be empty")
            resolved, committed_length = bytes(32), length
        elif scheme in PROTOCOL_SIGNATURE_LENGTH:
            if len(signer) not in (0, 20):
                raise ValueError("a protocol-validated entry's signer is empty or 20 bytes")
            if length != PROTOCOL_SIGNATURE_LENGTH[scheme]:
                raise ValueError(f"scheme {scheme} signatures are {PROTOCOL_SIGNATURE_LENGTH[scheme]} bytes")
            resolved, committed_length = _addr_word("0x" + signer.hex()) if signer else _addr_word(sender), 0
        else:
            raise ValueError(f"unknown signature scheme {scheme}")
        out += [_word(scheme), resolved, msg if msg else bytes(32), _word(committed_length)]
    out.append(_word(len(tx.get("blobVersionedHashes", []))))
    for h in tx.get("blobVersionedHashes", []):
        b = _hex(h)
        assert len(b) == 32
        out.append(b)
    return keccak256(b"".join(out))


def cap_data(cap: int) -> str:
    """The VERIFY frame's data for a fee cap of `cap` wei."""
    return "0x" + _word(cap).hex()
