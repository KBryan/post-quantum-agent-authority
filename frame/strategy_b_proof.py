"""Strategy B on EIP-8141 proof frames: the v3 digest D (specs/proof-frame-strategy-b.md).

D is what PqaaProofAccountB.yul will test a claim over: HASCLAIM(verifier, keccak256(pkHash ||
nonce), D). It is built only from what a VERIFY frame can read at EIP-8141 2a8d5a46 (TXPARAM,
FRAMEPARAM, FRAMEDATACOPY of non-proof frames, BLOBHASH). No frame can read a proof frame's data.

    D = keccak256(TAG_V3, chainid, sender, nonce,
                  F, F x [mode, flags, resolvedTarget, executionGas*, stateGas, value, dataWord],
                  B, B x blobVersionedHash)

    non-proof frame: executionGas* = limits.execution, dataWord = keccak256(data)
    proof frame:     executionGas* = 0 (left out),    dataWord = len(data)

Every item is one 32-byte big-endian word and every frame contributes seven, mode first, so the
encoding is injective. resolvedTarget is the frame's target, or the sender if it is empty.
Left out: max_fee and max_priority_fee_per_gas (the account checks max_fee <= the signed cap
instead), every proof frame's execution limit (a proof frame is pure, so its limit only decides
whether its claim holds and what the payer is charged, which the cap bounds), and every proof
frame's claim and proof (unreadable; only their total length is in D).

The transaction is the JSON form of frame/strategy_b.py (`chainId`, `sender`, `nonce`, `frames`
with `mode`, `flags`, `target`, `executionGas`, `stateGas`, `value`, `data`, and optional
`blobVersionedHashes`), with no `signatures` list. A proof frame's `data` is
key || msg || proof. `nonceKeys`, if present, must be empty: EIP-8141 requires it, and D does not
commit it (docs/threat-model.md T16).

Run with the EELS virtualenv (for keccak256), as frame/strategy_b.py:
    <eels>/.venv/bin/python frame/strategy_b_proof.py      # self-test
"""

import copy

from ethereum.crypto.hash import keccak256

TAG_V3 = keccak256(b"PQAA frame transaction, fee-agnostic digest, v3 (proof frames)")
DEFAULT, VERIFY, SENDER, PROOF = 0, 1, 2, 3  # frame modes, EIP-8141 d44d2fd4 and later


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


def check_proof_frames(tx: dict) -> None:
    """The EIP-8141 rules D relies on: proof frames lead the frame list and carry zero flags,
    value and state limit, and their data holds at least a nonzero key and a msg."""
    seen_other = False
    for i, f in enumerate(tx["frames"]):
        mode = _int(f["mode"])
        if mode not in (DEFAULT, VERIFY, SENDER, PROOF):
            raise ValueError(f"frame {i}: unknown mode {mode}")
        if mode != PROOF:
            seen_other = True
            continue
        if seen_other:
            raise ValueError(f"frame {i}: a proof frame must precede every other frame")
        if _int(f["flags"]) or _int(f["value"]) or _int(f["stateGas"]):
            raise ValueError(f"frame {i}: a proof frame's flags, value and state limit are zero")
        data = _hex(f["data"])
        if len(data) < 64 or data[:32] == bytes(32):
            raise ValueError(f"frame {i}: a proof frame's data is a nonzero key, a msg and the proof")


def digest_v3(tx: dict) -> bytes:
    """D, version 3, of a proof-frame transaction."""
    if tx.get("signatures"):
        raise ValueError("a proof-frame transaction has no signature list")
    if tx.get("nonceKeys"):
        raise ValueError("nonce_keys must be empty (EIP-8141); D does not commit it")
    check_proof_frames(tx)
    sender = tx["sender"]
    out = [TAG_V3, _word(_int(tx["chainId"])), _addr_word(sender), _word(_int(tx["nonce"])),
           _word(len(tx["frames"]))]
    for f in tx["frames"]:
        mode = _int(f["mode"])
        data = _hex(f["data"])
        proof = mode == PROOF
        out += [
            _word(mode),
            _word(_int(f["flags"])),
            _addr_word(f["target"] if f.get("target") else sender),
            _word(0 if proof else _int(f["executionGas"])),
            _word(_int(f["stateGas"])),
            _word(_int(f["value"])),
            _word(len(data)) if proof else keccak256(data),
        ]
    blobs = tx.get("blobVersionedHashes", [])
    out.append(_word(len(blobs)))
    for h in blobs:
        b = _hex(h)
        assert len(b) == 32
        out.append(b)
    return keccak256(b"".join(out))


def cap_data(cap: int) -> str:
    """The VERIFY frame's data for a fee cap of `cap` wei (as in strategy_b.py)."""
    return "0x" + _word(cap).hex()


# ---------------------------------------------------------------------------------------------
# Self-test: each field D must commit changes D; each field it must leave out does not.

SENDER_ADDR = "0x9a9a000000000000000000000000000000000052"
VERIFIER = "0x9b9b000000000000000000000000000000000001"
RECIPIENT = "0x9a9a0000000000000000000000000000000000bb"


def sample_tx() -> dict:
    claim = bytes(range(1, 33)) + bytes(32)  # nonzero key, zero msg
    return {
        "chainId": 1,
        "sender": SENDER_ADDR,
        "nonce": 2,
        "maxFee": hex(10**17),
        "maxPriorityFeePerGas": 1,
        "frames": [
            {"mode": PROOF, "flags": 0, "target": VERIFIER, "executionGas": 100_000, "stateGas": 0,
             "value": "0x0", "data": "0x" + (claim + b"\xab" * 4688).hex()},
            {"mode": VERIFY, "flags": 3, "target": "", "executionGas": 8_000, "stateGas": 0,
             "value": "0x0", "data": cap_data(10**17)},
            {"mode": SENDER, "flags": 0, "target": RECIPIENT, "executionGas": 30_000, "stateGas": 0,
             "value": "0x1", "data": "0x"},
        ],
        "blobVersionedHashes": [],
    }


def _set(path, value):
    def f(tx):
        obj = tx
        for k in path[:-1]:
            obj = obj[k]
        obj[path[-1]] = value
    return f


def _proof_bytes(tx):
    """Same length, other claim msg and proof bytes."""
    d = _hex(tx["frames"][0]["data"])
    tx["frames"][0]["data"] = "0x" + (d[:32] + b"\x77" * 32 + b"\xcd" * (len(d) - 64)).hex()


def _proof_key(tx):
    d = _hex(tx["frames"][0]["data"])
    tx["frames"][0]["data"] = "0x" + (b"\x55" * 32 + d[32:]).hex()


def _pad_proof(tx):
    tx["frames"][0]["data"] += "00" * 32


def _add_frame(tx):
    tx["frames"].append(copy.deepcopy(tx["frames"][2]))


def _swap_last_two(tx):
    tx["frames"][1], tx["frames"][2] = tx["frames"][2], tx["frames"][1]


def _proof_last(tx):
    tx["frames"].append(tx["frames"].pop(0))


def _explicit_sender_target(tx):
    tx["frames"][1]["target"] = SENDER_ADDR  # resolves like the empty target


MUST_CHANGE = {
    "chain id": _set(["chainId"], 2),
    "sender": _set(["sender"], "0x9a9a000000000000000000000000000000000053"),
    "nonce": _set(["nonce"], 3),
    "SENDER execution limit": _set(["frames", 2, "executionGas"], 29_999),
    "SENDER state limit": _set(["frames", 2, "stateGas"], 1),
    "SENDER target": _set(["frames", 2, "target"], "0x9a9a0000000000000000000000000000000000cc"),
    "SENDER value": _set(["frames", 2, "value"], "0x2"),
    "SENDER data": _set(["frames", 2, "data"], "0x00"),
    "SENDER mode": _set(["frames", 2, "mode"], DEFAULT),
    "SENDER flags": _set(["frames", 2, "flags"], 4),
    "VERIFY execution limit": _set(["frames", 1, "executionGas"], 8_001),
    "VERIFY cap": _set(["frames", 1, "data"], cap_data(10**17 + 1)),
    "VERIFY flags": _set(["frames", 1, "flags"], 1),
    "proof frame target": _set(["frames", 0, "target"], "0x9b9b000000000000000000000000000000000002"),
    "proof frame data length": _pad_proof,
    "frame added": _add_frame,
    "frames reordered": _swap_last_two,
    "blob hash added": _set(["blobVersionedHashes"], ["0x01" + "11" * 31]),
}

MUST_NOT_CHANGE = {
    "max fee": _set(["maxFee"], hex(5 * 10**16)),
    "priority fee": _set(["maxPriorityFeePerGas"], 7),
    "proof frame execution limit": _set(["frames", 0, "executionGas"], 91_234),
    "proof frame claim msg and proof bytes": _proof_bytes,
    "proof frame claim key": _proof_key,
    "explicit sender as VERIFY target": _explicit_sender_target,
}

MUST_REFUSE = {
    "non-empty nonce_keys": _set(["nonceKeys"], [1]),
    "a signature list": _set(["signatures"], [{"scheme": 0}]),
    "proof frame after another frame": _proof_last,
    "proof frame with flags": _set(["frames", 0, "flags"], 1),
    "proof frame with value": _set(["frames", 0, "value"], "0x1"),
    "proof frame with state limit": _set(["frames", 0, "stateGas"], 1),
    "proof frame with a zero key": _set(["frames", 0, "data"], "0x" + "00" * 64),
    "proof frame shorter than a claim": _set(["frames", 0, "data"], "0x" + "01" * 63),
    "unknown mode": _set(["frames", 2, "mode"], 4),
}


def self_test() -> int:
    base = sample_tx()
    d0 = digest_v3(base)
    n = 0
    for name, mutate in MUST_CHANGE.items():
        tx = copy.deepcopy(base)
        mutate(tx)
        assert digest_v3(tx) != d0, f"D must commit: {name}"
        n += 1
    for name, mutate in MUST_NOT_CHANGE.items():
        tx = copy.deepcopy(base)
        mutate(tx)
        assert digest_v3(tx) == d0, f"D must leave out: {name}"
        n += 1
    for name, mutate in MUST_REFUSE.items():
        tx = copy.deepcopy(base)
        mutate(tx)
        try:
            digest_v3(tx)
        except ValueError:
            n += 1
            continue
        raise AssertionError(f"D must refuse: {name}")
    # The mode word separates a proof frame from a non-proof frame whose other words are equal.
    claim_len = len(_hex(base["frames"][0]["data"]))
    a = {"chainId": 1, "sender": SENDER_ADDR, "nonce": 0, "frames": [
        {"mode": PROOF, "flags": 0, "target": VERIFIER, "executionGas": 0, "stateGas": 0,
         "value": "0x0", "data": base["frames"][0]["data"]}]}
    b = copy.deepcopy(a)
    b["frames"][0]["mode"] = DEFAULT
    assert digest_v3(a) != digest_v3(b), "the mode word must separate the two encodings"
    assert claim_len > 64
    n += 1
    # D differs from v2's domain: a different tag.
    import strategy_b
    assert TAG_V3 != strategy_b.TAG
    n += 1
    return n


if __name__ == "__main__":
    n = self_test()
    print(f"strategy_b_proof self-test: {n} checks passed; TAG_V3 = 0x{TAG_V3.hex()}")
