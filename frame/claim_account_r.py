"""Python reference for yul/PqaaClaimAccountR.yul: the rotation digest Drot, storage, code tail, constructor arguments and
the operational claim (docs/sponsor-sent-rotation-lms-alternative.md §3).

    Drot = keccak256(TAG, chainid, account, slot 0, key, root, n0, deadline)     eight 32-byte words

key is k0 = u32 lmsType || u32 otsType || I (16) || 8 zero bytes; root is T1. The recovery key signs Drot as its claim
msg, padded with 8 zero bytes for a 40-byte key. The operational claim is design D's with the window n - n0:
    64 || 32 || k0[:24] || T1 || u64 (n - n0) || 32 zero bytes

    <eels>/.venv/bin/python frame/claim_account_r.py --vectors > frame/results/claim-account-r/drot-vectors.json
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from txid import keccak  # noqa: E402

TAG = keccak(b"PQAA PqaaClaimAccountR rotate v1")
SELECTOR = keccak(b"rotate(bytes32,bytes32,uint256,uint256)")[:4]
ROTATED = keccak(b"Rotated(uint256,bytes32,bytes32)")
TAIL = 105


def word(x):
    return x.to_bytes(32, "big") if isinstance(x, int) else bytes(x).rjust(32, b"\0")


def k0(lms_type, ots_type, ident):
    return lms_type.to_bytes(4, "big") + ots_type.to_bytes(4, "big") + ident + bytes(8)


def args(key, root, n0, deadline):
    """rotate's arguments, also the last four words of Drot."""
    return word(key) + word(root) + word(n0) + word(deadline)


def drot(chain_id, account, slot0, rotate_args, tag=TAG):
    assert len(rotate_args) == 128
    return keccak(word(tag) + word(chain_id) + word(account) + word(slot0) + rotate_args)


def slots(key, root, n0):
    return [int.from_bytes(key, "big"), int.from_bytes(root, "big"), n0]


def retired_slot(ident):
    return keccak(bytes(16) + ident + word(6))


def tail(lms_verifier, rec_verifier, rec_key):
    return lms_verifier + rec_verifier + bytes([len(rec_key)]) + rec_key.ljust(64, b"\0")


def constructor(lms_verifier, key, root, rec_verifier, rec_key):
    return (word(lms_verifier) + word(key) + word(root) + word(rec_verifier) + word(len(rec_key))
            + rec_key.ljust(64, b"\0"))


def claim_key(key, root, window):
    """The operational claim's key: design D, window n - n0."""
    return key[:24] + root + window.to_bytes(8, "big")


def vectors():
    a, ident = bytes.fromhex("11" * 20), bytes(range(1, 17))
    key, root = k0(5, 3, ident), bytes(range(32, 64))
    out = []
    for name, chain, acct, s0, ky, rt, n0, dl in [
        ("base", 1, a, k0(5, 3, bytes(16)), key, root, 7, 2**40),
        ("chain", 2, a, k0(5, 3, bytes(16)), key, root, 7, 2**40),
        ("account", 1, bytes.fromhex("22" * 20), k0(5, 3, bytes(16)), key, root, 7, 2**40),
        ("slot-0", 1, a, k0(6, 3, bytes(16)), key, root, 7, 2**40),
        ("key", 1, a, k0(5, 3, bytes(16)), k0(6, 3, ident), root, 7, 2**40),
        ("root", 1, a, k0(5, 3, bytes(16)), key, bytes(31) + b"\1", 7, 2**40),
        ("n0-0", 1, a, k0(5, 3, bytes(16)), key, root, 0, 2**40),
        ("n0-max", 1, a, k0(5, 3, bytes(16)), key, root, 2**64 - 1, 2**40),
        ("deadline-0", 1, a, k0(5, 3, bytes(16)), key, root, 7, 0),
        ("deadline-max", 1, a, k0(5, 3, bytes(16)), key, root, 7, 2**256 - 1),
    ]:
        r = args(ky, rt, n0, dl)
        out.append(dict(name=name, chainId=chain, account="0x" + acct.hex(), slot0="0x" + s0.hex(), key="0x" + ky.hex(),
                        root="0x" + rt.hex(), n0=n0, deadline=hex(dl), calldata="0x" + (SELECTOR + r).hex(),
                        digest="0x" + drot(chain, acct, s0, r).hex()))
    assert len({x["digest"] for x in out}) == len(out)
    return out


if __name__ == "__main__":
    assert sys.argv[1:] == ["--vectors"], __doc__
    print(json.dumps(vectors(), indent=1))
