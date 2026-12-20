"""Python reference for yul/PqaaLeanAccount.yul: the rotation digest Drot, storage, code tail and constructor arguments
(docs/sponsor-sent-rotation-design.md §3).

    Drot = keccak256(TAG, chainid, account, epoch, verifier, k, key0, key1, deadline)     nine 32-byte words

key0 and key1 are the key's 64 bytes, zero-padded.

    <eels>/.venv/bin/python frame/lean_account.py --vectors > frame/results/lean-account/drot-vectors.json
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from txid import keccak  # noqa: E402

TAG = keccak(b"PQAA PqaaLeanAccount rotate v1")
SELECTOR = keccak(b"rotate(address,uint256,bytes32,bytes32,uint256)")[:4]
ROTATED = keccak(b"Rotated(uint256,address,uint256,bytes32,bytes32)")


def word(x):
    return x.to_bytes(32, "big") if isinstance(x, int) else bytes(x).rjust(32, b"\0")


def args(verifier, key, deadline, k=None):
    """rotate's arguments, also the last five words of Drot. `verifier` is 20 bytes; k defaults to len(key)."""
    return word(verifier) + word(len(key) if k is None else k) + key.ljust(64, b"\0") + word(deadline)


def drot(chain_id, account, epoch, rotate_args, tag=TAG):
    assert len(rotate_args) == 160
    return keccak(word(tag) + word(chain_id) + word(account) + word(epoch) + rotate_args)


def slots(verifier, key, epoch):
    p = key.ljust(64, b"\0")
    return [int.from_bytes(p[:32], "big"), int.from_bytes(p[32:], "big"),
            len(key) << 224 | int.from_bytes(verifier, "big") << 64 | epoch]


def tail(verifier, key):
    return verifier + bytes([len(key)]) + key.ljust(64, b"\0")


def constructor(verifier, key, rec_verifier, rec_key):
    return args(verifier, key, 0)[:128] + args(rec_verifier, rec_key, 0)[:128]


def vectors():
    lean, secp = (0x81A3).to_bytes(20, "big"), (0x81A1).to_bytes(20, "big")
    a, key = bytes.fromhex("11" * 20), bytes(range(1, 37))
    out = []
    for name, chain, acct, epoch, v, ky, dl in [
        ("base", 1, a, 1, lean, key, 2**40), ("chain", 2, a, 1, lean, key, 2**40),
        ("account", 1, bytes.fromhex("22" * 20), 1, lean, key, 2**40), ("epoch", 1, a, 2, lean, key, 2**40),
        ("verifier", 1, a, 1, secp, key, 2**40), ("k-32", 1, a, 1, lean, key[:32], 2**40),
        ("k-37-zero-byte", 1, a, 1, lean, key + b"\0", 2**40), ("k-64", 1, a, 1, lean, bytes(range(1, 65)), 2**40),
        ("deadline-0", 1, a, 1, lean, key, 0), ("deadline-max", 1, a, 1, lean, key, 2**256 - 1),
    ]:
        r = args(v, ky, dl)
        out.append(dict(name=name, chainId=chain, account="0x" + acct.hex(), epoch=epoch, verifier="0x" + v.hex(),
                        key="0x" + ky.hex(), deadline=hex(dl), calldata="0x" + (SELECTOR + r).hex(),
                        digest="0x" + drot(chain, acct, epoch, r).hex()))
    assert len({x["digest"] for x in out}) == len(out)
    return out


if __name__ == "__main__":
    assert sys.argv[1:] == ["--vectors"], __doc__
    print(json.dumps(vectors(), indent=1))
