"""leanSPHINCS as EIPs PR #12845 @ 1d62dd5e pins it: ethereum/lean-sphincs @ 27c690a (20-byte hashes, FORS 17x10).

40-byte public key (PK.seed || PK.root), 40-byte messages only, 6,772-byte signatures. The scheme is the upstream Python
signer, vendored unchanged in upstream/lean-sphincs-27c690a/sphincs.py. Its pure-Python Keccak would take minutes per
key, so this module swaps in hashlib's Keccak-256 and SHAKE256, after checking on import that they give the same bytes as
the upstream sponge. verify(..., reference=True) runs the upstream code with its own sponge, for an independent check.

TEST KEYS ONLY: keys come from public seeds.
"""
import contextlib
import functools
import hashlib
import importlib.util
import pathlib

_SRC = pathlib.Path(__file__).resolve().parent / "upstream" / "lean-sphincs-27c690a" / "sphincs.py"
_spec = importlib.util.spec_from_file_location("lean_sphincs_27c690a", _SRC)
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

PK_LEN, MSG_LEN, SIG_LEN = 2 * ref.N, ref.MSG_LEN, ref.SIG
assert (PK_LEN, MSG_LEN, SIG_LEN) == (40, 40, 6772)
_SLOW = (ref.keccak256, ref.shake256)


def _keccak256(data):
    h = hashlib.new("keccak-256")
    h.update(data)
    return h.digest()


def _shake256(data, length):
    return hashlib.shake_256(data).digest(length)


# The upstream sponge's own self-test, then agreement on lengths around the 136-byte rate and a squeeze past one block.
assert _SLOW[0](b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
for _n in (0, 1, 62, 135, 136, 137, 271, 272, 300):
    _x = bytes((7 * i + _n) % 256 for i in range(_n))
    assert _SLOW[0](_x) == _keccak256(_x), _n
    for _m in (20, 52, 136, 137, 800):
        assert _SLOW[1](_x, _m) == _shake256(_x, _m), (_n, _m)
ref.keccak256, ref.shake256 = _keccak256, _shake256


@contextlib.contextmanager
def _upstream_sponge():
    fast = ref.keccak256, ref.shake256
    ref.keccak256, ref.shake256 = _SLOW
    try:
        yield
    finally:
        ref.keccak256, ref.shake256 = fast


@functools.lru_cache(maxsize=None)
def _keygen(seed, profile):
    return ref.keygen(seed, profile)


class SecretKey:
    def __init__(self, seed: bytes, profile: int = ref.STANDARD):
        self.public_key, self._sk = _keygen(seed, profile)

    @classmethod
    def from_tag(cls, tag: str):
        return cls(tag.encode().ljust(ref.SEED_LEN, b"\0"))

    def sign(self, msg: bytes) -> bytes:
        if len(msg) != MSG_LEN:
            raise ValueError(f"leanSPHINCS @ 27c690a signs {MSG_LEN}-byte messages, not {len(msg)}")
        sig = ref.sign(self._sk, msg)
        if sig is None:
            raise RuntimeError("leanSPHINCS search exhausted")
        assert len(sig) == SIG_LEN
        return sig


def verify(pk: bytes, msg: bytes, sig: bytes, reference: bool = False) -> bool:
    if not reference:
        return ref.verify(pk, msg, sig)
    with _upstream_sponge():
        return ref.verify(pk, msg, sig)


if __name__ == "__main__":
    import time
    t = time.time()
    k = SecretKey.from_tag("pqaa-lean-selftest")
    m = bytes(range(MSG_LEN))
    s = k.sign(m)
    print(f"keygen + sign {time.time() - t:.1f}s; pk {k.public_key.hex()}")
    assert verify(k.public_key, m, s) and verify(k.public_key, m, s, reference=True)
    assert not verify(k.public_key, m[::-1], s) and not verify(k.public_key, m, s[:-1] + bytes([s[-1] ^ 1]), reference=True)
    pk0, sk0 = ref.keygen(bytes(32), ref.STANDARD)
    print("ok; upstream seed-0 key", pk0.hex())
