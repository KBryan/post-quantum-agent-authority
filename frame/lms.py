"""Minimal RFC 8554 LMS signer (SHA-256, M = N = 32, L = 1) for the frame-transaction runs.

Test tooling only: keys are derived from a seed with the RFC 8554 Appendix A method, the whole
tree is held in memory, and nothing stops a leaf being used twice. No production signer for frame
transactions exists yet: the Rust key store in rust/ allocates leaves for the ERC-1271 path
(leaf = nonce) and has no per-nonce window (docs/stateful-signer-security.md, H1).

Signatures come out in HSS form (u32 Nspk = 0 || LMS signature), which is what the PQAA verifiers
and the frame account take.
"""

import hashlib
import struct

D_PBLC, D_MESG, D_LEAF, D_INTR = 0x8080, 0x8181, 0x8282, 0x8383
OTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}  # type -> (w, p, ls)


def H(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def u32(x: int) -> bytes:
    return struct.pack(">I", x)


def u16(x: int) -> bytes:
    return struct.pack(">H", x)


def coef(s: bytes, i: int, w: int) -> int:
    return (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w))) & ((1 << w) - 1)


def checksum(q_digest: bytes, w: int, ls: int) -> int:
    return (sum((1 << w) - 1 - coef(q_digest, i, w) for i in range(256 // w)) << ls) & 0xFFFF


def digits(q_digest: bytes, w: int, p: int, ls: int) -> list:
    s = q_digest + u16(checksum(q_digest, w, ls))
    return [coef(s, i, w) for i in range(p)]


def chain(I: bytes, q: int, i: int, x: bytes, start: int, end: int) -> bytes:
    for j in range(start, end):
        x = H(I, u32(q), u16(i), bytes([j]), x)
    return x


class LmsKey:
    def __init__(self, seed: bytes, I: bytes, lms_type: int, ots_type: int):
        assert len(seed) == 32 and len(I) == 16 and 5 <= lms_type <= 9 and ots_type in OTS
        self.seed, self.I, self.lms_type, self.ots_type = seed, I, lms_type, ots_type
        self.h = 5 * (lms_type - 4)
        self.w, self.p, self.ls = OTS[ots_type]
        n_leaves = 1 << self.h
        # nodes[r] for r in [1, 2^(h+1)), RFC 8554 section 5.3
        self.nodes = [b""] * (2 * n_leaves)
        top = (1 << self.w) - 1
        for q in range(n_leaves):
            ys = [chain(I, q, i, self._x(q, i), 0, top) for i in range(self.p)]
            k = H(I, u32(q), u16(D_PBLC), *ys)
            self.nodes[n_leaves + q] = H(I, u32(n_leaves + q), u16(D_LEAF), k)
        for r in range(n_leaves - 1, 0, -1):
            self.nodes[r] = H(I, u32(r), u16(D_INTR), self.nodes[2 * r], self.nodes[2 * r + 1])

    def _x(self, q: int, i: int) -> bytes:
        return H(self.I, u32(q), u16(i), b"\xff", self.seed)

    @property
    def root(self) -> bytes:
        return self.nodes[1]

    def public_key(self) -> bytes:
        """HSS public key, L = 1 (60 bytes)."""
        return u32(1) + u32(self.lms_type) + u32(self.ots_type) + self.I + self.root

    def signature_length(self) -> int:
        return 4 + 4 + 4 + 32 + 32 * self.p + 4 + 32 * self.h

    def randomiser(self, q: int, attempt: int = 0) -> bytes:
        """C for leaf q. attempt 0 is PQAA spec §3.3 exactly. attempt > 0 is for grinding, which
        the spec does not allow today (see frame/README.md): it stays deterministic, because the
        signer reruns the same search over attempts 0..n-1 for the same message."""
        if attempt == 0:
            return H(self.I, u32(q), u16(0xFFFD), b"\xff", self.seed)
        return H(self.I, u32(q), u16(0xFFFE), u32(attempt), self.seed)

    def chain_hashes(self, q: int, msg: bytes, c: bytes) -> int:
        """Chain hashes a verifier computes for this signature: sum of (2^w - 1 - digit)."""
        qd = H(self.I, u32(q), u16(D_MESG), c, msg)
        top = (1 << self.w) - 1
        return sum(top - a for a in digits(qd, self.w, self.p, self.ls))

    def sign(self, q: int, msg: bytes, c: bytes) -> bytes:
        qd = H(self.I, u32(q), u16(D_MESG), c, msg)
        ys = [chain(self.I, q, i, self._x(q, i), 0, a) for i, a in enumerate(digits(qd, self.w, self.p, self.ls))]
        node = (1 << self.h) + q
        path = []
        for _ in range(self.h):
            path.append(self.nodes[node ^ 1])
            node >>= 1
        lms_sig = u32(q) + u32(self.ots_type) + c + b"".join(ys) + u32(self.lms_type) + b"".join(path)
        return u32(0) + lms_sig

    def verify(self, sig: bytes, msg: bytes) -> bool:
        """Reference check (RFC 8554 Algorithm 6a), used to self-test the signer."""
        s = sig[4:]
        q = struct.unpack(">I", s[0:4])[0]
        c = s[8:40]
        qd = H(self.I, u32(q), u16(D_MESG), c, msg)
        top = (1 << self.w) - 1
        zs = [
            chain(self.I, q, i, s[40 + 32 * i : 72 + 32 * i], a, top)
            for i, a in enumerate(digits(qd, self.w, self.p, self.ls))
        ]
        node = (1 << self.h) + q
        tmp = H(self.I, u32(node), u16(D_LEAF), H(self.I, u32(q), u16(D_PBLC), *zs))
        off = 40 + 32 * self.p + 4
        for k in range(self.h):
            sib = s[off + 32 * k : off + 32 * k + 32]
            pair = (sib, tmp) if node & 1 else (tmp, sib)
            node >>= 1
            tmp = H(self.I, u32(node), u16(D_INTR), *pair)
        return tmp == self.root
