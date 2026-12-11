"""Minimal RFC 8554 LMS signer (L = 1) for the frame-transaction runs: SHA-256 with M = N = 32, and
SHA-256/192 with M = N = 24 (RFC 9858 §2.1, §3, §4; the N24 sets are test-only, see
specs/lms-sha256-192-measurement.md).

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
OTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}  # N32 type -> (w, p, ls)
# RFC 9858 Table 1 (LMOTS_SHA256_N24_W1..W8) and Table 2 (LMS_SHA256_M24_H5..H25).
OTS_N24 = {5: (1, 200, 8), 6: (2, 101, 6), 7: (4, 51, 4), 8: (8, 26, 0)}  # N24 type -> (w, p, ls)
LMS_N32 = range(5, 10)  # LMS_SHA256_M32_H5..H25: h = 5 * (type - 4)
LMS_N24 = range(10, 15)  # LMS_SHA256_M24_H5..H25: h = 5 * (type - 9)


def ots_params(ots_type: int):
    """(n, w, p, ls) for an LM-OTS type code, or None."""
    if ots_type in OTS:
        return (32,) + OTS[ots_type]
    if ots_type in OTS_N24:
        return (24,) + OTS_N24[ots_type]
    return None


def lms_params(lms_type: int):
    """(m, h) for an LMS type code, or None."""
    if lms_type in LMS_N32:
        return 32, 5 * (lms_type - 4)
    if lms_type in LMS_N24:
        return 24, 5 * (lms_type - 9)
    return None


def H(*parts: bytes, n: int = 32) -> bytes:
    """SHA-256, or SHA-256/192 for n = 24: the first 24 bytes (RFC 9858 §2.1, FIPS 180-4 §7)."""
    assert n in (24, 32)
    return hashlib.sha256(b"".join(parts)).digest()[:n]


def u32(x: int) -> bytes:
    return struct.pack(">I", x)


def u16(x: int) -> bytes:
    return struct.pack(">H", x)


def coef(s: bytes, i: int, w: int) -> int:
    return (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w))) & ((1 << w) - 1)


def checksum(q_digest: bytes, w: int, ls: int) -> int:
    # 8n / w digits for an n-byte digest (256 / w at n = 32).
    return (sum((1 << w) - 1 - coef(q_digest, i, w) for i in range(8 * len(q_digest) // w)) << ls) & 0xFFFF


def digits(q_digest: bytes, w: int, p: int, ls: int) -> list:
    s = q_digest + u16(checksum(q_digest, w, ls))
    return [coef(s, i, w) for i in range(p)]


def chain(I: bytes, q: int, i: int, x: bytes, start: int, end: int) -> bytes:
    n = len(x)
    for j in range(start, end):
        x = H(I, u32(q), u16(i), bytes([j]), x, n=n)
    return x


class LmsKey:
    def __init__(self, seed: bytes, I: bytes, lms_type: int, ots_type: int):
        lp, op = lms_params(lms_type), ots_params(ots_type)
        assert lp is not None and op is not None and len(I) == 16
        # One hash for the whole key: M = N (RFC 9858 §5 uses one hash function per key).
        assert lp[0] == op[0], "LMS and LM-OTS types use different hash widths"
        self.n = op[0]
        assert len(seed) in (self.n, 32)  # RFC 9858 Appendix A uses an n-byte SEED
        self.seed, self.I, self.lms_type, self.ots_type = seed, I, lms_type, ots_type
        self.h = lp[1]
        _, self.w, self.p, self.ls = op
        n = self.n
        n_leaves = 1 << self.h
        # nodes[r] for r in [1, 2^(h+1)), RFC 8554 section 5.3
        self.nodes = [b""] * (2 * n_leaves)
        top = (1 << self.w) - 1
        for q in range(n_leaves):
            ys = [chain(I, q, i, self._x(q, i), 0, top) for i in range(self.p)]
            k = H(I, u32(q), u16(D_PBLC), *ys, n=n)
            self.nodes[n_leaves + q] = H(I, u32(n_leaves + q), u16(D_LEAF), k, n=n)
        for r in range(n_leaves - 1, 0, -1):
            self.nodes[r] = H(I, u32(r), u16(D_INTR), self.nodes[2 * r], self.nodes[2 * r + 1], n=n)

    def _x(self, q: int, i: int) -> bytes:
        # RFC 8554 Appendix A: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)
        return H(self.I, u32(q), u16(i), b"\xff", self.seed, n=self.n)

    @property
    def root(self) -> bytes:
        return self.nodes[1]

    def public_key(self) -> bytes:
        """HSS public key, L = 1 (60 bytes at n = 32, 52 at n = 24)."""
        return u32(1) + u32(self.lms_type) + u32(self.ots_type) + self.I + self.root

    def signature_length(self) -> int:
        return 4 + 4 + 4 + self.n + self.n * self.p + 4 + self.n * self.h

    def randomiser(self, q: int, attempt: int = 0) -> bytes:
        """C for leaf q. attempt 0 is PQAA spec §3.3 exactly (at n = 24, truncated to 24 bytes:
        test-only, the spec defines no N24 randomiser). attempt > 0 is for grinding, which
        the spec does not allow today (see frame/README.md): it stays deterministic, because the
        signer reruns the same search over attempts 0..n-1 for the same message."""
        if attempt == 0:
            return H(self.I, u32(q), u16(0xFFFD), b"\xff", self.seed, n=self.n)
        return H(self.I, u32(q), u16(0xFFFE), u32(attempt), self.seed, n=self.n)

    def chain_hashes(self, q: int, msg: bytes, c: bytes) -> int:
        """Chain hashes a verifier computes for this signature: sum of (2^w - 1 - digit)."""
        qd = H(self.I, u32(q), u16(D_MESG), c, msg, n=self.n)
        top = (1 << self.w) - 1
        return sum(top - a for a in digits(qd, self.w, self.p, self.ls))

    def sign(self, q: int, msg: bytes, c: bytes) -> bytes:
        assert len(c) == self.n
        qd = H(self.I, u32(q), u16(D_MESG), c, msg, n=self.n)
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
        return verify_hss(self.public_key(), sig, msg)


def verify_hss(pub: bytes, sig: bytes, msg: bytes) -> bool:
    """RFC 8554 Algorithm 6 for L = 1, SHA-256 (N32) or SHA-256/192 (N24, RFC 9858).
    Takes no key: this is the reference verifier for RFC 9858 Appendix A and cross-implementation
    vectors. Every malformed input returns False."""
    if len(pub) < 8 or pub[0:4] != u32(1) or len(sig) < 4 or sig[0:4] != u32(0):
        return False
    lms_type, ots_type = struct.unpack(">II", pub[4:12])
    lp, op = lms_params(lms_type), ots_params(ots_type)
    if lp is None or op is None or lp[0] != op[0]:
        return False
    n, w, p, ls = op
    h = lp[1]
    if len(pub) != 4 + 8 + 16 + n:
        return False
    I, root = pub[12:28], pub[28:]
    s = sig[4:]
    if len(s) != 4 + 4 + n * (p + 1) + 4 + n * h:  # exact length, no trailing bytes
        return False
    q, sig_ots = struct.unpack(">II", s[0:8])
    y_off = 8 + n
    type_off = y_off + n * p
    if sig_ots != ots_type or struct.unpack(">I", s[type_off : type_off + 4])[0] != lms_type:
        return False
    if q >= (1 << h):
        return False
    c = s[8:y_off]
    qd = H(I, u32(q), u16(D_MESG), c, msg, n=n)
    top = (1 << w) - 1
    zs = [
        chain(I, q, i, s[y_off + n * i : y_off + n * (i + 1)], a, top)
        for i, a in enumerate(digits(qd, w, p, ls))
    ]
    node = (1 << h) + q
    tmp = H(I, u32(node), u16(D_LEAF), H(I, u32(q), u16(D_PBLC), *zs, n=n), n=n)
    off = type_off + 4
    for k in range(h):
        sib = s[off + n * k : off + n * (k + 1)]
        pair = (sib, tmp) if node & 1 else (tmp, sib)
        node >>= 1
        tmp = H(I, u32(node), u16(D_INTR), *pair, n=n)
    return tmp == root
