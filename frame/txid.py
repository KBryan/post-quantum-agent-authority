"""Phase 9, Workstream C: transaction, payload and proof identities of EIP-8141 frame transactions,
computed independently of EELS and of the upstream reference code, for four profiles.

Profiles (docs/phase9-specification-matrix.md pins each one):

  RLP-M     EIP-8141 master d2bd6d42 (merged). RLP payload; 40-byte SHAKE256 signature hash over the
            payload with each proof elided to [claim, len(proof)]; transaction hash
            keccak(0x06 || rlp([sigHash32, witnessHash])), witnessHash = keccak(concat keccak(proof_i)).
            The same hash serves JSON-RPC and gossip.
  RLP-74    EIPs PR #12974 @ 8fa14ad8 (open) on RLP-M: transaction hash = sigHash32 (JSON-RPC);
            full hash = keccak(0x06 || rlp(full payload)) (gossip).
  SSZ-45    EIPs PR #12845 @ 63e36f07 (open): SSZ with SHAKE256/320 tree hashes (EIP-8526 as in
            #12937 @ db1371b0, open). sigHash40 = SHAKE256/320(0x81 || payloadRoot || domain);
            transaction hash keccak(0x06 || txRoot), txRoot = H(payloadRoot, proofsRoot).
  SSZ-45B   SSZ-45 with the change Ben Adams proposed in review 6409573710 (2026-12-18): transaction
            hash = sigHash32 (JSON-RPC), full hash = keccak(0x06 || serialize(tx)) (gossip), txRoot for
            inclusion proofs. Not written in any PR: an analytical profile.

Added after Phase 9, and not part of its matrix:

  SSZ-45T   EIPs PR #12845 @ c3fefb29 (2026-12-20): see c3_sig_hash_40 below.
  RLP-M2    EIP-8141 master c1f411a6 (merged 2026-12-19). As RLP-M, but an elided proof frame has ELIDED_FLAG
            set and data = claim || u32be(len(proof)); transaction hash = sigHash32 (JSON-RPC); payload hash =
            keccak(0x06 || rlp(full payload)) (gossip).

Nothing here imports EELS or remerkleable: it uses hashlib only (Keccak-256 needs OpenSSL >= 3.2,
which the EELS virtualenv has). identity_vectors.py checks every function against the upstream
vectors before using it.
"""

import hashlib

FRAME_TX_TYPE = 0x06
DEFAULT, VERIFY, SENDER, PROOF = 0, 1, 2, 3


def keccak(b: bytes) -> bytes:
    h = hashlib.new("keccak-256")
    h.update(b)
    return h.digest()


def shake320(b: bytes) -> bytes:
    return hashlib.shake_256(b).digest(40)


# ----------------------------------------------------------------------------------------------
# Claims (EIP-8141 d2bd6d42 "Proof Frames")

def claim_length(data: bytes) -> int:
    assert len(data) >= 2
    k, m = data[0], data[1]
    assert 32 <= k <= 64 and 32 <= m <= 64, "claim field length out of range"
    assert len(data) >= 2 + k + m, "claim longer than data"
    assert any(data[2:2 + k]), "claim key cannot be zero"
    return 2 + k + m


def resolve_claim(claim_or_data: bytes, sig_hash_40: bytes) -> bytes:
    end = claim_length(claim_or_data)
    start = 2 + claim_or_data[0]
    m = claim_or_data[1]
    if m in (32, 40) and claim_or_data[start:end] == bytes(m):
        return claim_or_data[:start] + sig_hash_40[:m]
    return claim_or_data[:end]


# ----------------------------------------------------------------------------------------------
# RLP

def rlp(item) -> bytes:
    if isinstance(item, int):
        item = b"" if item == 0 else item.to_bytes((item.bit_length() + 7) // 8, "big")
    if isinstance(item, (bytes, bytearray)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _len(len(item), 0x80) + item
    payload = b"".join(rlp(x) for x in item)
    return _len(len(payload), 0xC0) + payload


def _len(n: int, offset: int) -> bytes:
    if n < 56:
        return bytes([offset + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(b)]) + b


def rlp_decode(b: bytes):
    item, rest = _dec(b)
    assert rest == b"", "trailing bytes"
    return item


def _dec(b: bytes):
    p = b[0]
    if p < 0x80:
        return b[:1], b[1:]
    if p < 0xB8:
        n = p - 0x80
        return b[1:1 + n], b[1 + n:]
    if p < 0xC0:
        ll = p - 0xB7
        n = int.from_bytes(b[1:1 + ll], "big")
        return b[1 + ll:1 + ll + n], b[1 + ll + n:]
    if p < 0xF8:
        n, off = p - 0xC0, 1
    else:
        ll = p - 0xF7
        n, off = int.from_bytes(b[1:1 + ll], "big"), 1 + ll
    body, rest, items = b[off:off + n], b[off + n:], []
    while body:
        x, body = _dec(body)
        items.append(x)
    return items, rest


def as_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


class RlpTx:
    """A frame transaction in the RLP form of d2bd6d42:
    [chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes],
    frames = [[mode, flags, target, [execution, state], value, data], ...], fees = [max_fee, max_prio]."""

    def __init__(self, chain_id, nonce_keys, nonce, sender, frames, fees, blobs):
        self.chain_id, self.nonce_keys, self.nonce, self.sender = chain_id, list(nonce_keys), nonce, sender
        self.frames = [list(f) for f in frames]  # [mode, flags, target(bytes|b""), [exe, state], value, data]
        self.fees, self.blobs = list(fees), list(blobs)

    @classmethod
    def decode(cls, raw: bytes) -> "RlpTx":
        assert raw[0] == FRAME_TX_TYPE
        c, nk, n, s, fr, fe, bl = rlp_decode(raw[1:])
        frames = [[as_int(f[0]), as_int(f[1]), f[2], [as_int(f[3][0]), as_int(f[3][1])], as_int(f[4]), f[5]] for f in fr]
        return cls(as_int(c), [as_int(x) for x in nk], as_int(n), s, frames, [as_int(x) for x in fe], bl)

    def _fields(self, frames):
        return [self.chain_id, self.nonce_keys, self.nonce, self.sender, frames, self.fees, self.blobs]

    def encode(self) -> bytes:
        return bytes([FRAME_TX_TYPE]) + rlp(self._fields(self.frames))

    def elided_frames(self):
        out = []
        for f in self.frames:
            if f[0] == PROOF:
                end = claim_length(f[5])
                out.append(f[:5] + [[f[5][:end], len(f[5]) - end]])
            else:
                out.append(f)
        return out

    def signing_preimage(self) -> bytes:
        return bytes([FRAME_TX_TYPE]) + rlp(self._fields(self.elided_frames()))

    def proofs(self):
        return [f[5][claim_length(f[5]):] for f in self.frames if f[0] == PROOF]


def rlp_sig_hash_40(tx: RlpTx) -> bytes:
    return shake320(tx.signing_preimage())


def rlp_witness_hash(tx: RlpTx) -> bytes:
    return keccak(b"".join(keccak(p) for p in tx.proofs()))


def rlp_m_tx_hash(tx: RlpTx) -> bytes:
    """RLP-M: the identifying hash for JSON-RPC and gossip."""
    return keccak(bytes([FRAME_TX_TYPE]) + rlp([rlp_sig_hash_40(tx)[:32], rlp_witness_hash(tx)]))


def rlp_74_full_hash(tx: RlpTx) -> bytes:
    """RLP-74: the gossip hash of the full typed transaction."""
    return keccak(tx.encode())


ELIDED_FLAG = 0x40


def rlp_m2_elide(frame):
    """RLP-M2: elide one frame. A frame that is already elided is returned unchanged."""
    mode, flags, target, limits, value, data = frame
    if mode != PROOF or flags & ELIDED_FLAG:
        return frame
    end = claim_length(data)
    return [mode, flags | ELIDED_FLAG, target, limits, value, data[:end] + (len(data) - end).to_bytes(4, "big")]


def rlp_m2_signing_preimage(tx: RlpTx) -> bytes:
    return bytes([FRAME_TX_TYPE]) + rlp(tx._fields([rlp_m2_elide(f) for f in tx.frames]))


def rlp_m2_sig_hash_40(tx: RlpTx) -> bytes:
    return shake320(rlp_m2_signing_preimage(tx))


def rlp_m2_tx_hash(tx: RlpTx) -> bytes:
    """RLP-M2: the identifying hash for JSON-RPC. It covers no proof bytes."""
    return rlp_m2_sig_hash_40(tx)[:32]


def rlp_m2_payload_hash(tx: RlpTx) -> bytes:
    """RLP-M2: the gossip hash of the full typed transaction."""
    return keccak(tx.encode())


# ----------------------------------------------------------------------------------------------
# SSZ with SHAKE256/320 (EIP-8526 per #12937; EIP-7495, EIP-7916, EIP-8016)

CHUNK = 40
ZERO = bytes(CHUNK)


def h(a: bytes, b: bytes) -> bytes:
    assert len(a) <= CHUNK and len(b) <= CHUNK
    return shake320(a.ljust(CHUNK, b"\0") + b.ljust(CHUNK, b"\0"))


def pack(data: bytes):
    if not data:
        return []
    return [data[i:i + CHUNK].ljust(CHUNK, b"\0") for i in range(0, len(data), CHUNK)]


def merkleize(chunks, limit=None) -> bytes:
    n = len(chunks) if limit is None else limit
    assert len(chunks) <= n
    size = 1
    while size < n:
        size *= 2
    layer = list(chunks) + [ZERO] * (size - len(chunks))
    if not layer:
        return ZERO
    while len(layer) > 1:
        layer = [h(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def merkleize_progressive(chunks, num_leaves=1) -> bytes:
    if not chunks:
        return ZERO
    return h(merkleize(chunks[:num_leaves], num_leaves), merkleize_progressive(chunks[num_leaves:], num_leaves * 4))


def mix_in_length(root: bytes, n: int) -> bytes:
    return h(root, n.to_bytes(32, "little"))


def mix_in_selector(root: bytes, sel: int) -> bytes:
    return h(root, bytes([sel]))


def mix_in_active_fields(root: bytes, active) -> bytes:
    bits = 0
    for i, a in enumerate(active):
        bits |= (1 if a else 0) << i
    return h(root, bits.to_bytes((len(active) + 7) // 8, "little"))


def uint_root(v: int, size: int) -> bytes:
    return v.to_bytes(size, "little").ljust(CHUNK, b"\0")


def bytevector_root(b: bytes) -> bytes:
    return merkleize(pack(b), (len(b) + CHUNK - 1) // CHUNK)


def progressive_bytes_root(b: bytes) -> bytes:
    return mix_in_length(merkleize_progressive(pack(b)), len(b))


def progressive_container_root(field_roots) -> bytes:
    return mix_in_active_fields(merkleize_progressive(list(field_roots)), [1] * len(field_roots))


class SszTx:
    """A frame transaction in the SSZ form of #12845 @ 63e36f07. Frames are (mode, flags, target(20),
    (execution, state), value, data); a proof frame's data is claim || u32be(len(proof)), and the
    proofs are a list beside the payload, one per proof frame, in frame order."""

    def __init__(self, chain_id, nonce_keys, nonce, sender, frames, fees, blobs, proofs):
        self.chain_id, self.nonce_keys, self.nonce, self.sender = chain_id, list(nonce_keys), nonce, sender
        self.frames, self.fees, self.blobs, self.proofs = [tuple(f) for f in frames], tuple(fees), list(blobs), list(proofs)

    # roots
    def frame_root(self, f) -> bytes:
        mode, flags, target, (exe, st), value, data = f
        basic = progressive_container_root([
            uint_root(mode, 1), uint_root(flags, 1), bytevector_root(target),
            progressive_container_root([uint_root(exe, 8), uint_root(st, 8)]),
            uint_root(value, 32), progressive_bytes_root(data)])
        return mix_in_selector(basic, 0x01)

    def payload_root(self) -> bytes:
        basic = progressive_container_root([
            uint_root(self.chain_id, 32),
            mix_in_length(merkleize_progressive([uint_root(k, 32) for k in self.nonce_keys]), len(self.nonce_keys)),
            uint_root(self.nonce, 8),
            bytevector_root(self.sender),
            mix_in_length(merkleize_progressive([self.frame_root(f) for f in self.frames]), len(self.frames)),
            progressive_container_root([uint_root(self.fees[0], 32), uint_root(self.fees[1], 32)]),
            mix_in_length(merkleize_progressive([bytevector_root(b) for b in self.blobs]), len(self.blobs)),
        ])
        return mix_in_selector(basic, 0x01)

    def proof_roots(self):
        return [progressive_bytes_root(p) for p in self.proofs]

    def proofs_root(self, roots=None) -> bytes:
        roots = self.proof_roots() if roots is None else roots
        return mix_in_length(merkleize_progressive(list(roots)), len(roots))

    def tx_root(self, proofs_root=None) -> bytes:
        return merkleize([self.payload_root(), self.proofs_root() if proofs_root is None else proofs_root])

    # serialization (SSZ; offsets are u32 little-endian)
    def _frame_bytes(self, f) -> bytes:
        mode, flags, target, (exe, st), value, data = f
        fixed = (bytes([mode, flags]) + target + exe.to_bytes(8, "little") + st.to_bytes(8, "little")
                 + value.to_bytes(32, "little"))
        return bytes([0x01]) + fixed + (len(fixed) + 4).to_bytes(4, "little") + data

    def encode(self) -> bytes:
        frames = [self._frame_bytes(f) for f in self.frames]
        frames_ser = _var_list(frames)
        nk = b"".join(k.to_bytes(32, "little") for k in self.nonce_keys)
        fees = self.fees[0].to_bytes(32, "little") + self.fees[1].to_bytes(32, "little")
        blobs = b"".join(self.blobs)
        fixed_len = 32 + 4 + 8 + 20 + 4 + 64 + 4
        o_nk = fixed_len
        o_fr = o_nk + len(nk)
        o_bl = o_fr + len(frames_ser)
        payload = (self.chain_id.to_bytes(32, "little") + o_nk.to_bytes(4, "little") + self.nonce.to_bytes(8, "little")
                   + self.sender + o_fr.to_bytes(4, "little") + fees + o_bl.to_bytes(4, "little") + nk + frames_ser + blobs)
        payload = bytes([0x01]) + payload
        proofs = _var_list(self.proofs)
        return (8).to_bytes(4, "little") + (8 + len(payload)).to_bytes(4, "little") + payload + proofs


def _var_list(items) -> bytes:
    off = 4 * len(items)
    head, body = b"", b""
    for it in items:
        head += (off + len(body)).to_bytes(4, "little")
        body += it
    return head + body


DOMAIN_FRAME_TX = bytes.fromhex("06000008")


def ssz_signing_preimage(tx: SszTx) -> bytes:
    return b"\x81" + tx.payload_root() + DOMAIN_FRAME_TX + bytes(36)


def ssz_sig_hash_40(tx: SszTx) -> bytes:
    return shake320(ssz_signing_preimage(tx))


def ssz_45_tx_hash(tx: SszTx, proofs_root=None) -> bytes:
    return keccak(bytes([FRAME_TX_TYPE]) + tx.tx_root(proofs_root))


def ssz_45b_full_hash(tx: SszTx) -> bytes:
    return keccak(bytes([FRAME_TX_TYPE]) + tx.encode())


# ----------------------------------------------------------------------------------------------
# SSZ-45T: #12845 @ c3fefb29 (2026-12-20). RLP on the wire, as RLP-M2 but every target explicit (20 bytes) and no
# ELIDED_FLAG; the hashes come from the SSZ tree of ssz_transaction(tx). Transaction hash = sigHash32 (JSON-RPC);
# payload hash = txRoot[:32] (gossip); the floor counts 70 bytes per frame plus its data.

def num(x) -> int:
    return x if isinstance(x, int) else int.from_bytes(x, "big")


def ssz_of_rlp(tx: RlpTx) -> SszTx:
    """ssz_transaction(tx) of #12845 @ 0bbcebe8 and c3fefb29. Refuses an implicit target, which neither allows."""
    frames, proofs = [], []
    for mode, flags, target, limits, value, data in tx.frames:
        if num(mode) == PROOF:
            end = claim_length(data)
            proofs.append(data[end:])
            data = data[:end] + len(data[end:]).to_bytes(4, "big")
        assert len(target) == 20, "a frame's target must be explicit"
        frames.append((num(mode), num(flags), target, (num(limits[0]), num(limits[1])), num(value), data))
    return SszTx(num(tx.chain_id), [num(k) for k in tx.nonce_keys], num(tx.nonce), tx.sender, frames,
                 [num(f) for f in tx.fees], tx.blobs, proofs)


def c3_explicit(frames, sender: bytes):
    """Frames with each empty target replaced by the sender, as c3fefb29 requires (it has no null target)."""
    return [[f[0], f[1], f[2] or sender, *f[3:]] for f in frames]


def c3_sig_hash_40(tx: RlpTx) -> bytes:
    return ssz_sig_hash_40(ssz_of_rlp(tx))


def c3_tx_hash(tx: RlpTx) -> bytes:
    return c3_sig_hash_40(tx)[:32]


def c3_payload_hash(tx: RlpTx) -> bytes:
    return ssz_of_rlp(tx).tx_root()[:32]


def c3_floor_bytes(frame) -> int:
    """Bytes the c3fefb29 floor counts for one frame: 70 for its other fields, plus its data."""
    return 70 + len(frame[5])


# ----------------------------------------------------------------------------------------------
# One record of all identities, per profile

def identities_rlp(tx: RlpTx) -> dict:
    s40 = rlp_sig_hash_40(tx)
    return {
        "R_P": None,  # RLP-M has no payload commitment apart from the signing preimage
        "signing_preimage_keccak": keccak(tx.signing_preimage()).hex(),
        "R_pi": rlp_witness_hash(tx).hex(),  # ordered proof commitment: the witness hash
        "H_sig32": s40[:32].hex(), "H_sig40": s40.hex(),
        "RLP-M.H_rpc": rlp_m_tx_hash(tx).hex(), "RLP-M.H_full": rlp_m_tx_hash(tx).hex(),
        "RLP-74.H_rpc": s40[:32].hex(), "RLP-74.H_full": rlp_74_full_hash(tx).hex(),
        "R_TX": keccak(tx.encode()).hex(),  # the trie value is the typed payload; its hash
    }


def identities_ssz(tx: SszTx) -> dict:
    s40 = ssz_sig_hash_40(tx)
    return {
        "R_P": tx.payload_root().hex(), "R_pi": tx.proofs_root().hex(), "R_TX": tx.tx_root().hex(),
        "H_sig32": s40[:32].hex(), "H_sig40": s40.hex(),
        "SSZ-45.H_rpc": ssz_45_tx_hash(tx).hex(), "SSZ-45.H_full": ssz_45_tx_hash(tx).hex(),
        "SSZ-45B.H_rpc": s40[:32].hex(), "SSZ-45B.H_full": ssz_45b_full_hash(tx).hex(),
    }
