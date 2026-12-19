"""Review finding R20 (docs/phase5-review-findings.md): frame 0's execution gas, on EELS (52ca492).

The recovery signer computes the gas its VERIFY frame needs (`recovery_verify_gas` in
rust/src/frame.rs) and refuses a rotation with less. This script measures that gas on R and RB and
writes rust/tests/data/phase8_r20_gas.json, which rust/tests/phase8_r20.rs compares with the
signer's number, so CI needs no EELS.

1. `used`: gas used, for every LMS height and LM-OTS type and every shape of a rotation.
2. `limits`: rotations whose frame 0 has exactly the gas it needs (lands), and one less (rejected),
   on R. Drec commits to that gas, so the need moves with the limit: the fee cap is varied until
   the signature costs the amount wanted.

The keys have one real leaf each. Its siblings are arbitrary and the root follows from them, so
the tall trees cost nothing; the account cannot tell.

Run: <eels>/.venv/bin/python frame/phase8_r20_cases.py [--check]
"""
import hashlib
import json
import sys

import lms as L
import phase8_r1_cases as P

E = P.E
OUT = P.ROOT.parent / "rust" / "tests" / "data" / "phase8_r20_gas.json"
LEAF = {5: 21, 6: 700, 7: 12_345, 8: 777_777, 9: 22_222_222}
AMPLE = 6_000_000


class OneLeafKey(L.LmsKey):
    def __init__(self, lms_type, ots_type, q):
        d = hashlib.sha256(b"pqaa-r20-%d-%d-%d" % (lms_type, ots_type, q)).digest()
        self.seed, self.I, self.lms_type, self.ots_type = d, hashlib.sha256(d).digest()[:16], lms_type, ots_type
        self.n, self.h, (self.w, self.p, self.ls) = 32, 5 * (lms_type - 4), L.OTS[ots_type]
        ys = [L.chain(self.I, q, i, self._x(q, i), 0, (1 << self.w) - 1) for i in range(self.p)]
        k = L.H(self.I, L.u32(q), L.u16(L.D_PBLC), *ys)
        r = (1 << self.h) + q
        self.nodes = {r: L.H(self.I, L.u32(r), L.u16(L.D_LEAF), k)}
        while r > 1:
            self.nodes[r ^ 1] = hashlib.sha256(d + L.u32(r)).digest()
            left, right = self.nodes[r & ~1], self.nodes[r | 1]
            r >>= 1
            self.nodes[r] = L.H(self.I, L.u32(r), L.u16(L.D_INTR), left, right)


def rotation(key, q, gas, sponsor=None, data=b"", blobs=0, cap=E.REC_CAP):
    frames = [E.verify_frame(E.rd.recovery_data(cap), flags=2 if sponsor else 3, gas=gas)]
    if sponsor:
        target = {"code": E.SPONSOR, "secp256k1": E.EOA_SPONSOR, "p256": E.P256_SPONSOR}[sponsor]
        frames.append(P.Frame(mode=1, flags=1, target=target, gas_limit=20_000, state_gas_limit=0, data=data))
    frames.append(P.Frame(mode=2, flags=0, target=None, gas_limit=58_000, state_gas_limit=3 * P.SLOT,
                          data=E.rotate_data(key_word=P.W, root_word=P.Rt)))
    extra = {"secp256k1": [E.EOA_SPONSOR], "p256": [E.P256_AUTHORISER]}.get(sponsor, [])
    return E.tx(P.er.LmsSigner(key, q), 1, frames, blobs=P.BLOB * blobs or None, extra_sigs=extra)


def run(key, t):
    """Frame 0's gas on (R, RB): a number, or None if the transaction is rejected."""
    out = []
    for code in (E.CODE_R, P.CODE_RB):
        steps, post, _ = E.run_block([t], E.storage(P.T0, key), code=code)
        s = steps[0]
        landed = s["outcome"] == "included" and s["frames"][-1] == E.OK and post[0] == P.W
        assert landed or "frame 0" in s["error"].lower() or "verify" in s["error"].lower(), s
        out.append(s["frame_gas"][0] if landed else None)
    return out


def record(name, key, q, t, **kw):
    print(f"{name:34} {kw}", flush=True)
    return dict(name=name, seed=key.seed.hex(), id=key.I.hex(), lmsType=key.lms_type, otsType=key.ots_type,
                leaf=q, retiringKey=f"0x{E.word0(P.T0):064x}", tx=E.tx_json(t), **kw)


def used():
    shapes = [("sponsor", dict(sponsor="code")), ("secp256k1", dict(sponsor="secp256k1")),
              ("p256", dict(sponsor="p256")), ("blobs_1", dict(blobs=1)), ("blobs_6", dict(blobs=6)),
              ("sponsor_blobs_6", dict(sponsor="secp256k1", blobs=6))]
    shapes += [(f"data_{n}", dict(sponsor="code", data=bytes(n))) for n in (1, 32, 33, 4_000, 5_000)]
    cases = [(f"H{5 * (lt - 4)}_W{1 << (ot - 1)}", lt, ot, q, {}) for lt, q in LEAF.items() for ot in L.OTS]
    cases += [("leaf_0", 5, 2, 0, {}), ("leaf_31", 5, 2, 31, {}),
              ("data_20000", 5, 2, 3, dict(sponsor="code", data=bytes(20_000)))]
    cases += [(f"{n}_W{1 << (ot - 1)}", 5, ot, 3, kw) for ot in (2, 4) for n, kw in shapes]
    for name, lt, ot, q, kw in cases:
        key = OneLeafKey(lt, ot, q)
        t = rotation(key, q, AMPLE, **kw)
        r, rb = run(key, t)
        assert r and rb == r - 12, (name, r, rb)
        yield record(name, key, q, t, gasUsedR=r)


def limits():
    for ot in L.OTS:
        key, q = OneLeafKey(5, ot, 3), 3
        r0 = E.word0(P.T0).to_bytes(32, "big")

        def hashes(t):
            return key.chain_hashes(q, E.rd.recovery_digest(E.tx_json(t), r0), key.randomiser(q))

        t = rotation(key, q, AMPLE)
        target = hashes(t)
        need = run(key, t)[0]
        for name, limit in (("exact", need), ("one_short", need - 1)):
            # The fee cap is in Drec and costs no gas: try caps until the signature costs `need`.
            t = next(t for i in range(100_000) if hashes(t := rotation(key, q, limit, cap=E.REC_CAP + i)) == target)
            got = run(key, t)[0]
            assert got == (need if name == "exact" else None), (ot, name, got)
            yield record(f"W{key.w}_{name}", key, q, t, landsOnR=name == "exact")


def main():
    text = json.dumps(dict(used=list(used()), limits=list(limits())), indent=1) + "\n"
    if "--check" in sys.argv:
        same = OUT.read_text() == text
        print("committed JSON matches:", same)
        sys.exit(0 if same else 1)
    OUT.write_text(text)


if __name__ == "__main__":
    main()
