"""Review finding R19 (Phase 8 stage 2, second independent review; docs/phase5-review-findings.md):
an EIP-8141 expiry verifier frame in a transaction of R and RB, on EELS (52ca492), at every position.
The canonical expiry contract is deployed at EXPIRY_VERIFIER, with the code the EIP gives.

A rotation carries an expiry only at frame 1, in the sponsor's place. The public mempool rules allow
one only at the front ("expiry_verify frame MAY appear only as the first frame after the proof frames"),
where R and RB refuse a rotation. EELS does not implement the mempool rules: that half is from the EIP.

Run: <eels>/.venv/bin/python frame/phase8_r19_cases.py
"""
import sys

import phase8_r1_cases as P

E, er, Frame = P.E, P.er, P.Frame
NOW = 1_000  # the block's timestamp (execution_testing's default)
PAYEE = er.RECIPIENT


def expiry(deadline):
    return Frame(mode=1, flags=0, target=P.EXPIRY_VERIFIER, gas_limit=10_000, state_gas_limit=0,
                 data=deadline.to_bytes(8, "big"))


def rotate():
    return Frame(mode=2, flags=0, target=None, gas_limit=58_000, state_gas_limit=3 * P.SLOT,
                 data=E.rotate_data(key_word=P.W, root_word=P.Rt))


def rec(flags):
    return E.verify_frame(E.REC, flags=flags)


def rotation(*frames):
    return E.tx(er.LmsSigner(P.R, 0), 1, list(frames), retiring=None)


# (name, frames, must land)
ROTATIONS = [
    ("rec, rotate (control)", [rec(3), rotate()], True),
    ("rec, sponsor, rotate (control)", [rec(2), E.sponsor_frame(), rotate()], True),
    ("rec, expiry, rotate: at deadline", [rec(3), expiry(NOW), rotate()], True),
    ("rec, expiry, rotate: 1 s late", [rec(3), expiry(NOW - 1), rotate()], False),
    ("expiry, rec, rotate", [expiry(NOW), rec(3), rotate()], False),
    ("expiry, rec, sponsor, rotate", [expiry(NOW), rec(2), E.sponsor_frame(), rotate()], False),
    ("rec, expiry, sponsor, rotate", [rec(2), expiry(NOW), E.sponsor_frame(), rotate()], False),
    ("rec, sponsor, expiry, rotate", [rec(2), E.sponsor_frame(), expiry(NOW), rotate()], False),
    ("rec, rotate, expiry", [rec(3), rotate(), expiry(NOW)], False),
]


def main():
    bad = 0
    for name, frames, lands in ROTATIONS:
        t = rotation(*frames)
        for label, code in (("R", E.CODE_R), ("RB", P.CODE_RB)):
            steps, post, _ = E.run_block([t], E.storage(P.T0, P.R, n0=0, floor=0), code=code,
                                         extra=P.EXPIRY_CONTRACT)
            s, rotated = steps[0], post[0] != E.word0(P.T0)
            got = s["outcome"] == "included" and rotated
            ok = got == lands and (got or s["outcome"] == "rejected")
            bad += not ok
            print(f"{'ok ' if ok else 'BAD'} {name:34} {label:2} {s['outcome']:8} rotated={rotated} "
                  f"{s.get('frame_gas', '')} {str(s.get('error', ''))[-70:]}")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
