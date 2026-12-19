"""Review finding R16 (Phase 8 stage 2, second independent review; docs/phase5-review-findings.md):
rotations that the recovery signer signs and EELS (52ca492) rejects before execution, on R and RB.
The signer side is rust/tests/phase8_r14_r17.rs.

Run: <eels>/.venv/bin/python frame/phase8_r16_cases.py
"""
import sys

import phase8_r1_cases as P

E = P.E
CASES = [  # (name, rotation kwargs, the rejection's text, or None for a control)
    ("control_sponsored", dict(flags=2, sponsor=True), None),
    ("sponsor_flags_3", dict(flags=2, sponsor=True, sponsor_flags=3), "approve execution frame must target sender"),
    ("rotate_gas_16000000", dict(gas=16_000_000), None),
    ("rotate_gas_16777217", dict(gas=16_777_217), "exceeds TX_MAX_GAS_LIMIT"),
]
bad = 0
for name, kw, want in CASES:
    for label, code in (("R", E.CODE_R), ("RB", P.CODE_RB)):
        t = P.rotation(new_word=P.W, new_root=P.Rt, **kw)
        steps, post, _ = E.run_block([t], E.storage(P.T0, P.R, n0=0, floor=0), code=code)
        s, rotated = steps[0], post[0] != E.word0(P.T0)
        error = str(s.get("error", ""))
        ok = (s["outcome"] == "included" and rotated) if want is None else (
            s["outcome"] == "rejected" and not rotated and want in error)
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {name:22} {label:2} {s['outcome']} {error[-90:]}")
sys.exit(bool(bad))
