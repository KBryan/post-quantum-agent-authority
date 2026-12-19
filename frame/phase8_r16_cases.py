"""Review finding R16 (Phase 8 stage 2, second independent review; docs/phase5-review-findings.md):
the protocol's static rules that a rotation can break, on EELS (52ca492), R and RB.

1. Each static-rule case of phase8_r1_cases.py is rejected for the rule it is named after.
2. The gas cap in the two forms that the fixture has no case for: a sponsor with a secp256k1 entry,
   and a transaction whose calldata floor is above its execution gas. Each is included at the
   cap and rejected one unit (one byte) above it. `capped_gas` in rust/src/frame.rs must give
   the same boundaries: rust/tests/phase8_r14_r17.rs reads the numbers below.

Run: <eels>/.venv/bin/python frame/phase8_r16_cases.py
"""
import sys

import phase8_r1_cases as P

E = P.E
REASONS = {
    "sponsor_flags_2": "approve execution frame must target sender",
    "sponsor_flags_3": "approve execution frame must target sender",
    "sponsor_is_expiry_verifier": "expiry verifier frame with flags",
    "sponsor_frame_value": "only sender frames can transfer value",
    "recovery_frame_value": "only sender frames can transfer value",
    "blobs_7": "Max allowed: 6",
    "blob_version_2": "invalid blob versioned hash",
    "state_gas_total_64_bits": "total frame gas overflows",
    "gas_cap_plus_1": "exceeds TX_MAX_GAS_LIMIT",
    "gas_cap_sponsored_plus_1": "exceeds TX_MAX_GAS_LIMIT",
}
SECP_GAS = 16_386_475    # rotate gas at the cap, with EOA_SPONSOR's frame and entry
FLOOR_BYTES = 257_336    # sponsor frame data (zero bytes) at the cap
bad = 0


def check(name, t, want):
    """`want`: the rejection's text, or None if the rotation must land."""
    global bad
    for label, code in (("R", E.CODE_R), ("RB", P.CODE_RB)):
        steps, post, _ = E.run_block([t], E.storage(P.T0, P.R, n0=0, floor=0), code=code)
        s, rotated, error = steps[0], post[0] != E.word0(P.T0), str(steps[0].get("error", ""))
        ok = (s["outcome"] == "included" and rotated) if want is None else (
            s["outcome"] == "rejected" and not rotated and want in error)
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {name:28} {label:2} {s['outcome']} {error[-75:]}")


def eoa_sponsored(gas):
    frames = [E.verify_frame(E.REC, flags=2), E.sponsor_frame(target=E.EOA_SPONSOR),
              P.Frame(mode=2, flags=0, target=None, gas_limit=gas, state_gas_limit=3 * P.SLOT,
                      data=E.rotate_data(key_word=P.W, root_word=P.Rt))]
    return E.tx(P.er.LmsSigner(P.R, 0), 1, frames, extra_sigs=[E.EOA_SPONSOR])


def floor(n):
    # Frame 0 hashes every frame's data for Drec, so it needs far more gas than usual here.
    return P.rotation(P.W, P.Rt, flags=2, sponsor=True, sponsor_data=bytes(n), verify_gas=2_000_000)


by_name = {c[0]: c for c in P.CASES}
for name, want in REASONS.items():
    check(name, P.rotation(**by_name[name][3]), want)
CAP = "exceeds TX_MAX_GAS_LIMIT"
check("secp256k1 sponsor, at cap", eoa_sponsored(SECP_GAS), None)
check("secp256k1 sponsor, cap + 1", eoa_sponsored(SECP_GAS + 1), CAP)
check("calldata floor, at cap", floor(FLOOR_BYTES), None)
check("calldata floor, 1 byte more", floor(FLOOR_BYTES + 1), CAP)
sys.exit(bool(bad))
