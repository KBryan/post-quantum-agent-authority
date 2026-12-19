"""Review finding R1 (Phase 8 stage 2 independent review; docs/phase8-r1-design.md): the recovery
signer's `check_rotation` accepts rotations that PqaaFrameAccountR and RB always reject, so the
signer spends a recovery leaf on them.

Builds one rotation per case, runs it on EELS (52ca492) against R and against RB, and writes the
cases with both verdicts to rust/tests/data/phase8_r1_rotations.json. The Rust test
rust/tests/phase8_r1_signer_gap.rs reads that file, so CI needs no EELS.

Each case has a category, which is what the signer should do with it:
  accept    the account accepts it; the signer must sign it.
  reject    the account rejects it, and the signer has what it needs to see that
            (the transaction, --retiring-key, --recovery-floor and its own key); it must refuse.
  residual  the account rejects it for a reason the signer cannot see (the retired-tree set, a
            well-formed but wrong --retiring-key); documented, not checked.
  stricter  the account accepts it, but a signer that cannot see slot 2 may refuse it: after a
            rotation the account needs one slot's state gas; a conservative signer asks for two.
            Which the signer does is a design choice (docs/phase8-r1-design.md section 4).
            Also a rotation with an expiry verifier frame in the sponsor's place (R19).
The script asserts that every case's EELS verdict matches its category, on both accounts.

Run: <eels>/.venv/bin/python frame/phase8_r1_cases.py [--check]
  --check: compare with the committed JSON instead of writing it.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_rotation as E  # noqa: E402
import eels_run as er  # noqa: E402
from ethereum.crypto.hash import keccak256 as k256  # noqa: E402
from execution_testing import Account, Address, Frame, Hash  # noqa: E402

OUT = ROOT.parent / "rust" / "tests" / "data" / "phase8_r1_rotations.json"
CODE_RB = bytes.fromhex((ROOT / "out" / "PqaaFrameAccountRB.hex").read_text().strip())
SLOT = 97_920  # EIP-8037 state gas per new slot (64 bytes x 1,530)
T0, T1, T2, R = E.T0, E.T1, E.T2, E.R


def retired_slot(key: E.LmsKey) -> int:
    i = (E.word0(key) >> 64) & ((1 << 128) - 1)
    return int.from_bytes(k256(i.to_bytes(32, "big") + (6).to_bytes(32, "big")), "big")


def rotation(new_word, new_root, *, flags=3, gas=58_000, sgas=3 * SLOT, sponsor=False, q=0,
             retiring=None, sponsor_flags=1, rotate_flags=0, sponsor_target=None, sponsor_value=0, sponsor_data=b"",
             recovery_value=0, blobs=None, verify_gas=None):
    v = E.verify_frame(E.REC, flags=flags)
    frames = [Frame(mode=v.mode, flags=v.flags, target=None, gas_limit=verify_gas or v.gas_limit, state_gas_limit=0,
                    data=v.data, value=recovery_value)]
    if sponsor:
        f = E.sponsor_frame()
        frames.append(Frame(mode=f.mode, flags=sponsor_flags, target=sponsor_target or f.target,
                            gas_limit=f.gas_limit, state_gas_limit=0, value=sponsor_value, data=sponsor_data))
    frames.append(Frame(mode=2, flags=rotate_flags, target=None, gas_limit=gas, state_gas_limit=sgas,
                        data=E.rotate_data(key_word=new_word, root_word=new_root)))
    return E.tx(er.LmsSigner(R, q), 1, frames, retiring=retiring, blobs=blobs)


def low(key):  # word0 with lmsType, otsType replaced
    return lambda lms=None, ots=None, tail=None: (
        ((E.word0(key) & ~(0xFFFFFFFF << 224)) | (lms << 224)) if lms is not None else
        ((E.word0(key) & ~(0xFFFFFFFF << 192)) | (ots << 192)) if ots is not None else
        (E.word0(key) | tail))


W, Rt = E.word0(T1), E.root(T1)
EXPIRY_VERIFIER = Address(0x81413F0CF12E9B6A49B1D0439E081C577D57FFFF)
EXPIRY_CONTRACT = {EXPIRY_VERIFIER: Account(nonce=1, code=bytes.fromhex(  # the EIP's runtime code
    "60083614600a575f5ffd5b5f3560c01c4211601657005b5f5ffd"))}
# The rotate frame's execution gas at which the transaction is exactly at EIP-7825's 2^24 cap:
# alone, and with the sponsor frame.
GAS_CAP, GAS_CAP_S = 16_401_110, 16_390_635
BLOB = [Hash(b"\x01" + bytes(31))]
FIRST = dict(n0=0, floor=0)        # before any rotation: slots 2 and 5 are zero
LATER = dict(n0=5, floor=3)        # after a rotation: both non-zero

# (name, category, storage, tx kwargs, signer inputs)
CASES = [
    ("control", "accept", FIRST, dict(new_word=W, new_root=Rt)),
    ("control_sponsored", "accept", FIRST, dict(new_word=W, new_root=Rt, flags=2, sponsor=True)),
    ("control_later", "accept", LATER, dict(new_word=W, new_root=Rt, sgas=2 * SLOT, q=3)),
    ("later_exact_state_gas_one_slot", "stricter", LATER, dict(new_word=W, new_root=Rt, sgas=SLOT, q=3)),
    ("control_exact_exec_gas", "accept", FIRST, dict(new_word=W, new_root=Rt, gas=58_000)),
    ("control_exact_state_gas_first", "accept", FIRST, dict(new_word=W, new_root=Rt, sgas=3 * SLOT)),
    # the new key (check_new_key)
    ("new_key_is_retiring_key", "reject", FIRST, dict(new_word=E.word0(T0), new_root=E.root(T0))),
    ("new_key_is_recovery_key", "reject", FIRST, dict(new_word=E.word0(R), new_root=E.root(R))),
    ("new_key_lms_type_4", "reject", FIRST, dict(new_word=low(T1)(lms=4), new_root=Rt)),
    ("new_key_lms_type_10", "reject", FIRST, dict(new_word=low(T1)(lms=10), new_root=Rt)),
    ("new_key_ots_type_0", "reject", FIRST, dict(new_word=low(T1)(ots=0), new_root=Rt)),
    ("new_key_ots_type_5", "reject", FIRST, dict(new_word=low(T1)(ots=5), new_root=Rt)),
    ("new_key_low_bytes_nonzero", "reject", FIRST, dict(new_word=low(T1)(tail=1), new_root=Rt)),
    ("new_key_zero_root", "reject", FIRST, dict(new_word=W, new_root=0)),
    # the rotate frame's gas (G5-R)
    ("rotate_exec_gas_57999", "reject", FIRST, dict(new_word=W, new_root=Rt, gas=57_999)),
    ("rotate_state_gas_first_short", "reject", FIRST, dict(new_word=W, new_root=Rt, sgas=3 * SLOT - 1)),
    ("rotate_state_gas_later_short", "reject", LATER, dict(new_word=W, new_root=Rt, sgas=SLOT - 1, q=3)),
    ("rotate_state_gas_0", "reject", FIRST, dict(new_word=W, new_root=Rt, sgas=0)),
    # frame 0's approval scope (EELS attempt_approval)
    ("frame0_flags_0", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=0)),
    ("frame0_flags_1", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=1)),
    ("frame0_flags_2_no_sponsor", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=2)),
    ("frame0_flags_3_and_sponsor", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=3, sponsor=True)),
    ("frame0_flags_7_atomic_batch", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=7)),
    ("sponsor_flags_0", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=2, sponsor=True, sponsor_flags=0)),
    ("rotate_frame_atomic_batch", "reject", FIRST, dict(new_word=W, new_root=Rt, rotate_flags=4)),
    # the protocol's static rules (R16), each with the nearest transaction that is valid
    ("sponsor_flags_2", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=2, sponsor=True, sponsor_flags=2)),
    ("sponsor_flags_3", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=2, sponsor=True, sponsor_flags=3)),
    ("sponsor_is_expiry_verifier", "reject", FIRST,
     dict(new_word=W, new_root=Rt, flags=2, sponsor=True, sponsor_target=EXPIRY_VERIFIER)),
    ("expiry_verifier_frame", "stricter", FIRST,
     dict(new_word=W, new_root=Rt, sponsor=True, sponsor_flags=0, sponsor_target=EXPIRY_VERIFIER,
          sponsor_data=(2**64 - 1).to_bytes(8, "big"))),
    ("sponsor_frame_value", "reject", FIRST, dict(new_word=W, new_root=Rt, flags=2, sponsor=True, sponsor_value=1)),
    ("recovery_frame_value", "reject", FIRST, dict(new_word=W, new_root=Rt, recovery_value=1)),
    ("blobs_1", "accept", FIRST, dict(new_word=W, new_root=Rt, blobs=BLOB)),
    ("blobs_6", "accept", FIRST, dict(new_word=W, new_root=Rt, blobs=BLOB * 6)),
    ("blobs_7", "reject", FIRST, dict(new_word=W, new_root=Rt, blobs=BLOB * 7)),
    ("blob_version_2", "reject", FIRST, dict(new_word=W, new_root=Rt, blobs=[Hash(b"\x02" + bytes(31))])),
    ("state_gas_total_64_bits", "reject", FIRST, dict(new_word=W, new_root=Rt, sgas=2**64 - 1)),
    ("gas_cap", "accept", FIRST, dict(new_word=W, new_root=Rt, gas=GAS_CAP)),
    ("gas_cap_plus_1", "reject", FIRST, dict(new_word=W, new_root=Rt, gas=GAS_CAP + 1)),
    ("gas_cap_sponsored", "accept", FIRST, dict(new_word=W, new_root=Rt, flags=2, sponsor=True, gas=GAS_CAP_S)),
    ("gas_cap_sponsored_plus_1", "reject", FIRST,
     dict(new_word=W, new_root=Rt, flags=2, sponsor=True, gas=GAS_CAP_S + 1)),
    # --retiring-key (R5): Drec names slot 0
    ("retiring_key_zero", "reject", FIRST, dict(new_word=W, new_root=Rt, retiring=0)),
    ("retiring_key_lms_type_1", "reject", FIRST, dict(new_word=W, new_root=Rt, retiring=low(T0)(lms=1))),
    # what the signer cannot see
    ("new_key_retired", "residual", dict(FIRST, retired=[T2]), dict(new_word=E.word0(T2), new_root=E.root(T2))),
    ("retiring_key_wellformed_but_wrong", "residual", FIRST, dict(new_word=W, new_root=Rt, retiring=E.word0(T2))),
]


def run(code, name, storage, t):
    st = E.storage(T0, R, n0=storage["n0"], floor=storage["floor"])
    for k in storage.get("retired", []):
        st[retired_slot(k)] = 1
    steps, post, _ = E.run_block([t], st, code=code, extra=EXPIRY_CONTRACT)
    s = steps[0]
    if s["outcome"] == "rejected":
        return "rejected"
    rotated = post[0] != E.word0(T0)
    return "rotated" if rotated and s["frames"][-1] == E.OK else "included-not-rotated"


def main():
    out, bad = [], []
    for name, cat, storage, kw in CASES:
        t = rotation(**kw)
        r_v, rb_v = run(E.CODE_R, name, storage, t), run(CODE_RB, name, storage, t)
        want = "rotated" if cat in ("accept", "stricter") else "rejected"
        if (r_v, rb_v) != (want, want):
            bad.append((name, cat, r_v, rb_v))
        retiring = kw.get("retiring", E.word0(T0))
        out.append({
            "name": name, "category": cat, "eelsR": r_v, "eelsRB": rb_v,
            "recoveryFloor": storage["floor"],
            "retiringKey": "0x" + retiring.to_bytes(32, "big").hex(),
            "recoveryKey": "0x" + E.word0(R).to_bytes(32, "big").hex(),
            "tx": E.tx_json(t),
        })
        print(f"{name:36} {cat:9} R={r_v:22} RB={rb_v}")
    if bad:
        sys.exit(f"verdict does not match category: {bad}")
    text = json.dumps(out, indent=1) + "\n"
    if "--check" in sys.argv:
        same = OUT.read_text() == text
        print("committed JSON matches:", same)
        sys.exit(0 if same else 1)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT.parent)} ({len(out)} cases)")


if __name__ == "__main__":
    main()
