"""Adversarial cases from the Phase 5 smart-contract review (docs/phase5-review-findings.md), on EELS.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase5_review.py

A1 showed finding S1 (an extra empty-msg ARBITRARY entry is not committed and can be rewritten by
anyone). Since the Phase 8 fix every account refuses such an entry, so A1 and R6 assert rejection;
frame/eels_phase8_s1.py covers all four accounts. The others pin behaviour the existing cases did not cover.
Exits non-zero if any case differs from its expectation.
"""
import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402
from execution_testing import EOA, Account, Address, Alloc, Environment, Frame, FrameSignature, Transaction  # noqa: E402
from execution_testing.base_types.signer_types import FrameSignatureScheme  # noqa: E402
from lms import LmsKey  # noqa: E402

ARB = FrameSignatureScheme.ARBITRARY
OK, FAIL = 1, 0
# SENDER-frame target: SIGDATACOPY(mem 0, off 0, len 64, entry 1); LOG0(0, 64); STOP
LOGGER = Address(0x9A9A0000000000000000000000000000000000F1)
LOGGER_CODE = bytes.fromhex("600160405f5fb560405fa000")
# A VERIFY target that succeeds without approving anything
NOOP = Address(0x9A9A0000000000000000000000000000000000F2)
NOOP_CODE = bytes.fromhex("00")


def mk_tx(sender, nonce, frames, sigs, max_fee=10**17):
    t = Transaction(chain_id=er.CHAIN_ID, sender=EOA(sender, key=None), nonce=nonce, frames=frames,
                    signatures=sigs, max_fee=max_fee, max_priority_fee_per_gas=1)
    t.sign()
    return t


results = []


def report(name, got, expect, extra=""):
    ok = got == expect
    results.append(ok)
    print(("ok  " if ok else "BAD ") + name, "got", got, "expected", expect, extra)


# ---------------------------------------------------------------- strategy A (PqaaFrameAccount)
key = er.make_key(5, 2)
A = er.sender_of(key)
NONCE = 2  # window [8, 12)


def run_a(tx, nonce=NONCE):
    pre = {A: Account(code=er.ACCOUNT_CODE, storage=er.account_storage(key), balance=10**18, nonce=nonce),
           er.RECIPIENT: Account(balance=1), LOGGER: Account(code=LOGGER_CODE), NOOP: Account(code=NOOP_CODE)}
    steps, post, _ = rt.run_block([tx], {}, extra=pre, account=A, code=er.ACCOUNT_CODE, account_nonce=nonce)
    return steps[0]


def vf(flags=3, data=b""):
    return Frame(mode=1, flags=flags, target=None, gas_limit=er.VERIFY_GAS_LIMIT, state_gas_limit=0, data=data)


pay = Frame(mode=2, flags=0, target=er.RECIPIENT, gas_limit=er.SENDER_GAS_LIMIT, state_gas_limit=0, value=1)
logf = Frame(mode=2, flags=0, target=LOGGER, gas_limit=er.SENDER_GAS_LIMIT, state_gas_limit=0)

# A1. AP7 / elision: an extra ARBITRARY entry with empty msg is not committed by the canonical hash.
#     Sign once with entry 1 = 0xAA*64; a third party swaps entry 1 to 0xBB*64 and reuses entry 0.
s1 = er.LmsSigner(key, 8)
t1 = mk_tx(A, NONCE, [vf(), logf], [FrameSignature(scheme=ARB, signer=s1),
                                     FrameSignature(scheme=ARB, signature=b"\xaa" * 64)])
sig0 = bytes(t1.signatures[0].signature)
t2 = mk_tx(A, NONCE, [vf(), logf], [FrameSignature(scheme=ARB, signer=er.LmsSigner(key, 8, fixed=sig0)),
                                     FrameSignature(scheme=ARB, signature=b"\xbb" * 64)])
assert bytes(t2.signatures[0].signature) == sig0
r1, r2 = run_a(t1), run_a(t2)
log_of = lambda r: bytes(r["logs"][0].data).hex()[:8] if r["outcome"] == "included" else None  # noqa: E731
# Before the S1 fix: ("included", "aaaaaaaa") and ("included", "bbbbbbbb").
report("A1_original_entry1", (r1["outcome"], log_of(r1)), ("rejected", None))
report("A1_entry1_swapped_by_third_party_same_lms_sig", (r2["outcome"], log_of(r2)), ("rejected", None),
       f"tx hashes differ: {t1.hash != t2.hash}")

# A2. Entry 0 with an explicit msg (LMS over that digest) -> rejected
digest = b"\x42" * 32
t = mk_tx(A, NONCE, [vf(), pay], [FrameSignature(scheme=ARB, msg=digest,
                                                 signature=key.sign(8, digest, key.randomiser(8)))])
report("A2_entry0_explicit_msg", run_a(t)["outcome"], "rejected")

# A3. LMS signature moved to entry 1, junk ARBITRARY of the same length at entry 0 -> rejected
s3 = er.LmsSigner(key, 8)
t = mk_tx(A, NONCE, [vf(), pay], [FrameSignature(scheme=ARB, signature=bytes(key.signature_length())),
                                  FrameSignature(scheme=ARB, signer=s3)])
report("A3_lms_in_entry1_junk_entry0", run_a(t)["outcome"], "rejected")

# A4. Nspk = 1 (HSS L = 2 header) -> rejected
t = mk_tx(A, NONCE, [vf(), pay], [FrameSignature(scheme=ARB, signer=er.LmsSigner(
    key, 8, corrupt=lambda s: b"\x00\x00\x00\x01" + s[4:]))])
report("A4_nspk_1", run_a(t)["outcome"], "rejected")

# A5. Frame 0 payment-only (no execution approval before it) -> rejected
t = mk_tx(A, NONCE, [vf(flags=1), pay], [FrameSignature(scheme=ARB, signer=er.LmsSigner(key, 8))])
report("A5_payment_only_first", run_a(t)["outcome"], "rejected")

# A6. Two VERIFY frames on the account (exec, then pay) with the same entry 0 -> included (one leaf)
t = mk_tx(A, NONCE, [vf(flags=2), vf(flags=1), pay], [FrameSignature(scheme=ARB, signer=er.LmsSigner(key, 9))])
r = run_a(t)
report("A6_split_exec_and_pay_same_entry", (r["outcome"], r.get("frames")), ("included", [OK, OK, OK]))

# A7. DEFAULT frame before the VERIFY, then VERIFY at index 1 -> strategy A accepts any index
t = mk_tx(A, NONCE, [Frame(mode=0, flags=0, target=NOOP, gas_limit=30_000, state_gas_limit=0), vf(), pay],
          [FrameSignature(scheme=ARB, signer=er.LmsSigner(key, 10))])
r = run_a(t)
report("A7_verify_not_frame_0", (r["outcome"], r.get("frames")), ("included", [OK, OK, OK]))

# ---------------------------------------------------------------- PqaaFrameAccountR
T0, T1, T2, R = rt.T0, rt.T1, rt.T2, rt.R
EXTRA = {LOGGER: Account(code=LOGGER_CODE), NOOP: Account(code=NOOP_CODE)}


def run_r(txs, st=None, nonce=1, balance=rt.BALANCE):
    steps, post, n = rt.run_block(txs, st or rt.storage(T0, R), account_nonce=nonce, balance=balance, extra=EXTRA)
    got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
    return got, post


def key_word(lms_type, ots_type, I):
    return int.from_bytes(lms_type.to_bytes(4, "big") + ots_type.to_bytes(4, "big") + I + bytes(8), "big")


rot = rt.rot_tx

# R1. Retired record survives several rotations: T0 -> T1 -> T2 -> T0 (the third refused at VERIFY, G5-R)
got, post = run_r([rot(R, 0, 1, rt.rotate_data(T1)), rot(R, 1, 2, rt.rotate_data(T2), retiring=rt.word0(T1)),
                   rot(R, 2, 3, rt.rotate_data(T0), retiring=rt.word0(T2))])
report("R1_T0_T1_T2_back_to_T0", (got, post[0] == rt.word0(T2), len(post["retired"])),
       ([[OK, OK], [OK, OK], "rejected"], True, 2))

# R2. Same I as a retired tree, different lmsType and root -> refused at VERIFY (G5-R)
T0h6 = LmsKey(T0.seed if hasattr(T0, "seed") else hashlib.sha256(b"x").digest(), T0.I, 6, 2)
got, post = run_r([rot(R, 0, 1, rt.rotate_data(T1)),
                   rot(R, 1, 2, rt.rotate_data(key_word=key_word(6, 2, T0.I), root_word=rt.root(T0h6)),
                       retiring=rt.word0(T1))])
report("R2_retired_I_other_params", got, [[OK, OK], "rejected"])

# R3. Same I as the recovery tree, other params -> refused at VERIFY (G5-R)
got, post = run_r([rot(R, 0, 1, rt.rotate_data(key_word=key_word(6, 3, R.I), root_word=12345))])
report("R3_recovery_I_other_params", got, ["rejected"])

# R4. The "sponsor" slot holds a VERIFY frame that approves nothing (frame 0 pays) -> included, rotates
f0 = rt.verify_frame(rt.REC, flags=3, gas=rt.SPONSORED_VERIFY_GAS)
t = rt.tx(er.LmsSigner(R, 0), 1, [f0, Frame(mode=1, flags=0, target=NOOP, gas_limit=10_000, state_gas_limit=0),
                                   rt.self_frame(rt.rotate_data(T1))])
got, post = run_r([t])
report("R4_middle_verify_noop", (got, post[0] == rt.word0(T1)), ([[OK, OK, OK]], True))

# R5. rotate frame (SENDER) carrying approval flags -> harmless
t = rt.tx(er.LmsSigner(R, 0), 1, [rt.verify_frame(rt.REC),
                                   Frame(mode=2, flags=3, target=None, gas_limit=rt.ROTATE_GAS,
                                         state_gas_limit=rt.ROTATE_STATE_GAS, data=rt.rotate_data(T1))])
got, post = run_r([t])
report("R5_rotate_frame_with_flags3", (got, post[0] == rt.word0(T1)), ([[OK, OK]], True))

# R6. Extra empty-msg ARBITRARY entry on a rotation -> rejected since the S1 fix (was included, malleable)
t = rt.tx(er.LmsSigner(R, 0), 1, [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(T1))],
          extra_sigs=[FrameSignature(scheme=ARB, signature=b"\x01" * 8)])
got, post = run_r([t])
report("R6_extra_arbitrary_entry", got, ["rejected"])

# R7. Recovery leaf from entry 0 explicit msg -> rejected
d = b"\x24" * 32
t = mk_tx(rt.ACCOUNT, 1, [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(T1))],
          [FrameSignature(scheme=ARB, msg=d, signature=R.sign(0, d, R.randomiser(0)))])
got, _ = run_r([t])
report("R7_recovery_entry0_explicit_msg", got, ["rejected"])

# R8. Rotation, then a reorg-style replay: the same rotation bytes at the next nonce -> rejected
t = rot(R, 0, 1, rt.rotate_data(T1))
got, _ = run_r([t, t])
report("R8_rotation_replayed", got, [[OK, OK], "rejected"])

# R9. Operational path after a rotation with the old tree's leaf in the new window -> rejected
got, _ = run_r([rot(R, 0, 1, rt.rotate_data(T1)), rt.op_tx(T0, 0, 2)])
report("R9_old_tree_in_new_window", got, [[OK, OK], "rejected"])

# R10. Recovery shape whose last frame targets the account by explicit address (not null) -> included
t = rt.tx(er.LmsSigner(R, 0), 1, [rt.verify_frame(rt.REC),
                                   Frame(mode=2, flags=0, target=rt.ACCOUNT, gas_limit=rt.ROTATE_GAS,
                                         state_gas_limit=rt.ROTATE_STATE_GAS, data=rt.rotate_data(T1))])
got, post = run_r([t])
report("R10_rotate_explicit_target", (got, post[0] == rt.word0(T1)), ([[OK, OK]], True))

print(f"{sum(results)}/{len(results)} as expected")
sys.exit(0 if all(results) else 1)
