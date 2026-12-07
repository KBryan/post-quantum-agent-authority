"""Phase 8, finding S1 on EELS: signature entries the account does not authenticate can be rewritten.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase8_s1.py [--code-r HEX]

S1 (docs/phase5-review-findings.md): the accounts verify signature entry 0 only. EIP-8141 does not
validate ARBITRARY entries, and the canonical signature hash replaces the bytes of every entry with
an empty msg by their length (EELS 52ca492 compute_frame_signature_hash). So the bytes of an extra
empty-msg ARBITRARY entry are committed by nothing: anyone who sees the transaction can rewrite
them, keep entry 0, and the transaction stays valid with another hash. Any frame can read the
rewritten bytes (SIGDATACOPY); here a logger frame does.

S1b (strategies B and RB): D, which the LMS signature covers there, commits an entry's scheme, msg
and length, not its bytes (frame/STRATEGY_B.md). So on B and RB an ARBITRARY entry with an
explicit msg can be rewritten too. Under A and R the canonical hash commits those bytes. Since G5
option 3 the recovery path of R and RB verifies Drec (frame/recovery_digest.py), which commits no
ARBITRARY entry's bytes either: both refuse every ARBITRARY entry after entry 0 on a rotation.

Every case runs on PqaaFrameAccount (A), PqaaFrameAccountB (B), PqaaFrameAccountR (R) and
PqaaFrameAccountRB (RB). The S1 and S1b cases assert the fixes (they asserted "included" before
them, commit 821c064). The controls hold before and after. Exits non-zero if any case differs from its expectation.
Phase 5's case A1 (eels_phase5_review.py, account A only) is the original reproduction.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402
import eels_rotation_b as rtb  # noqa: E402
import eels_strategy_b as eb  # noqa: E402
import strategy_b as sb  # noqa: E402
from execution_testing import EOA, Account, Address, Frame, FrameSignature, Transaction  # noqa: E402
from execution_testing.base_types.signer_types import FrameSignatureScheme  # noqa: E402

ARB = FrameSignatureScheme.ARBITRARY
OK = rt.OK
# SENDER-frame target: SIGDATACOPY(mem 0, off 0, len 64, entry 1); LOG0(0, 64); STOP
LOGGER = Address(0x9A9A0000000000000000000000000000000000F1)
LOGGER_CODE = bytes.fromhex("600160405f5fb560405fa000")
OTHER_EOA = EOA(key=0xB0B)  # a secp256k1 signer that no frame checks
NONCE, Q = 1, 4  # K = 4: the window of nonce 1 is [4, 8) (n0 = 0)
AA, BB = b"\xaa" * 64, b"\xbb" * 64
EXPLICIT_MSG = b"\x11" * 32

# Outcomes. S1 and S1b are fixed (frame/yul/unbound_entries.yul): their rows flipped from "included".
EXPECT = {
    "S1": "rejected",   # fixed: every account refuses an empty-msg ARBITRARY entry after entry 0
    "S1b": "rejected",  # fixed: B and RB refuse every ARBITRARY entry after entry 0
}

# --code-r HEX: run R's cases against another PqaaFrameAccountR bytecode (negative controls).
if "--code-r" in sys.argv:
    rt.CODE_R = bytes.fromhex(pathlib.Path(sys.argv[sys.argv.index("--code-r") + 1]).read_text().strip())

ACCOUNTS = {
    # name: (code, signing key, storage, strategy)
    "A": (er.ACCOUNT_CODE, er.make_key(5, 2), er.account_storage(er.make_key(5, 2)), "canonical"),
    "R": (rt.CODE_R, rt.T0, rt.storage(rt.T0, rt.R), "canonical"),
    "B": (eb.CODE_B, er.make_key(5, 2), er.account_storage(er.make_key(5, 2)), "D"),
    "RB": (rtb.CODE_RB, rt.T0, rt.storage(rt.T0, rt.R), "D"),
}


def entry(kind, data=AA):
    """Signature entry 1. kind: "empty" (ARBITRARY, empty msg), "explicit" (ARBITRARY, explicit msg),
    or "secp" (a secp256k1 entry by OTHER_EOA over the canonical hash)."""
    if kind == "empty":
        return FrameSignature(scheme=ARB, signature=data)
    if kind == "explicit":
        return FrameSignature(scheme=ARB, msg=EXPLICIT_MSG, signature=data)
    return OTHER_EOA


def entry_json(kind, data=AA):
    if kind == "empty":
        return {"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": len(data)}
    if kind == "explicit":
        return {"scheme": 0, "signer": "0x", "msg": "0x" + EXPLICIT_MSG.hex(), "signature": "0x" + data.hex()}
    return rtb.secp_entry(OTHER_EOA)


def op_tx(acct, kind, data=AA, sig0=None):
    """An operational transaction on `acct`: VERIFY, then a SENDER frame that logs entry 1. Entry 0
    signs the canonical hash (A, R) or D (B, RB); with `sig0`, entry 0 carries those bytes as they
    are (a third party reusing them)."""
    code, key, st, strategy = ACCOUNTS[acct]
    sender = rt.ACCOUNT
    log = Frame(mode=2, flags=0, target=LOGGER, gas_limit=er.SENDER_GAS_LIMIT, state_gas_limit=0)
    if strategy == "canonical":
        frames = [rt.verify_frame(), log]
    else:
        j = eb.tx_json(key, NONCE, sender=sender)
        j["frames"][1] = {"mode": 2, "flags": 0, "target": str(LOGGER), "executionGas": er.SENDER_GAS_LIMIT,
                          "stateGas": 0, "value": "0x0", "data": "0x"}
        j["signatures"].append(entry_json(kind, data))
        if sig0 is None:
            sig0 = eb.sign_d(key, Q, j)
        frames = [Frame(mode=1, flags=3, target=None, gas_limit=eb.VERIFY_GAS, state_gas_limit=0,
                        data=bytes.fromhex(sb.cap_data(eb.CAP)[2:])), log]
    signer0 = er.LmsSigner(key, Q) if sig0 is None else er.LmsSigner(key, Q, fixed=sig0)
    t = Transaction(chain_id=er.CHAIN_ID, sender=EOA(sender, key=None), nonce=NONCE, frames=frames,
                    signatures=[FrameSignature(scheme=ARB, signer=signer0), entry(kind, data)],
                    max_fee=eb.CAP, max_priority_fee_per_gas=1)
    t.sign()
    return t


def rot_tx(acct, data=AA, sig0=None, kind="empty"):
    """A rotation (recovery path: Drec on R and RB since G5 option 3) with an entry 1 of `kind`."""
    signer0 = er.LmsSigner(rt.R, 0) if sig0 is None else er.LmsSigner(rt.R, 0, fixed=sig0)
    return rt.tx(signer0, NONCE, [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(rt.T1))],
                 extra_sigs=[entry(kind, data)])


def run(acct, t):
    code, _, st, _ = ACCOUNTS[acct]
    steps, post, _ = rt.run_block([t], st, account_nonce=NONCE, code=code, extra={LOGGER: Account(code=LOGGER_CODE)})
    s = steps[0]
    logged = bytes(s["logs"][0].data)[:4].hex() if s["outcome"] == "included" and s["logs"] else None
    return s["outcome"], logged, post


results = []


def report(name, got, expect):
    ok = got == expect
    results.append(ok)
    print(("ok  " if ok else "BAD ") + name, "got", got, "expected", expect)


def original(expect_key):
    """The signed transaction: included with the signer's bytes logged, or refused after a fix."""
    return ("included", "aaaaaaaa") if EXPECT[expect_key] == "included" else ("rejected", None)


def rewritten(expect_key):
    """The third party's rewrite: included with its bytes logged, or refused after a fix."""
    return ("included", "bbbbbbbb") if EXPECT[expect_key] == "included" else ("rejected", None)


for acct in ACCOUNTS:
    canonical = ACCOUNTS[acct][3] == "canonical"
    # S1: entry 1 is ARBITRARY with an empty msg. Sign with 0xaa..., then a third party writes 0xbb...
    # and reuses entry 0's bytes.
    t1 = op_tx(acct, "empty", AA)
    sig0 = bytes(t1.signatures[0].signature)
    t2 = op_tx(acct, "empty", BB, sig0=sig0)
    assert bytes(t2.signatures[0].signature) == sig0 and t1.hash != t2.hash
    o1, l1, _ = run(acct, t1)
    o2, l2, _ = run(acct, t2)
    report(f"{acct}_S1_original_empty_msg_entry", (o1, l1), original("S1"))
    report(f"{acct}_S1_empty_msg_entry_rewritten_by_third_party", (o2, l2), rewritten("S1"))

    # Explicit msg: committed by the canonical hash (A, R), not by D (B, RB: S1b).
    t1 = op_tx(acct, "explicit", AA)
    sig0 = bytes(t1.signatures[0].signature)
    t2 = op_tx(acct, "explicit", BB, sig0=sig0)
    o1, l1, _ = run(acct, t1)
    o2, l2, _ = run(acct, t2)
    report(f"{acct}_explicit_msg_entry_original_control" if canonical else f"{acct}_S1b_explicit_msg_entry_original",
           (o1, l1),
           ("included", "aaaaaaaa") if canonical else original("S1b"))
    if canonical:
        report(f"{acct}_explicit_msg_entry_rewritten_is_rejected_control", (o2, l2), ("rejected", None))
    else:
        report(f"{acct}_S1b_explicit_msg_entry_rewritten_by_third_party", (o2, l2), rewritten("S1b"))

    # Control: an unused secp256k1 entry 1 is validated by the protocol and must keep working.
    o, _, _ = run(acct, op_tx(acct, "secp"))
    report(f"{acct}_secp256k1_entry_control", o, "included")

# The recovery path of R and RB (Drec since G5 option 3): the same rewrite on a rotation. Drec,
# like D, does not commit an ARBITRARY entry's bytes whatever its msg, so the recovery path of
# both accounts refuses every ARBITRARY entry after entry 0 (S1b), and keeps protocol-validated ones.
for acct in ("R", "RB"):
    t1 = rot_tx(acct, AA)
    t2 = rot_tx(acct, BB, sig0=bytes(t1.signatures[0].signature))
    o1, _, p1 = run(acct, t1)
    o2, _, p2 = run(acct, t2)
    report(f"{acct}_S1_rotation_empty_msg_entry_rewritten_by_third_party", (o1, o2), (EXPECT["S1"],) * 2)
    t1 = rot_tx(acct, AA, kind="explicit")
    t2 = rot_tx(acct, BB, sig0=bytes(t1.signatures[0].signature), kind="explicit")
    o1, _, _ = run(acct, t1)
    o2, _, _ = run(acct, t2)
    report(f"{acct}_S1b_rotation_explicit_msg_entry_and_its_rewrite", (o1, o2), (EXPECT["S1b"],) * 2)
    o, _, _ = run(acct, rot_tx(acct, kind="secp"))
    report(f"{acct}_rotation_secp256k1_entry_control", o, "included")

print(f"{sum(results)}/{len(results)} as expected")
sys.exit(0 if all(results) else 1)
