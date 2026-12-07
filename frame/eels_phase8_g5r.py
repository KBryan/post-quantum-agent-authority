"""Finding G5-R, option 1 (docs/phase8-g5r-design.md): the recovery VERIFY refuses a rotation whose
rotate frame would fail, so no failed rotation is included and none can be replayed.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase8_g5r.py [--code-r HEX_FILE] [--code-rb HEX_FILE]

For PqaaFrameAccountR and PqaaFrameAccountRB, each with a control that is included and rotates:
  - every key rotate refuses (format errors; the current, the recovery and a retired tree) is
    refused at VERIFY: the transaction is not included and takes no nonce;
  - the rotate frame's execution gas limit: 57,000 (below what rotate uses) and ROTATE_EXEC_MIN - 1
    refused, ROTATE_EXEC_MIN included and rotate succeeds within it;
  - its state gas limit: the exact need - 1 refused, the need included, for a first rotation (3 new
    slots), a later one (1) and an account deployed with n0 set (G1-a, 2);
  - a sponsored rotation at exactly the limits.
--code-r / --code-rb run the same cases against other bytecode (the mutation controls). Exits
non-zero if any case differs.
"""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_rotation as rt  # noqa: E402
from execution_testing import Frame  # noqa: E402

OK, FAIL = rt.OK, rt.FAIL
R, T0, T1, T2 = rt.R, rt.T0, rt.T1, rt.T2
ROTATE_EXEC_MIN = 58_000  # rotate_exec_min() in both accounts
SLOT = 97_920             # EIP-8037 state gas for a new slot (64 bytes x 1,530; EELS 52ca492)
CODE_RB = bytes.fromhex((ROOT / "out" / "PqaaFrameAccountRB.hex").read_text().strip())

ap = argparse.ArgumentParser()
ap.add_argument("--code-r")
ap.add_argument("--code-rb")
a = ap.parse_args()
CODES = {"R": rt.CODE_R if a.code_r is None else bytes.fromhex(pathlib.Path(a.code_r).read_text().strip()),
         "RB": CODE_RB if a.code_rb is None else bytes.fromhex(pathlib.Path(a.code_rb).read_text().strip())}

results = []


def rot_frame(data, gas=ROTATE_EXEC_MIN, state=3 * SLOT):
    return Frame(mode=2, flags=0, target=None, gas_limit=gas, state_gas_limit=state, data=data)


def rot(q, nonce, data, retiring=T0, gas=ROTATE_EXEC_MIN, state=3 * SLOT):
    return rt.tx(rt.er.LmsSigner(R, q), nonce,
                 [rt.verify_frame(rt.REC), rot_frame(data, gas, state)], retiring=rt.word0(retiring))


def run(acct, txs, st, account_nonce=1):
    steps, post, nonce = rt.run_block(txs, st, account_nonce=account_nonce, code=CODES[acct])
    got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
    return steps, got, post, nonce


def report(name, got, expect):
    ok = got == expect
    results.append(ok)
    print(("ok  " if ok else "BAD ") + name, "got", got, "expected", expect)


low = (1 << 224) - 1
BAD_KEYS = [
    ("current_tree", rt.rotate_data(T0)),
    ("recovery_tree", rt.rotate_data(R)),
    ("lms_type_4", rt.rotate_data(key_word=(4 << 224) | (rt.word0(T1) & low), root_word=rt.root(T1))),
    ("lms_type_10", rt.rotate_data(key_word=(10 << 224) | (rt.word0(T1) & low), root_word=rt.root(T1))),
    ("ots_type_0", rt.rotate_data(key_word=rt.word0(T1) & ~(0xFFFFFFFF << 192), root_word=rt.root(T1))),
    ("ots_type_5", rt.rotate_data(key_word=(rt.word0(T1) & ~(0xFFFFFFFF << 192)) | (5 << 192),
                                  root_word=rt.root(T1))),
    ("low_bytes_set", rt.rotate_data(key_word=rt.word0(T1) | 1, root_word=rt.root(T1))),
    ("zero_root", rt.rotate_data(T1, root_word=0)),
]

for acct in CODES:
    st0 = rt.storage(T0, R)
    # 1. Keys rotate refuses: refused at VERIFY, no nonce taken. The control is case 2's last.
    for name, data in BAD_KEYS:
        _, got, post, nonce = run(acct, [rot(0, 1, data)], st0)
        report(f"{acct}_key_{name}_refused_at_verify", (got, nonce, post[0] == rt.word0(T0)),
               (["rejected"], 1, True))
    # A retired tree: T0 -> T1 lands, then T1 -> T0 is refused; the next nonce is still free.
    _, got, post, nonce = run(acct, [rot(0, 1, rt.rotate_data(T1)),
                                     rot(1, 2, rt.rotate_data(T0), retiring=T1, state=SLOT),
                                     rot(1, 2, rt.rotate_data(T2), retiring=T1, state=SLOT)], st0)
    report(f"{acct}_key_retired_tree_refused_at_verify", (got, nonce, post[0] == rt.word0(T2), post[5]),
           ([[OK, OK], "rejected", [OK, OK]], 3, True, 2))

    # 2. Execution gas.
    _, got, _, nonce = run(acct, [rot(0, 1, rt.rotate_data(T1), gas=ROTATE_EXEC_MIN - 1)], st0)
    report(f"{acct}_exec_gas_min_minus_1_refused", (got, nonce), (["rejected"], 1))
    # Below what rotate uses (57,926): before the fix, included with rotate out of gas.
    _, got, _, nonce = run(acct, [rot(0, 1, rt.rotate_data(T1), gas=57_000)], st0)
    report(f"{acct}_exec_gas_57000_below_rotate_use_refused", (got, nonce), (["rejected"], 1))
    steps, got, post, nonce = run(acct, [rot(0, 1, rt.rotate_data(T1), gas=ROTATE_EXEC_MIN)], st0)
    used = steps[0].get("frame_gas", [0, 0])[1]
    report(f"{acct}_exec_gas_min_included_and_rotates", (got, nonce, post[0] == rt.word0(T1), used <= ROTATE_EXEC_MIN),
           ([[OK, OK]], 2, True, True))
    print(f"    {acct} rotate execution gas used: {used} (limit {ROTATE_EXEC_MIN})")

    # 3. State gas, at the exact need.
    for label, st, need in [("first_rotation", st0, 3 * SLOT),
                            ("n0_set_at_deployment", rt.storage(T0, R, n0=1), 2 * SLOT)]:
        _, got, _, nonce = run(acct, [rot(0, 1, rt.rotate_data(T1), state=need - 1)], st)
        report(f"{acct}_state_gas_{label}_need_minus_1_refused", (got, nonce), (["rejected"], 1))
        steps, got, post, nonce = run(acct, [rot(0, 1, rt.rotate_data(T1), state=need)], st)
        report(f"{acct}_state_gas_{label}_need_included",
               (got, nonce, post[0] == rt.word0(T1), steps[0].get("frame_state_gas", [0, 0])[1]),
               ([[OK, OK]], 2, True, need))
    first = rot(0, 1, rt.rotate_data(T1))
    _, got, _, nonce = run(acct, [first, rot(1, 2, rt.rotate_data(T2), retiring=T1, state=SLOT - 1)], st0)
    report(f"{acct}_state_gas_later_rotation_need_minus_1_refused", (got, nonce), ([[OK, OK], "rejected"], 2))
    steps, got, post, nonce = run(acct, [first, rot(1, 2, rt.rotate_data(T2), retiring=T1, state=SLOT)], st0)
    report(f"{acct}_state_gas_later_rotation_need_included",
           (got, nonce, post[0] == rt.word0(T2), steps[1].get("frame_state_gas", [0, 0])[1]),
           ([[OK, OK], [OK, OK]], 3, True, SLOT))

    # 4. Sponsored, at exactly the limits (the account approves execution only; a sponsor pays).
    sp = rt.tx(rt.er.LmsSigner(R, 0), 1, [rt.verify_frame(rt.REC, flags=2, gas=rt.SPONSORED_VERIFY_GAS),
                                          rt.sponsor_frame(), rot_frame(rt.rotate_data(T1))])
    steps, post, nonce = rt.run_block([sp], st0, code=CODES[acct], balance=0)
    got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
    report(f"{acct}_sponsored_at_the_limits_included", (got, post[0] == rt.word0(T1)), ([[OK, OK, OK]], True))
    sp_low = rt.tx(rt.er.LmsSigner(R, 0), 1, [rt.verify_frame(rt.REC, flags=2, gas=rt.SPONSORED_VERIFY_GAS),
                                              rt.sponsor_frame(), rot_frame(rt.rotate_data(T1), state=3 * SLOT - 1)])
    steps, post, nonce = rt.run_block([sp_low], st0, code=CODES[acct], balance=0)
    got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
    report(f"{acct}_sponsored_state_gas_short_refused", got, ["rejected"])

print(f"{sum(results)}/{len(results)} as expected")
sys.exit(0 if all(results) else 1)
