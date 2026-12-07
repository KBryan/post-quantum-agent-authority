"""Finding G5-R (found while implementing G5 option 3; fixed by option 1, docs/phase8-g5r-design.md):
a rotation whose rotate frame fails must not be included, or its recovery signature over Drec, which
has no nonce, is valid again at every later nonce.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase8_g5_replay.py [--code-r HEX_FILE]

The case: T0 -> T1 lands, then the owner signs a rotation back to T0 (a retired tree), and anyone
submits the same bytes at nonces 2 to 5. Before the fix, the account's VERIFY accepted it: each copy
was included, its rotate frame failed, and it took a nonce and the fee (account nonce 6). With the
fix, the recovery VERIFY makes rotate's checks, so every copy is refused and no nonce is taken
(account nonce 2). Run with --code-r on the accounts before the fix, the case fails: that is the
negative control. The control case: a rotation that succeeds cannot be replayed, because it changed
slot 0. Exits non-zero if either differs.
"""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--code-r")
CODE = rt.CODE_R
_a = ap.parse_args()
if _a.code_r:
    CODE = bytes.fromhex(pathlib.Path(_a.code_r).read_text().strip())

OK, FAIL = rt.OK, rt.FAIL
R, T0, T1, T2 = rt.R, rt.T0, rt.T1, rt.T2


def rot(q, nonce, new, retiring, sig=None):
    """A rotation to `new` for slot 0 = `retiring`, recovery leaf q; with `sig`, those bytes reused."""
    signer = er.LmsSigner(R, q) if sig is None else er.LmsSigner(R, q, fixed=sig)
    return rt.tx(signer, nonce, [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(new))],
                 retiring=rt.word0(retiring))


results = []


def report(name, got, expect):
    ok = got == expect
    results.append(ok)
    print(("ok  " if ok else "BAD ") + name, "got", got, "expected", expect)


# T0 -> T1 lands (recovery leaf 0). The owner then signs a rotation back to T0, a retired tree
# (recovery leaf 1); the same bytes at nonces 2, 3, 4, 5. Each is refused at VERIFY.
first = rot(0, 1, T1, T0)
failed = rot(1, 2, T0, T1)
sig = bytes(failed.signatures[0].signature)
replays = [rot(1, n, T0, T1, sig=sig) for n in (3, 4, 5)]
steps, post, nonce = rt.run_block([first, failed, *replays], rt.storage(T0, R), code=CODE)
got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
report("G5R_failing_rotation_refused_at_every_nonce",
       (got, post[0] == rt.word0(T1), post[5], nonce),
       ([[OK, OK], "rejected", "rejected", "rejected", "rejected"], True, 1, 2))

# Control: a rotation that succeeds ends its epoch; its bytes at the next nonce are refused.
ok_rot = rot(0, 1, T1, T0)
again = rot(0, 2, T1, T0, sig=bytes(ok_rot.signatures[0].signature))
steps, post, nonce = rt.run_block([ok_rot, again], rt.storage(T0, R), code=CODE)
got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
report("CTRL_landed_rotation_not_replayable", (got, nonce), ([[OK, OK], "rejected"], 2))

print(f"{sum(results)}/{len(results)} as expected")
sys.exit(0 if all(results) else 1)
