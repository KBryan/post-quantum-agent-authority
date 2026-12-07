"""Finding G5-R (found while implementing G5 option 3): a rotation whose rotate frame FAILS does not end
its epoch, so its recovery signature over Drec is valid again at every later nonce.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase8_g5_replay.py

docs/phase8-g5-option3-design.md §2.4 says the first rotation that lands ends its epoch, because it
changes slot 0 and raises the floor. That holds when the rotate frame succeeds. A rotation whose
rotate frame fails (a retired or malformed new key, or too little gas: frame/ROTATION.md, "A rotation
whose rotate frame fails ... is still included") is included, takes the nonce and the fee, and
changes neither slot 0 nor the floor. Drec has no nonce, so anyone holding that signed rotation can
submit the same bytes at the next nonce, and the next: each one is included, fails the same way
(the failure is fixed by the signed frames and the epoch's state), takes a nonce and costs the payer
up to gas x cap. Before option 3 the canonical hash bound the signature to its nonce, so a failed
rotation could not be replayed (frame/ROTATION.md: "its signature commits to the nonce the failed
rotation consumed").

The case asserts the current (unsafe) behaviour, as a reproduction. The control: a rotation that
succeeds cannot be replayed, because it changed slot 0. Exits non-zero if either differs.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402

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
# (recovery leaf 1): included at nonce 2, its rotate frame fails. The same bytes at nonces 3, 4, 5.
first = rot(0, 1, T1, T0)
failed = rot(1, 2, T0, T1)
sig = bytes(failed.signatures[0].signature)
replays = [rot(1, n, T0, T1, sig=sig) for n in (3, 4, 5)]
steps, post, nonce = rt.run_block([first, failed, *replays], rt.storage(T0, R))
got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
report("G5R_failed_rotation_replayed_at_three_later_nonces",
       (got, post[0] == rt.word0(T1), post[5], nonce),
       ([[OK, OK], [OK, FAIL], [OK, FAIL], [OK, FAIL], [OK, FAIL]], True, 1, 6))

# Control: a rotation that succeeds ends its epoch; its bytes at the next nonce are refused.
ok_rot = rot(0, 1, T1, T0)
again = rot(0, 2, T1, T0, sig=bytes(ok_rot.signatures[0].signature))
steps, post, nonce = rt.run_block([ok_rot, again], rt.storage(T0, R))
got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
report("CTRL_landed_rotation_not_replayable", (got, nonce), ([[OK, OK], "rejected"], 2))

print(f"{sum(results)}/{len(results)} as expected")
sys.exit(0 if all(results) else 1)
