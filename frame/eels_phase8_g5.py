"""Phase 8, finding G5 on EELS: racing used to exhaust a recovery tree; fixed by G5 option 3 (Drec).

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase8_g5.py [--code-r HEX] [--code-rb HEX] [--retiring-zero]

The reproduction (PR #56, commit 9715ff3) asserted the unsafe behaviour: every lost race cost the
owner a recovery leaf, so 32 lost races spent an H5 recovery tree while the attacker kept 222 of its
256 nonces. Since G5 option 3 (docs/phase8-g5-option3-design.md) the recovery path verifies Drec
(frame/recovery_digest.py), which leaves out the nonce and the fees and names the operational key
being retired (slot 0). The G5 cases below assert the fix; the others are the design's negative
cases, each with a control.

The attacker holds the operational key of a PqaaFrameAccountR (H10/W2 next to an H5/W2 recovery
tree). Every time the owner's rotation is pending, the attacker gets an operational transaction at
the same nonce included first. EELS has no mempool: winning each race is assumed and modelled by
block order, as in eels_rotation.py. frame/nethermind_g5.py runs the same cases on Nethermind.

Cases (one block each; transactions run in order against the state each leaves):
  G5_32_lost_races_cost_one_recovery_leaf  32 lost races, each answered with the SAME rotation
      signature (leaf 0) at the next nonce; it lands at nonce 33. Recovery used one leaf.
  G5_rebid_*        a fee re-bid at one nonce (another priority fee, max_fee below the cap) keeps the
                    LMS signature bytes and the leaf.
  RB_G5_*           the same race on PqaaFrameAccountRB (operational path over D).
  NEG_*             each with its control (CTRL_*):
      stale rotation  two rotations signed against the attacker's tree (leaves 0 and 1); leaf 0
                      lands; the leaf-1 rotation, above the floor, is refused because slot 0 changed.
      over cap        max_fee above the signed cap.
      field changed   the new key, the cap, the rotate frame's gas limit, and the sponsor, each
                      changed after signing (the signature bytes reused): refused; re-signed: included.
  K1        a K = 1 key's leaf for nonce 1 (leaf 1) lies outside the account's window [4, 8).

--code-r / --code-rb run the cases against another bytecode (a file of hex), for the negative
controls: the accounts at B (the G5 cases fail there) and mutants (results/<date>-<commit>/).
--retiring-zero signs every rotation for slot 0 = 0, for the mutant whose Drec has no slot 0.
Exits non-zero if any case differs from its expectation.
"""
import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402
import eels_rotation_b as rtb  # noqa: E402
from execution_testing import Frame  # noqa: E402

OK, FAIL = rt.OK, rt.FAIL
K = rt.K  # 4, a code constant of PqaaFrameAccountR

R = rt.R  # recovery tree, H5/W2: 32 leaves
OP_H10 = rt.tree("op0", 6, 2)  # attacker-held operational tree, H10/W2: 1,024 leaves, 256 nonces
NEW, NEW2 = rt.T1, rt.T2  # trees a rotation installs
RACES = 1 << R.h  # 32: as many races as the recovery tree had leaves
N_AFTER = 1 + RACES  # 33: the first nonce after 32 races (the account starts at nonce 1)
RETIRING_ZERO = False  # set by --retiring-zero


def retiring_of(key) -> int:
    return 0 if RETIRING_ZERO else rt.word0(key)


def cases(sender=rt.ACCOUNT, chain_id=er.CHAIN_ID, code_r=rt.CODE_R, code_rb=rtb.CODE_RB) -> list:
    """Each case: name, code, txs (in order), storage and account_nonce (the account before them),
    expect (per transaction: "rejected" or the frame statuses), post (storage the account holds
    afterwards: slots 0-5, "retired" as a count, "nonce") and same_sig (indexes of transactions whose
    entry-0 bytes must be identical). frame/nethermind_g5.py sends the same cases."""
    kw = dict(sender=sender, chain_id=chain_id)

    def op(key, q, n):
        return rt.op_tx(key, q, n, **kw)

    def rot(q, n, new=NEW, retiring=OP_H10, frames=None, signer=None, **x):
        frames = frames or [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(new))]
        return rt.tx(signer or er.LmsSigner(R, q), n, frames, retiring=retiring_of(retiring), **{**kw, **x})

    def races(key, count, opx=op):
        """`count` lost races: the attacker's transaction at nonce n, then the owner's rotation at
        the same nonce, signed once (leaf 0): the same Drec at every nonce."""
        txs = []
        for i in range(count):
            n = 1 + i
            txs += [opx(key, K * n, n), rot(0, n, retiring=key)]
        return txs

    out = []

    def case(name, op_key, txs, expect, post, code=code_r, same_sig=()):
        out.append(dict(name=name, code=code, txs=txs, expect=expect, storage=rt.storage(op_key, R), account_nonce=1,
                        post=post, balance=rt.BALANCE, same_sig=list(same_sig)))

    lost = [[OK, OK], "rejected"] * RACES
    rotated = {0: rt.word0(NEW), 1: rt.root(NEW), 2: N_AFTER + 1, 5: 1, "retired": 1, "nonce": N_AFTER + 1}
    txs = races(OP_H10, RACES) + [rot(0, N_AFTER, retiring=OP_H10)]
    case("G5_32_lost_races_cost_one_recovery_leaf", OP_H10, txs, lost + [[OK, OK]], rotated,
         same_sig=[2 * i + 1 for i in range(RACES)] + [2 * RACES])

    # A fee re-bid at one nonce: another priority fee and max_fee, both within the cap.
    case("G5_rebid_other_fees_same_leaf_included", OP_H10, [rot(0, 1, prio=7, max_fee=rt.REC_CAP // 2)], [[OK, OK]],
         {0: rt.word0(NEW), 2: 2, 5: 1, "nonce": 2})
    case("G5_rebid_signature_bytes_equal_control", OP_H10, [rot(0, 1), rot(0, 1, prio=7, max_fee=rt.REC_CAP // 2)],
         [[OK, OK], "rejected"], {0: rt.word0(NEW), 5: 1, "nonce": 2}, same_sig=[0, 1])

    # The same race on RB, whose operational path is strategy B's (D, a fee cap).
    def opb(key, q, n):
        return rtb.signed_b(key, q, rtb.op_json(key, n, sender, chain_id))

    rb_races = 7  # T0 is H5: leaves 4..31 serve nonces 1..7, all the attacker has
    case("RB_G5_7_lost_races_cost_one_recovery_leaf", rt.T0,
         races(rt.T0, rb_races, opx=opb) + [rot(0, rb_races + 1, retiring=rt.T0)],
         [[OK, OK], "rejected"] * rb_races + [[OK, OK]],
         {0: rt.word0(NEW), 2: rb_races + 2, 5: 1, "nonce": rb_races + 2}, code=code_rb,
         same_sig=[2 * i + 1 for i in range(rb_races)] + [2 * rb_races])

    # Stale rotation: two rotations signed against the attacker's tree. Leaf 0 lands; leaf 1 is above
    # the new floor, but names the retired tree.
    case("NEG_stale_rotation_names_the_retired_tree", OP_H10,
         [rot(0, 1), rot(1, 2, new=NEW2, retiring=OP_H10)], [[OK, OK], "rejected"],
         {0: rt.word0(NEW), 2: 2, 5: 1, "nonce": 2})
    case("CTRL_stale_rotation_resigned_for_the_new_tree", OP_H10,
         [rot(0, 1), rot(1, 2, new=NEW2, retiring=NEW)], [[OK, OK], [OK, OK]],
         {0: rt.word0(NEW2), 2: 3, 5: 2, "nonce": 3})

    # The cap.
    case("NEG_max_fee_over_the_cap", OP_H10, [rot(0, 1, max_fee=rt.REC_CAP + 1)], ["rejected"],
         {0: rt.word0(OP_H10), 5: 0, "nonce": 1})
    case("CTRL_max_fee_at_the_cap", OP_H10, [rot(0, 1, max_fee=rt.REC_CAP)], [[OK, OK]],
         {0: rt.word0(NEW), 5: 1, "nonce": 2})

    # Drec's fields: the base rotation is signed, then one field changes and its signature bytes are
    # reused (NEG), or the changed rotation is signed again (CTRL).
    base = rot(0, 1)
    sig = bytes(base.signatures[0].signature)

    def fixed():
        return er.LmsSigner(R, 0, fixed=sig)

    sponsored = [rt.verify_frame(rt.REC, flags=2, gas=rt.SPONSORED_VERIFY_GAS), rt.sponsor_frame(),
                 rt.self_frame(rt.rotate_data(NEW))]
    sponsored_sig = bytes(rot(0, 1, frames=sponsored).signatures[0].signature)
    other_sponsor = [sponsored[0], Frame(mode=1, flags=1, target=rt.SIG_SPONSOR, gas_limit=10_000, state_gas_limit=0),
                     sponsored[2]]
    changes = [
        ("new_key", [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(NEW2))], sig, {}),
        ("cap", [rt.verify_frame(rt.REC[:32] + (rt.REC_CAP * 2).to_bytes(32, "big")),
                 rt.self_frame(rt.rotate_data(NEW))], sig, {}),
        ("rotate_gas_limit", [rt.verify_frame(rt.REC),
                              Frame(mode=2, flags=0, target=None, gas_limit=rt.ROTATE_GAS + 1,
                                    state_gas_limit=rt.ROTATE_STATE_GAS, data=rt.rotate_data(NEW))], sig, {}),
        ("sponsor", other_sponsor, sponsored_sig, dict(extra_sigs=[rt.AUTHORISER])),
    ]
    for name, frames, old_sig, x in changes:
        case(f"NEG_field_changed_after_signing_{name}", OP_H10,
             [rot(0, 1, frames=frames, signer=er.LmsSigner(R, 0, fixed=old_sig), **x)], ["rejected"],
             {0: rt.word0(OP_H10), 5: 0, "nonce": 1})
        case(f"CTRL_field_changed_and_resigned_{name}", OP_H10, [rot(0, 1, frames=frames, **x)],
             [[OK] * len(frames)], {5: 1, "nonce": 2})
    assert sig == bytes(rot(0, 1, signer=fixed()).signatures[0].signature)

    # K1: a K = 1 key signs leaf n - n0 = 1 for nonce 1; the account's window is [4, 8).
    case("K1_key_leaf_outside_the_K4_window", OP_H10, [op(OP_H10, 1, 1)], ["rejected"],
         {0: rt.word0(OP_H10), 5: 0, "nonce": 1})
    return out


def check(c, got, post, nonce) -> bool:
    view = dict(post, retired=len(post["retired"]), nonce=nonce)
    return got == c["expect"] and all(view[k] == v for k, v in c["post"].items())


def main() -> None:
    global RETIRING_ZERO
    ap = argparse.ArgumentParser()
    ap.add_argument("--code-r", help="PqaaFrameAccountR bytecode (hex file) to run instead of frame/out")
    ap.add_argument("--code-rb", help="PqaaFrameAccountRB bytecode (hex file) to run instead of frame/out")
    ap.add_argument("--retiring-zero", action="store_true", help="sign every rotation for slot 0 = 0")
    args = ap.parse_args()
    RETIRING_ZERO = args.retiring_zero
    code_r = bytes.fromhex(pathlib.Path(args.code_r).read_text().strip()) if args.code_r else rt.CODE_R
    code_rb = bytes.fromhex(pathlib.Path(args.code_rb).read_text().strip()) if args.code_rb else rtb.CODE_RB
    results = []
    for c in cases(code_r=code_r, code_rb=code_rb):
        steps, post, nonce = rt.run_block(c["txs"], c["storage"], c["account_nonce"], code=c["code"],
                                          balance=c["balance"])
        got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
        sigs = {bytes(c["txs"][i].signatures[0].signature) for i in c["same_sig"]}
        ok = check(c, got, post, nonce) and len(sigs) <= 1
        results.append(ok)
        reasons = sorted({s.get("error", "")[:70] for s in steps if s["outcome"] == "rejected"})
        print(("ok  " if ok else "BAD ") + c["name"],
              dict(included=sum(s["outcome"] == "included" for s in steps),
                   rejected=sum(s["outcome"] == "rejected" for s in steps), last=got[-1],
                   op_key=rt.NAMES.get(post[0], "OP_H10" if post[0] == rt.word0(OP_H10) else hex(post[0])),
                   n0=post[2], floor=post[5], nonce=nonce,
                   recovery_signatures=len(sigs) if c["same_sig"] else None), reasons)
    print(f"{sum(results)}/{len(results)} as expected")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
