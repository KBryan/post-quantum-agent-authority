"""Phase 8, finding G5 on EELS: racing exhausts a recovery tree smaller than the operational nonce count.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_phase8_g5.py

A reproduction in the style of eels_phase5_review.py: the G5 cases assert today's unsafe behaviour,
so a fix must flip them. The attacker holds the operational key of a PqaaFrameAccountR. Every time
the owner's rotation is pending, the attacker gets an operational transaction at the same nonce
included first, so the rotation is rejected, and its recovery leaf is spent (it is published, and
the key store never signs a leaf twice). EELS has no mempool: winning each race (a higher priority
fee, or the attacker building the block) is assumed, and modelled by block order, as in
eels_rotation.py `rotation_after_four_lost_races`. frame/nethermind_g5.py runs the same cases on
Nethermind, and the race itself in Nethermind's mempool.

Configuration: an H10/W2 operational tree next to an H5/W2 recovery tree. The account fixes K = 4
(yul/PqaaFrameAccountR.yul), so the operational tree serves 2^10 / 4 = 256 nonces against
2^5 = 32 recovery leaves. (`pqaa keygen --frame-k 1` is accepted, but a K = 1 key signs outside
the account's windows: case K1 below.)

Cases (one block each; transactions run in order against the state each leaves):
  G5        32 lost races spend every recovery leaf. The attacker's tree is still active, and it
            keeps operating: 222 of its 256 nonces are left after the block.
  G5_q32    No 33rd rotation: a leaf index past the H5 tree (q = 32) is rejected.
  G5_reuse  Boundary, not a remedy: the account would admit leaf 31 signed again for a new
            nonce (it is above the floor). That is a second message on a one-time key, which the
            key store refuses. On chain, only the floor separates spent from unspent leaves.
  CTRL      Control for the inequality 2^h_R - floor > 2^h_op / K: an H5 operational tree
            (8 nonces) against the same H5 recovery tree. The attacker runs out of nonces after 7
            races, and the 8th rotation is included.
  K1        A K = 1 key's leaf for nonce 1 (leaf 1) lies outside the account's window [4, 8).
Exits non-zero if any case differs from its expectation.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402

OK, FAIL = rt.OK, rt.FAIL
K = rt.K  # 4, a code constant of PqaaFrameAccountR

R = rt.R  # recovery tree, H5/W2: 32 leaves
OP_H10 = rt.tree("op0", 6, 2)  # attacker-held operational tree, H10/W2: 1,024 leaves, 256 nonces
OP_H5 = rt.T0  # H5/W2: 32 leaves, 8 nonces (the control)
NEW = rt.T1  # the tree each rotation tries to install
REC_LEAVES = 1 << R.h  # 32
N_AFTER = 1 + REC_LEAVES  # 33: the first nonce after 32 races (the account starts at nonce 1)


def with_q(q):
    """Rewrite the leaf index of an HSS (L = 1) signature: Nspk (4 bytes), then q (4 bytes)."""
    return lambda s: s[:4] + q.to_bytes(4, "big") + s[8:]


def cases(sender=rt.ACCOUNT, chain_id=er.CHAIN_ID) -> list:
    """Each case: name, txs (in order), storage and account_nonce (the account before them),
    expect (per transaction: "rejected" or the frame statuses) and post (storage the account
    holds afterwards: slots 0-5, "retired" as a count, "nonce"). The shape of eels_rotation.cases,
    so frame/nethermind_g5.py can send them."""
    kw = dict(sender=sender, chain_id=chain_id)

    def op(key, q, n):
        return rt.op_tx(key, q, n, **kw)

    def rot(q, n, signer=None):
        return rt.tx(signer or er.LmsSigner(R, q), n, [rt.verify_frame(rt.RECOVERY_TAG), rt.self_frame(rt.rotate_data(NEW))],
                     **kw)

    def races(key, count):
        """`count` lost races: the attacker's transaction at nonce n (the first leaf of its window),
        then the owner's rotation at the same nonce with the next unused recovery leaf."""
        txs = []
        for i in range(count):
            n = 1 + i
            txs += [op(key, K * n, n), rot(i, n)]
        return txs

    out = []

    def case(name, op_key, txs, expect, post):
        out.append(dict(name=name, txs=txs, expect=expect, storage=rt.storage(op_key, R), account_nonce=1,
                        post=post, balance=rt.BALANCE))

    lost = [[OK, OK], "rejected"] * REC_LEAVES
    unchanged = {0: rt.word0(OP_H10), 1: rt.root(OP_H10), 2: 0, 5: 0, "retired": 0}
    case("G5_recovery_tree_exhausted_by_32_lost_races", OP_H10,
         races(OP_H10, REC_LEAVES) + [op(OP_H10, K * N_AFTER, N_AFTER)],
         lost + [[OK, OK]], {**unchanged, "nonce": N_AFTER + 1})
    q32 = rot(None, N_AFTER, signer=er.LmsSigner(R, REC_LEAVES - 1, corrupt=with_q(REC_LEAVES)))
    case("G5_q32_no_recovery_leaf_left", OP_H10, races(OP_H10, REC_LEAVES) + [q32],
         lost + ["rejected"], {**unchanged, "nonce": N_AFTER})
    case("G5_reuse_boundary_leaf_31_signed_again_is_admitted", OP_H10,
         races(OP_H10, REC_LEAVES) + [rot(REC_LEAVES - 1, N_AFTER)],
         lost + [[OK, OK]], {0: rt.word0(NEW), 2: N_AFTER + 1, 5: REC_LEAVES, "nonce": N_AFTER + 1})

    # CTRL: 2^h_R - floor = 32 > 2^h_op / K = 8. The attacker's nonces 1..7 run out; rotation 8 lands.
    ctrl = (1 << OP_H5.h) // K  # 8
    past_end = rt.tx(er.LmsSigner(OP_H5, (1 << OP_H5.h) - 1, corrupt=with_q(1 << OP_H5.h)), ctrl,
                     [rt.verify_frame(), rt.pay_frame()], **kw)  # leaf 32 of a 32-leaf tree
    case("CTRL_recovery_wins_when_leaves_exceed_attacker_nonces", OP_H5,
         races(OP_H5, ctrl - 1) + [past_end, rot(ctrl - 1, ctrl)],
         [[OK, OK], "rejected"] * (ctrl - 1) + ["rejected", [OK, OK]],
         {0: rt.word0(NEW), 2: ctrl + 1, 5: ctrl, "nonce": ctrl + 1})

    # K1: a K = 1 key signs leaf n - n0 = 1 for nonce 1; the account's window is [4, 8).
    case("K1_key_leaf_outside_the_K4_window", OP_H10, [op(OP_H10, 1, 1)], ["rejected"], {**unchanged, "nonce": 1})
    return out


def check(c, got, post, nonce) -> bool:
    view = dict(post, retired=len(post["retired"]), nonce=nonce)
    return got == c["expect"] and all(view[k] == v for k, v in c["post"].items())


def main() -> None:
    results = []
    for c in cases():
        steps, post, nonce = rt.run_block(c["txs"], c["storage"], c["account_nonce"], balance=c["balance"])
        got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
        ok = check(c, got, post, nonce)
        results.append(ok)
        reasons = sorted({s.get("error", "")[:70] for s in steps if s["outcome"] == "rejected"})
        print(("ok  " if ok else "BAD ") + c["name"],
              dict(included=sum(s["outcome"] == "included" for s in steps),
                   rejected=sum(s["outcome"] == "rejected" for s in steps),
                   last=got[-1], op_key=rt.NAMES.get(post[0], "OP_H10" if post[0] == rt.word0(OP_H10) else hex(post[0])),
                   n0=post[2], floor=post[5], nonce=nonce), reasons)
    g5 = cases()[0]
    left = (1 << OP_H10.h) // K - g5["post"]["nonce"]
    print(f"after G5: attacker nonces left {left} of {(1 << OP_H10.h) // K}; recovery leaves left 0 of {REC_LEAVES}")
    print(f"{sum(results)}/{len(results)} as expected")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
