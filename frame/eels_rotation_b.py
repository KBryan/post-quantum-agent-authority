"""PqaaFrameAccountRB (yul/PqaaFrameAccountRB.yul) on EELS: rotation with strategy B on the
operational path (frame/ROTATION.md, "Strategy B").

Operational transactions carry the fee cap as their VERIFY data and are signed over strategy B's
digest D (frame/STRATEGY_B.md, strategy_b.py); rotations are PqaaFrameAccountR's, signed over
the canonical hash. Each case is a list of transactions run in order in one block (block mode),
from its own pre-state, as in eels_rotation.py, whose case format and run_block this reuses.
frame/nethermind_run.py `rotation --strategy b` sends the same cases.

Run with the EELS virtualenv:
    <eels>/.venv/bin/python frame/eels_rotation_b.py
Writes results/eels-rotation-b.csv and results/eels-rotation-b-gas.csv.
"""

import csv
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import eels_rotation as erot  # noqa: E402
import eels_run as er  # noqa: E402
import eels_strategy_b as eb  # noqa: E402
import strategy_b as sb  # noqa: E402
from eels_rotation import OK, FAIL, R, T0, T1, T2, word0, rotate_data, storage  # noqa: E402
from execution_testing import EOA, P256Signer  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent
CODE_RB = bytes.fromhex((ROOT / "out" / "PqaaFrameAccountRB.hex").read_text().strip())
CAP = eb.CAP
TAG_INT = int.from_bytes(erot.RECOVERY_TAG, "big")
OTHER_EOA = EOA(key=0xB0B)  # a secp256k1 signer that no frame checks
OTHER_P256 = P256Signer(0xB0B)  # a P256 signer that no frame checks
EOAS = [erot.EOA_SPONSOR, erot.AUTHORISER, OTHER_EOA, erot.P256_AUTHORISER, OTHER_P256]


def sp_json(target):
    """A payment-only VERIFY frame on `target`, as JSON."""
    return {"mode": 1, "flags": 1, "target": str(target), "executionGas": 10_000, "stateGas": 0, "value": "0x0",
            "data": "0x"}


def secp_entry(signer):
    """A protocol-validated entry over the canonical hash, by `signer`, as JSON: secp256k1 for
    an EOA, P256 for a P256Signer."""
    return {"scheme": int(signer.signature_scheme), "signer": str(signer), "msg": "0x",
            "signatureLength": signer.signature_length}


def op_json(key, nonce, sender, chain_id, max_fee=CAP, prio=1, cap=CAP, sponsor=None):
    """An operational strategy-B transaction: VERIFY with the cap, then 1 wei to the recipient;
    with `sponsor` (a JSON frame), VERIFY approves execution only, the sponsor pays, and the
    SENDER frame carries no value (a drained account has none; Nethermind's pool also refuses a
    transaction whose value exceeds the sender's balance, though it is valid)."""
    j = eb.tx_json(key, nonce, max_fee=max_fee, prio=prio, cap=cap, sender=sender, chain_id=chain_id)
    if sponsor is not None:
        j["frames"][0].update(flags=2, executionGas=erot.SPONSORED_VERIFY_GAS)
        j["frames"].insert(1, sponsor)
        j["frames"][-1]["value"] = "0x0"
    return j


def signed_b(key, q, j, eoas=()):
    """`j` signed over D at leaf q (deterministic: the same D and q give the same bytes)."""
    return eb.to_tx(j, eb.sign_d(key, q, j), key, eoas=eoas)


def cases(sender=erot.ACCOUNT, chain_id=er.CHAIN_ID) -> list:
    """Every PqaaFrameAccountRB case, in eels_rotation.cases' format, each with code CODE_RB."""
    kw = dict(sender=sender, chain_id=chain_id)

    def opb(key, q, nonce, **x):
        return signed_b(key, q, op_json(key, nonce, sender, chain_id, **x))

    def rot(rec, q, nonce, data, **x):
        return erot.rot_tx(rec, q, nonce, data, **{**kw, **x})

    out = []

    def case(name, txs, expect, st=None, account_nonce=1, post=None, balance=erot.BALANCE, code=CODE_RB):
        out.append(dict(name=name, txs=txs, expect=expect, storage=st or storage(T0, R),
                        account_nonce=account_nonce, post=post or {}, balance=balance, code=code))

    # 1. The whole life: operate under B, rotate (Drec), operate with the new tree
    #    under B, refuse the old tree, rotate again.
    case("lifecycle_b", [
        opb(T0, 4, 1),                                # nonce 1, T0, window [4, 8), over D
        rot(R, 0, 2, rotate_data(T1)),                # nonce 2: T0 -> T1, n0 = 3, floor 1
        opb(T1, 0, 3),                                # nonce 3, T1, window [0, 4)
        opb(T0, 16, 4),                               # retired tree, its own window for nonce 4
        opb(T0, 4, 4),                                # retired tree, the new tree's window
        opb(T1, 7, 4, max_fee=CAP // 2),              # nonce 4, T1, upper boundary, below the cap
        rot(R, 1, 5, rotate_data(T2), retiring=word0(T1)),  # nonce 5: T1 -> T2, n0 = 6, floor 2
        opb(T2, 0, 6),                                # nonce 6, T2
    ], [[OK, OK], [OK, OK], [OK, OK], "rejected", "rejected", [OK, OK], [OK, OK], [OK, OK]],
        post={0: word0(T2), 1: erot.root(T2), 2: 6, 5: 2, "retired": 2})

    # 2. Strategy B: fee variants of one nonce share one leaf and one signature.
    for name, fee in [("fee_variant_max_fee_at_cap", dict()), ("fee_variant_half_cap", dict(max_fee=CAP // 2)),
                      ("fee_variant_other_priority_fee", dict(prio=7))]:
        case(name, [opb(T0, 4, 1, **fee)], [[OK, OK]])
    case("fee_over_cap", [opb(T0, 4, 1, max_fee=CAP + 1)], ["rejected"])
    case("fee_variants_after_rotation_share_a_leaf",  # T1's first nonce, at two fees: both are leaf 0
         [rot(R, 0, 1, rotate_data(T1)), opb(T1, 0, 2, prio=3)], [[OK, OK], [OK, OK]],
         post={0: word0(T1), 2: 2, 5: 1})

    # 3. The two messages do not mix.
    j = op_json(T0, 1, sender, chain_id)
    a_sig = erot.tx(er.LmsSigner(T0, 4), 1, [erot.verify_frame(bytes.fromhex(j["frames"][0]["data"][2:])),
                                             erot.pay_frame()], **kw)
    case("canonical_hash_on_operational_path", [a_sig], ["rejected"])
    rj = {**op_json(R, 1, sender, chain_id), "frames": [
        {"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT, "stateGas": 0, "value": "0x0",
         "data": "0x" + erot.REC.hex()},
        {"mode": 2, "flags": 0, "target": None, "executionGas": erot.ROTATE_GAS, "stateGas": erot.ROTATE_STATE_GAS,
         "value": "0x0", "data": "0x" + rotate_data(T1).hex()}]}
    case("digest_d_on_recovery_path", [signed_b(R, 0, rj)], ["rejected"])
    case("operational_data_empty", [erot.op_tx(T0, 4, 1, **kw)], ["rejected"])  # strategy A's shape
    # Since G5 option 3 the paths are told apart by the data's size (32: cap, 64: RECOVERY_TAG ||
    # cap), so a cap equal to RECOVERY_TAG is an ordinary cap (before, it was routed to recovery).
    case("cap_equal_to_recovery_tag_is_an_ordinary_cap", [opb(T0, 4, 1, cap=TAG_INT)], [[OK, OK]])
    case("recovery_frame_32_bytes_refused", [rot(R, 0, 1, rotate_data(T1), verify_data=erot.RECOVERY_TAG)],
         ["rejected"])

    # 4. The recovery path is PqaaFrameAccountR's.
    case("rotate_authorised_by_operational_key",
         [signed_b(T0, 4, {**op_json(T0, 1, sender, chain_id), "frames": [
             op_json(T0, 1, sender, chain_id)["frames"][0],
             {"mode": 2, "flags": 0, "target": None, "executionGas": erot.ROTATE_GAS,
              "stateGas": erot.ROTATE_STATE_GAS, "value": "0x0", "data": "0x" + rotate_data(T1).hex()}]})],
         [[OK, FAIL]], post={0: word0(T0), 2: 0, 5: 0})
    case("recovery_then_payment", [erot.tx(er.LmsSigner(R, 0), 1, [erot.verify_frame(erot.REC),
                                                                    erot.pay_frame()], **kw)], ["rejected"])
    case("recovery_leaf_reused_after_rotation",
         [rot(R, 0, 1, rotate_data(T1)), rot(R, 0, 2, rotate_data(T2), retiring=word0(T1))], [[OK, OK], "rejected"],
         post={0: word0(T1), 5: 1})
    case("rotate_back_to_retired_tree", [rot(R, 0, 1, rotate_data(T1)), rot(R, 1, 2, rotate_data(T0), retiring=word0(T1))],
         [[OK, OK], "rejected"], post={0: word0(T1), 2: 2, 5: 1, "retired": 1})  # refused at VERIFY (G5-R)
    case("new_tree_nonce_below_n0", [opb(T1, 0, 3)], ["rejected"], st=storage(T1, R, n0=4, floor=1),
         account_nonce=3)

    # 5. A drained account. The rotation (Drec) and, with D v2, operational
    #    transactions take every sponsor, including those that need a secp256k1 entry.
    rec_exec = erot.verify_frame(erot.REC, flags=2, gas=erot.SPONSORED_VERIFY_GAS)
    eoa_frame = erot.Frame(mode=1, flags=1, target=erot.EOA_SPONSOR, gas_limit=10_000, state_gas_limit=0)
    sig_frame = erot.Frame(mode=1, flags=1, target=erot.SIG_SPONSOR, gas_limit=10_000, state_gas_limit=0)

    def opb_sp(key, q, nonce, sponsor, signer=None, d_signer=None, **fee):
        """Operational, paid by `sponsor` (EOA_SPONSOR, SIG_SPONSOR or SPONSOR). A secp256k1
        entry 1 (empty msg) is added for the first two, or for `signer` if given; D is signed
        with entry 1's signer replaced by `d_signer` if given (a relayer swapping it)."""
        j2 = op_json(key, nonce, sender, chain_id, sponsor=sp_json(sponsor), **fee)
        signer = signer or {erot.EOA_SPONSOR: erot.EOA_SPONSOR, erot.SIG_SPONSOR: erot.AUTHORISER,
                            erot.P256_SPONSOR: erot.P256_AUTHORISER}.get(sponsor)
        if signer is not None:
            j2["signatures"].append(secp_entry(signer))
        signed = j2 if d_signer is None else {**j2, "signatures": [j2["signatures"][0], secp_entry(d_signer)]}
        return eb.to_tx(j2, eb.sign_d(key, q, signed), key, eoas=EOAS)

    case("drained_eoa_sponsored_rotation_then_contract_sponsored_b",
         [erot.tx(er.LmsSigner(R, 0), 1, [rec_exec, eoa_frame, erot.self_frame(rotate_data(T1))],
                  extra_sigs=[erot.EOA_SPONSOR], **kw),
          opb(T1, 0, 2, sponsor=sp_json(erot.SPONSOR))],
         [[OK, OK, OK], [OK, OK, OK]], balance=0, post={0: word0(T1), 2: 2, 5: 1})
    case("drained_sig_sponsored_rotation",
         [erot.tx(er.LmsSigner(R, 0), 1, [rec_exec, sig_frame, erot.self_frame(rotate_data(T1))],
                  extra_sigs=[erot.AUTHORISER], **kw)],
         [[OK, OK, OK]], balance=0, post={0: word0(T1), 2: 2, 5: 1})
    case("drained_eoa_sponsored_rotation_then_eoa_sponsored_b",
         [erot.tx(er.LmsSigner(R, 0), 1, [rec_exec, eoa_frame, erot.self_frame(rotate_data(T1))],
                  extra_sigs=[erot.EOA_SPONSOR], **kw),
          opb_sp(T1, 0, 2, erot.EOA_SPONSOR)],
         [[OK, OK, OK], [OK, OK, OK]], balance=0, post={0: word0(T1), 2: 2, 5: 1})

    # 6. D v2: protocol-validated entries, on this account and on PqaaFrameAccountB.
    for code, label, st in [(CODE_RB, "rb", None), (eb.CODE_B, "b", er.account_storage(T0))]:
        for sp, name in [(erot.EOA_SPONSOR, "eoa"), (erot.SIG_SPONSOR, "sig"), (erot.P256_SPONSOR, "p256")]:
            case(f"{label}_drained_{name}_sponsored_operational", [opb_sp(T0, 4, 1, sp)], [[OK, OK, OK]],
                 balance=0, st=st, code=code)
            # A fee variant: the same LMS signature (same D), the sponsor re-signs the canonical hash.
            case(f"{label}_drained_{name}_sponsored_operational_fee_variant",
                 [opb_sp(T0, 4, 1, sp, max_fee=CAP // 3, prio=5)], [[OK, OK, OK]], balance=0, st=st, code=code)
        # The resolved signer is in D: an entry nobody's frame reads, swapped after signing.
        case(f"{label}_unused_secp_entry_signer_swapped",
             [opb_sp(T0, 4, 1, erot.SPONSOR, signer=OTHER_EOA, d_signer=erot.EOA_SPONSOR)], ["rejected"],
             balance=0, st=st, code=code)
        case(f"{label}_unused_secp_entry_control",
             [opb_sp(T0, 4, 1, erot.SPONSOR, signer=OTHER_EOA)], [[OK, OK, OK]], balance=0, st=st, code=code)
        # The same for a P256 entry: its resolved signer is keccak256(qx || qy)[12:].
        case(f"{label}_unused_p256_entry_signer_swapped",
             [opb_sp(T0, 4, 1, erot.SPONSOR, signer=OTHER_P256, d_signer=erot.P256_AUTHORISER)], ["rejected"],
             balance=0, st=st, code=code)
        case(f"{label}_unused_p256_entry_control",
             [opb_sp(T0, 4, 1, erot.SPONSOR, signer=OTHER_P256)], [[OK, OK, OK]], balance=0, st=st, code=code)
        # A P256 entry swapped for a secp256k1 entry by the same address is impossible (the two
        # keys hash to different addresses), so the scheme word is tested off chain only.
    # P256Sponsor pays only for its own key's P256 entry; a recovery rotation can use it too.
    p256_frame = erot.Frame(mode=1, flags=1, target=erot.P256_SPONSOR, gas_limit=10_000, state_gas_limit=0)
    case("p256_sponsor_other_p256_key", [opb_sp(T0, 4, 1, erot.P256_SPONSOR, signer=OTHER_P256)], ["rejected"],
         balance=0)
    case("p256_sponsor_secp256k1_entry", [opb_sp(T0, 4, 1, erot.P256_SPONSOR, signer=erot.AUTHORISER)],
         ["rejected"], balance=0)
    case("drained_p256_sponsored_rotation",
         [erot.tx(er.LmsSigner(R, 0), 1, [rec_exec, p256_frame, erot.self_frame(rotate_data(T1))],
                  extra_sigs=[erot.P256_AUTHORISER], **kw)],
         [[OK, OK, OK]], balance=0, post={0: word0(T1), 2: 2, 5: 1})
    out.append(dict(name="cross_chain_b", txs=[signed_b(T0, 4, op_json(T0, 1, sender, chain_id + 1))],
                    expect=["rejected"], storage=storage(T0, R), account_nonce=1, post={}, balance=erot.BALANCE,
                    code=CODE_RB))
    return out


def gas() -> list:
    """Operational VERIFY gas: PqaaFrameAccountB against PqaaFrameAccountRB, the same D and leaf."""
    rows = []
    for lms_type, ots_type in [(5, 2), (6, 3)]:
        op = erot.tree("gas-op-b", lms_type, ots_type)
        rec = erot.tree("gas-rec-b", lms_type, ots_type)
        j = op_json(op, 1, erot.ACCOUNT, er.CHAIN_ID)
        sig = eb.sign_d(op, 4, j)
        b_steps, _, _ = erot.run_block([eb.to_tx(j, sig, op)], er.account_storage(op), code=eb.CODE_B)
        rb_steps, _, _ = erot.run_block([eb.to_tx(j, sig, op)], storage(op, rec), code=CODE_RB)
        assert b_steps[0]["outcome"] == rb_steps[0]["outcome"] == "included", (b_steps, rb_steps)
        h = {5: 5, 6: 10}[lms_type]
        w = {2: 2, 3: 4}[ots_type]
        rows.append(dict(h=h, w=w, account_b_verify=b_steps[0]["frame_gas"][0],
                         account_rb_operational_verify=rb_steps[0]["frame_gas"][0],
                         overhead=rb_steps[0]["frame_gas"][0] - b_steps[0]["frame_gas"][0]))
        print(rows[-1])
    return rows


def main() -> None:
    # The same signature bytes serve every fee variant (D leaves the fees out).
    sigs = {bytes(eb.sign_d(T0, 4, op_json(T0, 1, erot.ACCOUNT, er.CHAIN_ID, **fee)))
            for fee in (dict(), dict(max_fee=CAP // 2), dict(prio=7))}
    assert len(sigs) == 1, "fee variants must share one signature"
    # With a sponsor's secp256k1 entry too (D v2): the entry's signer is in D, its bytes are not.
    for sp, signer in [(erot.EOA_SPONSOR, erot.EOA_SPONSOR), (erot.P256_SPONSOR, erot.P256_AUTHORISER)]:
        sponsored = set()
        for fee in (dict(), dict(max_fee=CAP // 3, prio=5)):
            j = op_json(T0, 1, erot.ACCOUNT, er.CHAIN_ID, sponsor=sp_json(sp), **fee)
            j["signatures"].append(secp_entry(signer))
            sponsored.add(bytes(eb.sign_d(T0, 4, j)))
        assert len(sponsored) == 1, f"{sp}: sponsored fee variants must share one LMS signature"
    rows, bad = [], []
    for c in cases():
        steps, post, nonce = erot.run_block(c["txs"], c["storage"], c["account_nonce"], code=c["code"],
                                            balance=c["balance"])
        got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
        ok = got == c["expect"]
        for k, v in c["post"].items():
            ok &= (len(post["retired"]) if k == "retired" else post[k]) == v
        print("ok " if ok else "BAD", c["name"], got, {k: post[k] for k in (2, 5)})
        if not ok:
            bad.append(c["name"])
        rows.append(dict(case=c["name"], expect=c["expect"], got=got, n0_after=post[2], recovery_floor_after=post[5],
                         retired_trees_after=len(post["retired"]), account_nonce_after=nonce, ok=ok))
    out = ROOT / "results" / "eels-rotation-b.csv"
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("wrote", out)
    g = gas()
    gout = ROOT / "results" / "eels-rotation-b-gas.csv"
    with gout.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(g[0]))
        w.writeheader()
        w.writerows(g)
    print("wrote", gout)
    print(f"{len(rows)} cases, {sum(r['ok'] for r in rows)} ok")
    if bad:
        sys.exit(f"unexpected outcome: {bad}")


if __name__ == "__main__":
    main()
