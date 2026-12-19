"""Review finding R3 (Phase 8 stage 2 independent review; docs/phase8-r3-design.md, option A).
Before the fix, a wrong `--n0` on the first signature of a `--frame-n0-at-first-signature` key
bound it for good. Now the key's n0 comes from the `Rotated` log of the rotation that installed it.

End to end, with keys held by `pqaa` (rust/target/release/pqaa) and EELS (52ca492) running
PqaaFrameAccountR:

  1. the recovery key rotates the account from T0 to T1 at nonce 1, so the chain's n0 is 2; the
     run reads the rotation's `Rotated` log from EELS;
  2. T1's first signature, for nonce 2, is refused with `--n0 1` (the rotation's own nonce, the
     review's off-by-one) and with `--n0 2`: `--n0` never binds. Nothing is signed;
  3. the log for another account is refused;
  4. the EELS log binds n0 = 2: T1 signs nonce 2 at leaf 0; at nonce 3, the receipt form (as a
     check) signs leaf 4;
  5. one block with the rotation and both T1 transactions: all included.

Writes nothing under frame/results/; prints one JSON object and "R3 fixed: True".

Run: PQAA=<pqaa> <eels>/.venv/bin/python frame/phase8_r3_wrong_n0.py
"""
import json
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_rotation as erot  # noqa: E402
import eels_run as er  # noqa: E402
import eels_strategy_b as eb  # noqa: E402
import rust_signer_e2e as e2e  # noqa: E402

if os.environ.get("PQAA"):
    e2e.PQAA = pathlib.Path(os.environ["PQAA"])
pqaa = e2e.pqaa


def word0(k):
    return int.from_bytes(k.lms_type.to_bytes(4, "big") + k.ots_type.to_bytes(4, "big") + k.I + bytes(8), "big")


def main():
    work = pathlib.Path(tempfile.mkdtemp(prefix="pqaa-r3-"))

    def keygen(name, *opts):
        d = (work / f"{name}-primary", work / f"{name}-witness")
        rc, info = pqaa("keygen", "--dir", d[0], "--witness", d[1], "--lms", "H5", "--ots", "W2", *opts)
        assert rc == 0, info
        return d, e2e.RustKey(info)

    t0_dirs, t0 = keygen("t0", "--frame-k", erot.K)
    r_dirs, rk = keygen("recovery", "--recovery")
    t1_dirs, t1 = keygen("t1", "--frame-k", erot.K, "--frame-n0-at-first-signature")
    account = er.Address(0x9A9A0000000000000000000000000000000000A3)
    st = {0: word0(t0), 1: int.from_bytes(t0.root, "big"), 2: 0, 3: word0(rk), 4: int.from_bytes(rk.root, "big"), 5: 0}

    def tx(key, nonce, frames):
        return {"chainId": er.CHAIN_ID, "nonce": nonce, "sender": str(account), "frames": frames,
                "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": key.signature_length()}],
                "maxFee": hex(10**17), "maxPriorityFeePerGas": hex(1), "blobVersionedHashes": []}

    def sign(dirs, j, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(j, f)
        return pqaa("frame-sign", "--dir", dirs[0], "--witness", dirs[1], "--tx", f.name, *extra)

    rc, rot = pqaa("frame-rotate-data", "--dir", t1_dirs[0], "--witness", t1_dirs[1])
    assert rc == 0, rot
    rot_frames = [
        {"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT, "stateGas": 0, "value": "0x0",
         "data": "0x" + erot.REC.hex()},
        {"mode": 2, "flags": 0, "target": None, "executionGas": erot.ROTATE_GAS, "stateGas": erot.ROTATE_STATE_GAS,
         "value": "0x0", "data": rot["data"]},
    ]
    op_frames = e2e.tx_json(t0, account, 0, 10**17)["frames"]
    retiring = "0x" + word0(t0).to_bytes(32, "big").hex()

    rot_j = tx(rk, 1, rot_frames)
    rc, rot_out = sign(r_dirs, rot_j, "--recovery-floor", 0, "--retiring-key", retiring)
    assert rc == 0, rot_out
    rot_tx = eb.to_tx(rot_j, bytes.fromhex(rot_out["signature"][2:]), rk)

    rot_only, _, _ = erot.run_block([rot_tx], st, account_nonce=1, account=account)
    lg = [x for x in rot_only[0]["logs"] if bytes(x.topics[0]) == erot.ROTATED_TOPIC][0]
    log = {"address": "0x" + bytes(lg.address).hex(), "topics": ["0x" + bytes(t).hex() for t in lg.topics],
           "data": "0x" + bytes(lg.data).hex(), "removed": False,
           "blockNumber": "0x1", "blockHash": "0x" + "bb" * 32}  # the harness has no block hash: a placeholder

    def file(name, v):
        p = work / name
        p.write_text(json.dumps(v))
        return str(p)

    op2 = tx(t1, 2, op_frames)
    rc_wrong, wrong = sign(t1_dirs, op2, "--n0", 1)
    rc_right, right = sign(t1_dirs, op2, "--n0", 2)
    rc_acct, acct = sign(t1_dirs, op2, "--rotated-log",
                         file("other.json", dict(log, address="0x" + "00" * 19 + "b4")))
    rc_open, unfinal = sign(t1_dirs, op2, "--rotated-log", file("log.json", log))  # R14: no final block given
    final = ("--rotation-block", file("block.json", {"number": "0x1", "hash": log["blockHash"]}), "--finalized-block", 1)
    rc2, out2 = sign(t1_dirs, op2, "--rotated-log", file("log.json", log), *final)
    assert rc2 == 0, out2
    op3 = tx(t1, 3, op_frames)
    rc3, out3 = sign(t1_dirs, op3, "--rotated-log", file("receipt.json", {"status": "0x1", "logs": [log]}))
    assert rc3 == 0, out3
    t1_txs = [eb.to_tx(op2, bytes.fromhex(out2["signature"][2:]), t1),
              eb.to_tx(op3, bytes.fromhex(out3["signature"][2:]), t1)]
    res, post, nonce = erot.run_block([rot_tx] + t1_txs, st, account_nonce=1, account=account)
    data = bytes(lg.data)

    out = {
        "rotation": {"outcome": res[0]["outcome"], "frames": res[0].get("frames"), "n0OnChain": post[2],
                     "opKeyIsT1": post[0] == word0(t1)},
        "rotatedLog": {"n0Topic": int.from_bytes(bytes(lg.topics[1]), "big"),
                       "floorTopic": int.from_bytes(bytes(lg.topics[2]), "big"),
                       "keyIsT1": int.from_bytes(data[:32], "big") == word0(t1), "rootIsT1": data[32:64] == t1.root},
        "n0RotationNonce": {"rc": rc_wrong, "error": wrong.get("error")},
        "n0Right": {"rc": rc_right, "error": right.get("error")},
        "logOtherAccount": {"rc": rc_acct, "error": acct.get("error")},
        "boundFromLog": {"n0": out2["n0"], "leaf": out2["leaf"], "outcome": res[1]["outcome"], "frames": res[1].get("frames")},
        "receiptCheck": {"n0": out3["n0"], "leaf": out3["leaf"], "outcome": res[2]["outcome"], "frames": res[2].get("frames")},
        "accountNonceAfter": nonce,
    }
    print(json.dumps(out, indent=1))
    fixed = (out["rotation"]["n0OnChain"] == 2 and out["rotatedLog"]["n0Topic"] == 2
             and out["rotatedLog"]["keyIsT1"] and out["rotatedLog"]["rootIsT1"]
             and rc_wrong == 1 and "--n0 does not bind" in (wrong.get("error") or "")
             and rc_right == 1 and "--n0 does not bind" in (right.get("error") or "")
             and rc_open == 1 and "--finalized-block" in (unfinal.get("error") or "")
             and rc_acct == 1 and "not the transaction's sender" in (acct.get("error") or "")
             and (out2["n0"], out2["leaf"], out3["n0"], out3["leaf"]) == (2, 0, 2, 4)
             and all(r["outcome"] == "included" and all(r["frames"]) for r in res) and nonce == 4)
    print("R3 fixed:", fixed)
    sys.exit(0 if fixed else 1)


if __name__ == "__main__":
    main()
