"""Review finding R3 (Phase 8 stage 2 independent review; docs/phase8-r3-design.md): a wrong
`--n0` on the first signature of a `--frame-n0-at-first-signature` key binds it for good.

End to end, with keys held by `pqaa` (rust/target/release/pqaa) and EELS (52ca492) running
PqaaFrameAccountR, in one block:

  1. the recovery key rotates the account from T0 to T1 at nonce 1, so the chain's n0 is 2;
  2. T1's first signature is given the rotation's own nonce, `--n0 1` (the easy off-by-one), for
     the transaction at nonce 2: the store binds n0 = 1 and signs leaf 4; the account wants a leaf
     in [0, 4) and rejects it;
  3. the corrected `--n0 2` is refused (StartNonceMismatch), and signing nonce 2 again without
     `--n0` takes leaf 5, also outside [0, 4): T1 is unusable until another rotation.

A control store (T1 generated the same way, given `--n0 2`) signs leaf 0, which is included.
The rotation's `Rotated` log is printed: its n0 topic and its key and root data are what the
recommended fix binds from.

Asserts today's UNSAFE behaviour. Writes nothing under frame/results/; prints one JSON object.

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
ROTATED_TOPIC = int.from_bytes(erot.ROTATED_TOPIC, "big")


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

    # 2. The off-by-one: the rotation's nonce (1) as n0, for the transaction at nonce 2.
    op_j = tx(t1, 2, op_frames)
    rc, wrong = sign(t1_dirs, op_j, "--n0", 1)
    assert rc == 0, wrong
    wrong_tx = eb.to_tx(op_j, bytes.fromhex(wrong["signature"][2:]), t1)
    # 3. The correction is refused; without --n0 the next signature is outside the window too.
    rc_fix, fix = sign(t1_dirs, op_j, "--n0", 2)
    op_j2 = dict(op_j, maxPriorityFeePerGas=hex(2))  # another digest for nonce 2
    rc_again, again = sign(t1_dirs, op_j2)
    again_tx = eb.to_tx(op_j2, bytes.fromhex(again["signature"][2:]), t1) if rc_again == 0 else None

    res, post, nonce = erot.run_block([rot_tx, wrong_tx] + ([again_tx] if again_tx else []), st,
                                      account_nonce=1, account=account)
    logs = res[0].get("logs") or []
    rotated = [lg for lg in logs if int.from_bytes(bytes(lg.topics[0]), "big") == ROTATED_TOPIC]
    lg = rotated[0]
    data = bytes(lg.data)

    # Control: the same steps with the chain's n0.
    c_dirs, c1 = keygen("t1-control", "--frame-k", erot.K, "--frame-n0-at-first-signature")
    rc, crot = pqaa("frame-rotate-data", "--dir", c_dirs[0], "--witness", c_dirs[1])
    crot_frames = [rot_frames[0], dict(rot_frames[1], data=crot["data"])]
    r2_dirs, rk2 = r_dirs, rk
    crot_j = tx(rk2, 1, crot_frames)
    rc, crot_out = sign(r2_dirs, crot_j, "--recovery-floor", 0, "--retiring-key", retiring)
    assert rc == 0, crot_out
    cop_j = tx(c1, 2, op_frames)
    rc, cop = sign(c_dirs, cop_j, "--n0", 2)
    assert rc == 0, cop
    cres, cpost, _ = erot.run_block([eb.to_tx(crot_j, bytes.fromhex(crot_out["signature"][2:]), rk2),
                                     eb.to_tx(cop_j, bytes.fromhex(cop["signature"][2:]), c1)],
                                    st, account_nonce=1, account=account)

    out = {
        "rotation": {"outcome": res[0]["outcome"], "frames": res[0].get("frames"), "n0OnChain": post[2],
                     "opKeyIsT1": post[0] == word0(t1)},
        "rotatedLog": {"n0Topic": int.from_bytes(bytes(lg.topics[1]), "big"),
                       "floorTopic": int.from_bytes(bytes(lg.topics[2]), "big"),
                       "keyIsT1": int.from_bytes(data[:32], "big") == word0(t1),
                       "rootIsT1": data[32:64] == t1.root},
        "wrongN0": {"boundN0": wrong["n0"], "leaf": wrong["leaf"], "outcome": res[1]["outcome"]},
        "correctionRefused": {"rc": rc_fix, "error": fix.get("error")},
        "nextWithoutN0": {"rc": rc_again, "leaf": again.get("leaf"),
                          "outcome": res[2]["outcome"] if again_tx else None},
        "control": {"leaf": cop["leaf"], "n0": cop["n0"], "outcome": cres[1]["outcome"], "frames": cres[1].get("frames")},
    }
    print(json.dumps(out, indent=1))
    unsafe = (out["rotation"]["n0OnChain"] == 2 and out["wrongN0"]["boundN0"] == 1
              and out["wrongN0"]["leaf"] == 4 and out["wrongN0"]["outcome"] == "rejected"
              and rc_fix != 0 and again.get("leaf") == 5 and out["nextWithoutN0"]["outcome"] == "rejected"
              and out["control"]["leaf"] == 0 and out["control"]["outcome"] == "included"
              and out["rotatedLog"]["n0Topic"] == 2 and out["rotatedLog"]["keyIsT1"] and out["rotatedLog"]["rootIsT1"])
    print("UNSAFE (R3, open) reproduced:", unsafe)
    sys.exit(0 if unsafe else 1)


if __name__ == "__main__":
    main()
