"""End to end: the durable Rust signer (`pqaa`, rust/) signs PQAA frame transactions that EELS
executes. Run with the EELS virtualenv after `cargo build --release` in rust/:

    <eels>/.venv/bin/python frame/rust_signer_e2e.py

What it checks (writes frame/results/rust-signer-e2e.json):
  1. `pqaa frame-hash` equals the message EELS asks the signer to sign (the canonical hash).
  2. `pqaa frame-sign` picks leaves inside the account's window [4n, 4n + 4), and the
     transactions it signs are included by EELS.
  3. Fee bumps: four variants of one nonce use leaves 4..7; a fifth is refused by the
     signer before any leaf is used; any of the four is includable.
  4. Retry and retransmission return the same leaf and identical bytes, and use no leaf.
  5. After the chain moves on, the signer refuses new variants for old nonces, even if a
     reorg brings the nonce back; a variant signed earlier is still includable on that fork.
  6. `pqaa frame-sync` with the account nonce burns dead windows only.
  7. Strategy B (PqaaFrameAccountB, `--strategy b`): `pqaa frame-hash --strategy b` equals
     frame/strategy_b.py; fee variants of one nonce re-sign ONE leaf (`reused`) and are all
     included; a maxFee above the cap is refused by the signer before any leaf is used.
  8. Rotation (PqaaFrameAccountR, frame/ROTATION.md): an operational key, a recovery key
     (`keygen --recovery`) and the next operational key (`keygen --frame-n0`). In one EELS
     block: T0 signs nonce 1, the recovery key signs the rotation's Drec (`frame-sign
     --recovery-floor 0 --retiring-key <T0's slot 0>`, data from `frame-rotate-data`; G5 option 3),
     and T1 signs nonce 3, leaf 0. `recoveryDigest` equals frame/recovery_digest.py. The
     account ends with T1, n0 = 3 and recovery floor 1. Each key refuses the other's purpose,
     the recovery key refuses a transaction that is not a rotation (including a rotation with
     a frame after it, the old 32-byte recovery frame, and maxFee above the cap), and the same
     rotation at another fee or nonce re-signs leaf 0 (`reused`, identical bytes). Then the
     account is drained (balance 0): the recovery key signs a sponsored rotation to T2 (a
     sponsor's VERIFY frame pays), which EELS includes.
  9. EOA sponsor: the drained account rotates T2 -> T3 and T3 sends its first transaction, in
     one EELS block, both paid by a code-less EOA through the protocol's default VERIFY code
     (a secp256k1 signature entry 1). `pqaa frame-hash` includes the EOA's entry (signer
     address, elided 65-byte signature) and equals the hash EELS signs; `pqaa` signs both LMS
     entries, the EOA signs entry 1.
 10. PqaaFrameAccountRB (strategy B on the operational path): in one EELS block, T0 signs nonce
     1 with `--strategy b`, the recovery key rotates to T1 at nonce 2 (Drec), and T1
     signs nonce 3 with `--strategy b`. T1 then signs nonce 4 with `--strategy b` paid by an EOA
     sponsor, whose secp256k1 entry 1 is in D v2 by its resolved signer; a fee variant of it
     re-signs the leaf. A fee variant of T0's transaction re-signs its leaf (`reused`, identical
     bytes); a cap equal to the recovery tag is an ordinary cap since G5 option 3 (the paths are
     told apart by the VERIFY data's size), so the signer signs it.
"""

import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import recovery_digest as rd  # noqa: E402
import strategy_b as sb  # noqa: E402
from execution_testing import Bytes  # noqa: E402

PQAA = ROOT.parent / "rust" / "target" / "release" / "pqaa"


def pqaa(*args):
    r = subprocess.run([str(PQAA), *map(str, args)], capture_output=True, text=True)
    out = json.loads(r.stdout or r.stderr)
    return r.returncode, out


class RustKey:
    """The parts of frame/lms.py's LmsKey that eels_run needs, for a key held by `pqaa`."""

    def __init__(self, info):
        pk = bytes.fromhex(info["publicKey"][2:])
        assert int.from_bytes(pk[0:4], "big") == 1
        self.lms_type = int.from_bytes(pk[4:8], "big")
        self.ots_type = int.from_bytes(pk[8:12], "big")
        self.I = pk[12:28]
        self.root = pk[28:60]
        self.h = info["h"]
        self.w = info["w"]
        self.sig_len = info["signatureLength"]

    def signature_length(self):
        return self.sig_len


class RustSigner:
    """ARBITRARY-scheme signer whose signature comes from `pqaa frame-sign`."""

    signature_scheme = None

    def __init__(self, key, dirs, nonce, tx_json, strategy="a", extra=()):
        self.key, self.dirs, self.nonce, self.tx_json = key, dirs, nonce, tx_json
        self.strategy, self.extra = strategy, extra
        self.result = None
        self.hash_matches = None

    @property
    def signature_length(self):
        return self.key.signature_length()

    def __bytes__(self):
        return b""

    def sign_message(self, message):
        msg = bytes(message)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(self.tx_json, f)
        rc, h = pqaa("frame-hash", "--tx", f.name, "--strategy", self.strategy)
        assert rc == 0, h
        # a: the hash EELS asks the signer for; b: the reference fee-agnostic digest
        want = msg if self.strategy == "a" else sb.fee_agnostic_digest(self.tx_json)
        self.hash_matches = h["sigHash"] == "0x" + bytes(want).hex()
        rc, out = pqaa("frame-sign", "--dir", self.dirs[0], "--witness", self.dirs[1], "--tx", f.name,
                       "--strategy", self.strategy, *self.extra)
        self.result = (rc, out)
        if rc != 0:
            raise SignerRefused(out.get("error"))
        return Bytes(bytes.fromhex(out["signature"][2:]))


class SignerRefused(Exception):
    pass


def tx_json(key, sender, nonce, max_fee, chain_id=er.CHAIN_ID):
    return {
        "chainId": chain_id,
        "nonce": nonce,
        "sender": str(sender),
        "frames": [
            {"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT,
             "stateGas": 0, "value": "0x0", "data": "0x"},
            {"mode": 2, "flags": 0, "target": str(er.RECIPIENT), "executionGas": er.SENDER_GAS_LIMIT,
             "stateGas": 0, "value": "0x1", "data": "0x"},
        ],
        "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": key.signature_length()}],
        "maxFee": hex(max_fee),
        "maxPriorityFeePerGas": "0x1",
        "blobVersionedHashes": [],
    }


def main():
    assert PQAA.exists(), f"build the signer first: cargo build --release in rust/ ({PQAA})"
    work = pathlib.Path(tempfile.mkdtemp(prefix="pqaa-e2e-"))
    dirs = (work / "primary", work / "witness")
    rc, info = pqaa("keygen", "--dir", dirs[0], "--witness", dirs[1], "--lms", "H5", "--ots", "W2",
                    "--frame-k", er.K)
    assert rc == 0, info
    key = RustKey(info)
    sender = er.Address(0x9A9A0000000000000000000000000000000000E2)
    log = []

    def attempt(label, nonce, max_fee, account_nonce, expect):
        """Sign (via pqaa) and execute; expect in {"included", "signer-refused"}."""
        signer = RustSigner(key, dirs, nonce, tx_json(key, sender, nonce, max_fee))
        row = dict(label=label, nonce=nonce, maxFee=max_fee, accountNonce=account_nonce, expect=expect)
        try:
            tx = er.build_tx(signer, nonce, max_fee=max_fee, sender=sender)
        except SignerRefused as e:
            row.update(outcome="signer-refused", error=str(e))
        else:
            out = signer.result[1]
            row.update(leaf=out["leaf"], reused=out["reused"], hashMatchesEels=signer.hash_matches,
                       inWindow=er.K * nonce <= out["leaf"] < er.K * nonce + er.K)
            res = er.run(tx, key, account_nonce, sender=sender)
            row["outcome"] = "rejected" if res.rejected_transactions else "included"
            if res.rejected_transactions:
                row["error"] = str(res.rejected_transactions[0].error)
            row["signature"] = out["signature"]
        row["ok"] = row["outcome"] == expect and row.get("hashMatchesEels", True) and row.get("inWindow", True)
        log.append(row)
        print({k: v for k, v in row.items() if k != "signature"})
        return row

    # 2. nonce 0 and 1, included
    attempt("nonce0", 0, 10**17, 0, "included")
    # 3. four fee variants of nonce 1, then a fifth refused
    variants = [attempt(f"nonce1-variant{i}", 1, 10**17 + i, 1, "included") for i in range(4)]
    attempt("nonce1-variant4", 1, 10**17 + 4, 1, "signer-refused")
    # 4. retry of variant 2: same leaf, same bytes, no leaf used
    r = attempt("nonce1-variant2-retry", 1, 10**17 + 2, 1, "included")
    assert r["reused"] and r["leaf"] == variants[2]["leaf"] and r["signature"] == variants[2]["signature"]
    # the chain includes nonce 1 (variant 2) and moves to nonce 2
    attempt("nonce2", 2, 10**17, 2, "included")
    # 5. reorg back to account nonce 1: the signer refuses a new variant for nonce 1 ...
    attempt("reorg-nonce1-new-variant", 1, 10**17 + 9, 1, "signer-refused")
    # ... while a variant signed before the reorg is still valid on that fork
    attempt("reorg-nonce1-retransmit-variant0", 1, 10**17 + 0, 1, "included")
    # 6. sync with account nonce 5: windows 0..4 are dead, and 3 and 4 were never used
    rc, sync = pqaa("frame-sync", "--dir", dirs[0], "--witness", dirs[1], "--account-nonce", 5,
                    "--skip-windows", 2)
    assert rc == 0, sync
    log.append(dict(label="frame-sync-5", next=sync["next"], burnt=sync["burnt"], ok=sync["next"] == 20))
    print(log[-1])
    attempt("nonce3-after-sync", 3, 10**17, 3, "signer-refused")
    attempt("nonce5", 5, 10**17, 5, "included")
    rc, status = pqaa("status", "--dir", dirs[0], "--witness", dirs[1])
    log.append(dict(label="status", status=status, ok=rc == 0 and not status.get("warnings")))

    # 7. Strategy B: a second key, on PqaaFrameAccountB.
    import eels_strategy_b as eb
    bdirs = (work / "b-primary", work / "b-witness")
    rc, binfo = pqaa("keygen", "--dir", bdirs[0], "--witness", bdirs[1], "--lms", "H5", "--ots", "W2",
                     "--frame-k", er.K)
    assert rc == 0, binfo
    bkey = RustKey(binfo)
    bsender = er.Address(0x9A9A0000000000000000000000000000000000B2)

    def attempt_b(label, nonce, max_fee, expect, prio=1, extra=()):
        j = eb.tx_json(bkey, nonce, max_fee=max_fee, prio=prio, sender=bsender)
        signer = RustSigner(bkey, bdirs, nonce, j, strategy="b", extra=extra)
        row = dict(label=label, strategy="b", nonce=nonce, maxFee=max_fee, cap=eb.CAP, expect=expect)
        try:
            sig = signer.sign_message(b"")
        except SignerRefused as e:
            row.update(outcome="signer-refused", error=str(e))
        else:
            out = signer.result[1]
            row.update(leaf=out["leaf"], reused=out["reused"], hashMatchesReference=signer.hash_matches,
                       inWindow=er.K * nonce <= out["leaf"] < er.K * nonce + er.K)
            res = er.run(eb.to_tx(j, bytes(sig), bkey), bkey, nonce, sender=bsender, code=eb.CODE_B)
            row["outcome"] = "rejected" if res.rejected_transactions else "included"
            if res.rejected_transactions:
                row["error"] = str(res.rejected_transactions[0].error)
            row["signature"] = out["signature"]
        row["ok"] = (row["outcome"] == expect and row.get("hashMatchesReference", True)
                     and row.get("inWindow", True))
        log.append(row)
        print({k: v for k, v in row.items() if k != "signature"})
        return row

    # The first signature is for nonce 1: it states that it skips window 0.
    b = [attempt_b(f"b-nonce1-fee{i}", 1, eb.CAP - i * 10**15, "included", prio=1 + i, extra=("--skip-windows", 1))
         for i in range(4)]
    leaves = {r["leaf"] for r in b}
    log.append(dict(label="b-fee-variants-one-leaf", leaves=sorted(leaves),
                    reused=[r["reused"] for r in b], ok=len(leaves) == 1 and [r["reused"] for r in b] == [False, True, True, True]
                    and len({r["signature"] for r in b}) == 1))
    print(log[-1])
    attempt_b("b-nonce1-fee-above-cap", 1, eb.CAP + 1, "signer-refused")
    attempt_b("b-nonce2", 2, eb.CAP, "included")
    rotation(work, log)
    rotation_b(work, log)
    out = ROOT / "results" / "rust-signer-e2e.json"
    out.write_text(json.dumps(log, indent=1) + "\n")
    print("wrote", out)
    ok = all(r["ok"] for r in log)
    print("all ok:", ok)
    sys.exit(0 if ok else 1)


def rotation(work, log):
    """Section 8: rotation of PqaaFrameAccountR with keys held by pqaa."""
    import eels_rotation as erot
    import eels_strategy_b as eb

    def keygen(name, *opts):
        d = (work / f"{name}-primary", work / f"{name}-witness")
        rc, info = pqaa("keygen", "--dir", d[0], "--witness", d[1], "--lms", "H5", "--ots", "W2", *opts)
        assert rc == 0, info
        return d, RustKey(info), info

    t0_dirs, t0, _ = keygen("rot-t0", "--frame-k", erot.K)
    r_dirs, rk, r_info = keygen("rot-recovery", "--recovery")
    # The rotation will be the account's nonce 2, so the new tree starts at nonce 3.
    t1_dirs, t1, _ = keygen("rot-t1", "--frame-k", erot.K, "--frame-n0", 3)
    account = er.Address(0x9A9A0000000000000000000000000000000000A2)

    def word0(k):
        return int.from_bytes(k.lms_type.to_bytes(4, "big") + k.ots_type.to_bytes(4, "big") + k.I + bytes(8), "big")

    st = {0: word0(t0), 1: int.from_bytes(t0.root, "big"), 2: 0, 3: word0(rk), 4: int.from_bytes(rk.root, "big"), 5: 0}

    def frames_op():
        return tx_json(t0, account, 0, 10**17)["frames"]

    def tx(key, nonce, frames, prio=1):
        return {"chainId": er.CHAIN_ID, "nonce": nonce, "sender": str(account), "frames": frames,
                "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": key.signature_length()}],
                "maxFee": hex(10**17), "maxPriorityFeePerGas": hex(prio), "blobVersionedHashes": []}

    def sign(dirs, j, *extra):
        """Signs j. Returns (rc, out, the digest to compare out's with): the canonical hash from
        `frame-hash` for an operational key, frame/recovery_digest.py's Drec for a recovery key."""
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(j, f)
        rc_h, h = pqaa("frame-hash", "--tx", f.name)
        rc, out = pqaa("frame-sign", "--dir", dirs[0], "--witness", dirs[1], "--tx", f.name, *extra)
        if "--retiring-key" in extra:
            retiring = bytes.fromhex(extra[extra.index("--retiring-key") + 1][2:])
            return rc, out, "0x" + rd.recovery_digest(j, retiring).hex()
        return rc, out, h.get("sigHash")

    def signed_digest(out):
        return out.get("recoveryDigest", out.get("sigHash"))

    def rec(floor, key):
        """frame-sign arguments of a recovery key retiring operational key `key`."""
        return ("--recovery-floor", floor, "--retiring-key", "0x" + word0(key).to_bytes(32, "big").hex())

    rc, rot_data = pqaa("frame-rotate-data", "--dir", t1_dirs[0], "--witness", t1_dirs[1])
    assert rc == 0 and rot_data["startNonce"] == 3, rot_data
    rot_frames = [
        {"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT, "stateGas": 0, "value": "0x0",
         "data": "0x" + erot.REC.hex()},
        {"mode": 2, "flags": 0, "target": None, "executionGas": erot.ROTATE_GAS, "stateGas": erot.ROTATE_STATE_GAS,
         "value": "0x0", "data": rot_data["data"]},
    ]
    assert bytes.fromhex(rot_data["data"][2:]) == erot.rotate_data(
        key_word=word0(t1), root_word=int.from_bytes(t1.root, "big")), "frame-rotate-data = the account's layout"

    steps = []
    signed = []
    for label, dirs, key, j, extra, want_leaf in [
        ("rot-op-t0-nonce1", t0_dirs, t0, tx(t0, 1, frames_op()), ("--skip-windows", 1), 4),
        ("rot-rotation-nonce2", r_dirs, rk, tx(rk, 2, rot_frames), rec(0, t0), 0),
        ("rot-op-t1-nonce3", t1_dirs, t1, tx(t1, 3, frames_op()), (), 0),
    ]:
        rc, out, h = sign(dirs, j, *extra)
        assert rc == 0, (label, out)
        t = eb.to_tx(j, bytes.fromhex(out["signature"][2:]), key)
        asked = "0x" + bytes(eb._last_signers[0].last_message).hex()
        signed.append(t)
        # Operational: pqaa's hash = the hash EELS asks for. Recovery: pqaa's Drec = the reference's
        # (the account verifies Drec, so inclusion checks it on chain).
        matches = h == signed_digest(out) and (h == asked or "--retiring-key" in extra)
        steps.append(dict(label=label, leaf=out["leaf"], hashMatchesEels=matches, leafOk=out["leaf"] == want_leaf))
    res, post, nonce = erot.run_block(signed, st, account_nonce=1, account=account)
    for row, r in zip(steps, res):
        row.update(outcome=r["outcome"], frames=r.get("frames"))
        row["ok"] = row["hashMatchesEels"] and row["leafOk"] and r["outcome"] == "included" and all(r["frames"])
        log.append(row)
        print(row)
    row = dict(label="rot-account-after", opKeyIsT1=post[0] == word0(t1), n0=post[2], recoveryFloor=post[5],
               retired=len(post["retired"]), accountNonce=nonce)
    row["ok"] = row["opKeyIsT1"] and (row["n0"], row["recoveryFloor"], row["retired"], nonce) == (3, 1, 1, 4)
    log.append(row)
    print(row)

    # Purposes, and what the recovery key refuses, before any leaf is used.
    def refused(label, dirs, j, extra, needle):
        rc, out, _ = sign(dirs, j, *extra)
        row = dict(label=label, outcome="signer-refused" if rc else "signed", error=out.get("error"))
        row["ok"] = rc != 0 and needle in (out.get("error") or "")
        log.append(row)
        print(row)

    floor0 = rec(0, t0)
    refused("rot-recovery-key-without-floor", r_dirs, tx(rk, 2, rot_frames), (), "recovery key")
    refused("rot-operational-key-with-floor", t0_dirs, tx(t0, 2, rot_frames), floor0, "operational")
    refused("rot-recovery-key-on-a-payment", r_dirs, tx(rk, 2, frames_op()), floor0, "not a rotation")
    refused("rot-recovery-key-frame-after-rotate", r_dirs, tx(rk, 2, rot_frames + frames_op()[1:]), floor0,
            "not a rotation")
    old = [dict(rot_frames[0], data="0x" + erot.RECOVERY_TAG.hex()), rot_frames[1]]
    refused("rot-recovery-key-old-32-byte-frame", r_dirs, tx(rk, 2, old), floor0, "RECOVERY_TAG || cap")
    over = dict(tx(rk, 2, rot_frames), maxFee=hex(erot.REC_CAP + 1))
    refused("rot-recovery-key-max-fee-over-cap", r_dirs, over, floor0, "above the cap")
    # G5 option 3: the same rotation at another fee or nonce (a re-bid, or the race of G5) is the
    # same Drec, so the store re-signs leaf 0: same leaf, same bytes, no leaf used.
    first = signed[1].signatures[0].signature
    variants = [sign(r_dirs, tx(rk, 2, rot_frames, prio=2), *floor0), sign(r_dirs, tx(rk, 7, rot_frames), *floor0),
                sign(r_dirs, tx(rk, 2, rot_frames), *floor0)]
    row = dict(label="rot-rotation-fee-and-nonce-variants-reuse-leaf-0",
               leaves=[v[1].get("leaf") for v in variants], reused=[v[1].get("reused") for v in variants],
               sameBytes=all(bytes.fromhex(v[1]["signature"][2:]) == bytes(first) for v in variants if v[0] == 0))
    row["ok"] = (all(v[0] == 0 for v in variants) and row["leaves"] == [0, 0, 0] and all(row["reused"])
                 and row["sameBytes"])
    log.append(row)
    print(row)
    rc, sync = pqaa("frame-sync", "--dir", r_dirs[0], "--witness", r_dirs[1], "--recovery-floor", 5,
                    "--skip-leaves", 4)  # leaves 1..4 were never used
    row = dict(label="rot-recovery-sync-floor-5", sync=sync, ok=rc == 0 and sync["next"] == 5 and sync["burnt"] == 4)
    log.append(row)
    print(row)
    assert r_info["frame"]["windowBy"] == "recoveryFloor"

    # The account drained by the operational key: a sponsored rotation T1 -> T2 at nonce 4.
    # The recovery store's next is 5 after the sync above, and the account's floor is 1.
    t2_dirs, t2, _ = keygen("rot-t2", "--frame-k", erot.K, "--frame-n0", 5)
    rc, rot2 = pqaa("frame-rotate-data", "--dir", t2_dirs[0], "--witness", t2_dirs[1])
    assert rc == 0, rot2
    sp_frames = [dict(rot_frames[0], flags=2, executionGas=erot.SPONSORED_VERIFY_GAS),
                 {"mode": 1, "flags": 1, "target": str(erot.SPONSOR), "executionGas": 10_000, "stateGas": 0,
                  "value": "0x0", "data": "0x"},
                 dict(rot_frames[1], data=rot2["data"])]
    rc, out, h = sign(r_dirs, tx(rk, 4, sp_frames), *rec(post[5], t1))
    assert rc == 0, out
    t = eb.to_tx(tx(rk, 4, sp_frames), bytes.fromhex(out["signature"][2:]), rk)
    asked = "0x" + bytes(eb._last_signers[0].last_message).hex()
    st2 = {k: v for k, v in post.items() if k != "retired"}
    for slot in post["retired"]:
        st2[slot] = 1
    res2, post2, nonce2 = erot.run_block([t], st2, account_nonce=nonce, account=account, balance=0)
    row = dict(label="rot-sponsored-rotation-drained-account", leaf=out["leaf"], outcome=res2[0]["outcome"],
               frames=res2[0].get("frames"), hashMatchesEels=h == signed_digest(out),
               opKeyIsT2=post2[0] == word0(t2), n0=post2[2], recoveryFloor=post2[5])
    row["ok"] = (row["hashMatchesEels"] and out["leaf"] == 5 and res2[0]["outcome"] == "included"
                 and res2[0]["frames"] == [1, 1, 1] and row["opKeyIsT2"] and (post2[2], post2[5], nonce2) == (5, 6, 5))
    log.append(row)
    print(row)

    # 9. EOA sponsor: T2 -> T3 at nonce 5 (recovery floor 6), then T3 at nonce 6. Balance 0.
    eoa = erot.EOA_SPONSOR
    eoa_entry = {"scheme": 1, "signer": str(eoa), "msg": "0x", "signatureLength": 65}
    eoa_frame = {"mode": 1, "flags": 1, "target": str(eoa), "executionGas": 10_000, "stateGas": 0,
                 "value": "0x0", "data": "0x"}

    def eoa_tx(key, nonce, frames):
        j = tx(key, nonce, frames)
        j["signatures"].append(eoa_entry)
        return j

    t3_dirs, t3, _ = keygen("rot-t3", "--frame-k", erot.K, "--frame-n0", 6)
    rc, rot3 = pqaa("frame-rotate-data", "--dir", t3_dirs[0], "--witness", t3_dirs[1])
    assert rc == 0, rot3
    j_rot = eoa_tx(rk, 5, [sp_frames[0], eoa_frame, dict(rot_frames[1], data=rot3["data"])])
    j_op = eoa_tx(t3, 6, [{"mode": 1, "flags": 2, "target": None, "executionGas": erot.SPONSORED_VERIFY_GAS,
                           "stateGas": 0, "value": "0x0", "data": "0x"}, eoa_frame])
    st3 = {k: v for k, v in post2.items() if k != "retired"}
    for slot in post2["retired"]:
        st3[slot] = 1
    signed3, rows3 = [], []
    for label, dirs, key, j, extra, want_leaf in [
        ("rot-eoa-sponsored-rotation", r_dirs, rk, j_rot, rec(post2[5], t2), 6),
        ("rot-eoa-sponsored-t3-nonce6", t3_dirs, t3, j_op, (), 0),
    ]:
        rc, out, h = sign(dirs, j, *extra)
        assert rc == 0, (label, out)
        t = eb.to_tx(j, bytes.fromhex(out["signature"][2:]), key, eoas=[eoa])
        asked = "0x" + bytes(eb._last_signers[0].last_message).hex()
        signed3.append(t)
        matches = h == signed_digest(out) and (h == asked or "--retiring-key" in extra)
        rows3.append(dict(label=label, leaf=out["leaf"], hashMatchesEels=matches, leafOk=out["leaf"] == want_leaf))
    res3, post3, nonce3 = erot.run_block(signed3, st3, account_nonce=nonce2, account=account, balance=0)
    for row, r, want in zip(rows3, res3, ([1, 1, 1], [1, 1])):
        row.update(outcome=r["outcome"], frames=r.get("frames"))
        row["ok"] = row["hashMatchesEels"] and row["leafOk"] and r["outcome"] == "included" and r["frames"] == want
        log.append(row)
        print(row)
    row = dict(label="rot-eoa-account-after", opKeyIsT3=post3[0] == word0(t3), n0=post3[2],
               recoveryFloor=post3[5], accountNonce=nonce3, retired=len(post3["retired"]))
    row["ok"] = row["opKeyIsT3"] and (post3[2], post3[5], nonce3, len(post3["retired"])) == (6, 7, 7, 3)
    log.append(row)
    print(row)


def rotation_b(work, log):
    """Section 10: PqaaFrameAccountRB with keys held by pqaa."""
    import eels_rotation as erot
    import eels_rotation_b as erotb
    import eels_strategy_b as eb
    import strategy_b as sb

    def keygen(name, *opts):
        d = (work / f"{name}-primary", work / f"{name}-witness")
        rc, info = pqaa("keygen", "--dir", d[0], "--witness", d[1], "--lms", "H5", "--ots", "W2", *opts)
        assert rc == 0, info
        return d, RustKey(info), info

    t0_dirs, t0, _ = keygen("rb-t0", "--frame-k", erot.K)
    r_dirs, rk, _ = keygen("rb-recovery", "--recovery")
    t1_dirs, t1, _ = keygen("rb-t1", "--frame-k", erot.K, "--frame-n0", 3)
    account = er.Address(0x9A9A0000000000000000000000000000000000A3)

    def word0(k):
        return int.from_bytes(k.lms_type.to_bytes(4, "big") + k.ots_type.to_bytes(4, "big") + k.I + bytes(8), "big")

    st = {0: word0(t0), 1: int.from_bytes(t0.root, "big"), 2: 0, 3: word0(rk), 4: int.from_bytes(rk.root, "big"), 5: 0}

    def sign(dirs, j, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(j, f)
        rc, out = pqaa("frame-sign", "--dir", dirs[0], "--witness", dirs[1], "--tx", f.name, *extra)
        return rc, out

    def op(key, nonce, **x):
        return erotb.op_json(key, nonce, account, er.CHAIN_ID, **x)

    rc, rot_data = pqaa("frame-rotate-data", "--dir", t1_dirs[0], "--witness", t1_dirs[1])
    assert rc == 0, rot_data
    rot = {**op(rk, 2), "frames": [
        {"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT, "stateGas": 0, "value": "0x0",
         "data": "0x" + erot.REC.hex()},
        {"mode": 2, "flags": 0, "target": None, "executionGas": erot.ROTATE_GAS, "stateGas": erot.ROTATE_STATE_GAS,
         "value": "0x0", "data": rot_data["data"]}]}
    retiring = word0(t0).to_bytes(32, "big")
    def op_eoa(key, nonce, **fee):
        j = op(key, nonce, sponsor=erotb.sp_json(erot.EOA_SPONSOR), **fee)
        j["signatures"].append(erotb.secp_entry(erot.EOA_SPONSOR))
        return j

    signed, rows = [], []
    for label, dirs, key, j, extra, want_leaf, digest in [
        ("rb-op-t0-nonce1-strategy-b", t0_dirs, t0, op(t0, 1), ("--strategy", "b", "--skip-windows", 1), 4, "d"),
        ("rb-rotation-nonce2", r_dirs, rk, rot, ("--recovery-floor", 0, "--retiring-key", "0x" + retiring.hex()), 0,
         "drec"),
        ("rb-op-t1-nonce3-strategy-b", t1_dirs, t1, op(t1, 3), ("--strategy", "b"), 0, "d"),
        ("rb-op-t1-nonce4-eoa-sponsored-d-v2", t1_dirs, t1, op_eoa(t1, 4), ("--strategy", "b"), 4, "d"),
    ]:
        rc, out = sign(dirs, j, *extra)
        assert rc == 0, (label, out)
        if label.startswith("rb-op-t1-nonce4"):
            bytes_nonce4 = out["signature"]
        t = eb.to_tx(j, bytes.fromhex(out["signature"][2:]), key, eoas=[erot.EOA_SPONSOR])
        asked = bytes(eb._last_signers[0].last_message)  # the canonical hash EELS computes
        want = sb.fee_agnostic_digest(j) if digest == "d" else rd.recovery_digest(j, retiring)
        signed.append(t)
        got = out["sigHash"] if digest == "d" else out["recoveryDigest"]
        rows.append(dict(label=label, leaf=out["leaf"], digest=digest,
                         digestMatches=got == "0x" + bytes(want).hex(), leafOk=out["leaf"] == want_leaf))
    res, post, nonce = erot.run_block(signed, st, account_nonce=1, account=account, code=erotb.CODE_RB)
    for row, r in zip(rows, res):
        row.update(outcome=r["outcome"], frames=r.get("frames"))
        row["ok"] = row["digestMatches"] and row["leafOk"] and r["outcome"] == "included" and all(r["frames"])
        log.append(row)
        print(row)
    row = dict(label="rb-account-after", opKeyIsT1=post[0] == word0(t1), n0=post[2], recoveryFloor=post[5],
               accountNonce=nonce)
    row["ok"] = row["opKeyIsT1"] and (post[2], post[5], nonce) == (3, 1, 5)
    log.append(row)
    print(row)

    # A fee variant of T0's nonce-1 transaction: the same D, so the same leaf and bytes.
    rc1, first = sign(t0_dirs, op(t0, 1), "--strategy", "b")
    rc2, variant = sign(t0_dirs, op(t0, 1, max_fee=eb.CAP // 2, prio=9), "--strategy", "b")
    row = dict(label="rb-fee-variant-reuses-leaf", leaf=variant.get("leaf"), reused=variant.get("reused"),
               sameBytes=first.get("signature") == variant.get("signature"))
    row["ok"] = rc1 == rc2 == 0 and variant["leaf"] == 4 and variant["reused"] and row["sameBytes"]
    log.append(row)
    print(row)
    rc, variant = sign(t1_dirs, op_eoa(t1, 4, max_fee=eb.CAP // 3, prio=5), "--strategy", "b")
    row = dict(label="rb-eoa-sponsored-fee-variant-reuses-leaf", leaf=variant.get("leaf"),
               reused=variant.get("reused"), sameBytes=variant.get("signature") == bytes_nonce4)
    row["ok"] = rc == 0 and variant["leaf"] == 4 and variant["reused"] and row["sameBytes"]
    log.append(row)
    print(row)
    rc, out = sign(t1_dirs, op(t1, 5, cap=erotb.TAG_INT, max_fee=eb.CAP), "--strategy", "b")
    row = dict(label="rb-cap-equal-to-recovery-tag-is-an-ordinary-cap", outcome="signer-refused" if rc else "signed",
               leaf=out.get("leaf"), error=out.get("error"))
    row["ok"] = rc == 0 and out["leaf"] == 8
    log.append(row)
    print(row)


if __name__ == "__main__":
    main()
