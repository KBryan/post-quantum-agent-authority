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
"""

import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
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

    def __init__(self, key, dirs, nonce, tx_json, strategy="a"):
        self.key, self.dirs, self.nonce, self.tx_json = key, dirs, nonce, tx_json
        self.strategy = strategy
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
                       "--strategy", self.strategy)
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
    # 6. sync with account nonce 5: windows 0..4 are dead
    rc, sync = pqaa("frame-sync", "--dir", dirs[0], "--witness", dirs[1], "--account-nonce", 5)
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

    def attempt_b(label, nonce, max_fee, expect, prio=1):
        j = eb.tx_json(bkey, nonce, max_fee=max_fee, prio=prio, sender=bsender)
        signer = RustSigner(bkey, bdirs, nonce, j, strategy="b")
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

    b = [attempt_b(f"b-nonce1-fee{i}", 1, eb.CAP - i * 10**15, "included", prio=1 + i) for i in range(4)]
    leaves = {r["leaf"] for r in b}
    log.append(dict(label="b-fee-variants-one-leaf", leaves=sorted(leaves),
                    reused=[r["reused"] for r in b], ok=len(leaves) == 1 and [r["reused"] for r in b] == [False, True, True, True]
                    and len({r["signature"] for r in b}) == 1))
    print(log[-1])
    attempt_b("b-nonce1-fee-above-cap", 1, eb.CAP + 1, "signer-refused")
    attempt_b("b-nonce2", 2, eb.CAP, "included")
    out = ROOT / "results" / "rust-signer-e2e.json"
    out.write_text(json.dumps(log, indent=1) + "\n")
    print("wrote", out)
    ok = all(r["ok"] for r in log)
    print("all ok:", ok)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
