"""Phase 9, Workstream B: LMS claim designs A and D without a TXPARAM signature hash (EIPs #12958).

EIP-8141 master d2bd6d42 includes EIPs #12931 (variable-length claims, 40-byte signature hash),
#12954 (SHAKE256/320) and #12958 (TXPARAM 0x08/0x10 removed; HASCLAIM resolves a zero msg of 32 or 40
bytes in its memory slice to the signature hash). No published EELS build implements #12958: PR
#4209 @ 23830a199 implements #12931 and #12954 and still has TXPARAM 0x08/0x10 and a literal zero
msg in HASCLAIM. This harness runs on #4209 with the PQAA patch frame/eels-patches/
eels-4209-eips12958.patch, which makes exactly those two changes, and also on unpatched #4209 as a
control. It detects which one it runs on.

    <eels-4209 with the patch>/.venv/bin/python frame/eels_claim_z.py --results DIR [--quick]
    <eels-4209 unpatched>/.venv/bin/python frame/eels_claim_z.py --results DIR --controls-only

With all four patches of frame/eels-patches/ it runs the rules of master c1f411a6 (results/eels-claim-z-c1f411a6/).

Accounts: yul/PqaaClaimAccountZ.yul (zero msg, the port) and yul/PqaaClaimAccount.yul (TXPARAM,
the 17e50434 account), with the unchanged verifiers yul/LmsClaimVerifier{A,D}.yul. Measurement and
the DH6 cases reuse eels_claim_key.py with the account swapped. Writes into DIR:
    claim-z-profile.json          which EELS ran, and whether TXPARAM 0x08 exists in it
    claim-z-controls.csv          each account's control on this EELS (the patch is active or not)
    claim-key-negative.csv        the 17 DH6 cases of eels_claim_key.py, on account Z
    claim-z-negative-extra.csv    malformed claims, wrong verifiers, missing claims, proof lengths
    claim-key-frames.csv          the 720-row measurement of eels_claim_key.py, on account Z
"""

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_claim_key as base  # noqa: E402
from eels_claim_key import (  # noqa: E402
    CHAIN_ID, RECIPIENT, SENDER_LIMIT, VERIFIER, VERIFY_LIMIT, Account, Address, Bytes, Frame, Transaction,
    claim_key, make_key, proof_of,
)

import ethereum.forks.bogota.transactions.frame_transaction as eels_tx  # noqa: E402
import ethereum.forks.bogota.vm.instructions.frame as eels_frame  # noqa: E402

CODE_Z = bytes.fromhex((base.OUT / "PqaaClaimAccountZ.hex").read_text().strip())
CODE_ORIG = bytes.fromhex((base.OUT / "PqaaClaimAccount.hex").read_text().strip())
ACCEPT_ALL = Address(0x9B9B0000000000000000000000000000000000FF)  # code: STOP; holds every claim
ACCEPT_ALL_CODE = b"\x00"


def profile() -> dict:
    has_sighash = hasattr(eels_frame.TransactionParameter, "SIG_HASH")
    if hasattr(eels_tx, "ELIDED_FLAG"):
        return {"eels_source": eels_frame.__file__, "txparam_sig_hash_present": has_sighash,
                "profile": "4209 + the four patches of frame/eels-patches/ (c1f411a6 claim, hash and floor rules)"}
    return {"eels_source": eels_frame.__file__, "txparam_sig_hash_present": has_sighash,
            "profile": "4209 (17e50434 + #12954)" if has_sighash else "4209 + PQAA #12958 patch (d2bd6d42 claim rules)"}


def build(design, m, key, q, window, nonce, sender, *, signer=None, target=None, header=None, proof_fn=None,
          no_proof_frame=False, extra_proof=None, limit=200_000):
    """One transaction with full control over the proof frame. `proof_fn(sig) -> bytes` replaces the
    signature (any length); the signature hash is taken over the final proof length."""
    sk = signer or key
    ck = claim_key(design, sk, window)
    target = target or VERIFIER[design]

    def proof_bytes(qq, msg):
        sig = sk.sign(qq, msg, sk.randomiser(qq))
        return proof_of(design, sk, proof_fn(sig) if proof_fn else sig)

    plen = len(proof_of(design, sk, proof_fn(bytes(sk.signature_length())) if proof_fn else bytes(sk.signature_length())))
    frames = [] if no_proof_frame else [Frame.proof(key=ck, msg_length=m, proof=bytes(plen), target=target, gas_limit=limit)]
    if extra_proof is not None:
        frames.append(Frame.proof(key=ck, msg_length=m, proof=bytes(plen), target=VERIFIER[design], gas_limit=limit))
    frames += [Frame.verify(gas_limit=VERIFY_LIMIT), Frame.sender(target=RECIPIENT, value=1, gas_limit=SENDER_LIMIT)]
    tx = Transaction(chain_id=CHAIN_ID, sender=sender, nonce=nonce, frames=frames, max_fee=10**17,
                     max_priority_fee_per_gas=1)
    msg = bytes(tx.signature_hash_40)[:m]
    hdr = header or bytes([len(ck), m])
    if not no_proof_frame:
        tx.frames[0].data = Bytes(hdr + ck + bytes(m) + proof_bytes(q, msg))
    if extra_proof is not None:
        tx.frames[1].data = Bytes(bytes([len(ck), m]) + ck + bytes(m) + proof_bytes(extra_proof, msg))
    tx.sign()
    return tx


def run(txs_and_accounts):
    pre = {VERIFIER["A"]: Account(code=base.VERIFIER_CODE["A"]), VERIFIER["D"]: Account(code=base.VERIFIER_CODE["D"]),
           ACCEPT_ALL: Account(code=ACCEPT_ALL_CODE), RECIPIENT: Account(balance=1)}
    for _, sender, acct in txs_and_accounts:
        pre[sender] = acct
    tool = base.ExecutionSpecsTransitionTool()
    data = base.TransitionTool.TransitionToolData(
        alloc=base.Alloc(pre), txs=[t for t, _, _ in txs_and_accounts],
        env=base.Environment(number=1, block_hashes={0: base.Hash(b"\x11" * 32)}).set_fork_requirements(base.Bogota),
        fork=base.Bogota, chain_id=CHAIN_ID, reward=0, blob_schedule=base.Bogota.blob_schedule(), state_test=False,
    )
    out = base.T8N(data, cache=tool.fork_cache, tracers=base.GroupTracer(), exception_mapper=tool.exception_mapper).run()
    return {int(r.index): str(r.error) for r in out.result.rejected_transactions}


def with_code(code, design, m, key, nonce):
    base.ACCOUNT_CODE = code
    try:
        return base.account(design, m, "storage", key, nonce)
    finally:
        base.ACCOUNT_CODE = CODE_Z


def controls(prof):
    """Each account's control on this EELS: what is included tells which claim rule is active."""
    key = make_key(5, 2)
    patched = not prof["txparam_sig_hash_present"]
    rows, batch = [], []
    for i, (acct, code) in enumerate((("Z", CODE_Z), ("orig", CODE_ORIG))):
        for j, d in enumerate("AD"):
            for k_, m in enumerate((32, 40)):
                sender = Address(0x9E9E000000000000000000000000000000000000 + (i << 8) + (j << 4) + k_)
                tx = build(d, m, key, 8, 2, 2, sender)
                expect = "included" if (acct == "Z") == patched else "rejected"
                batch.append((tx, sender, with_code(code, d, m, key, 2)))
                rows.append(dict(account=acct, design=d, m=m, expect=expect))
    rejected = run(batch)
    for i, r in enumerate(rows):
        r["got"] = "rejected" if i in rejected else "included"
        r["ok"] = r["got"] == r["expect"]
        r["error"] = rejected.get(i, "")
    return rows


def negatives_extra():
    """Workstream B cases beyond DH6, on account Z. Expectations are written before running."""
    key = make_key(5, 2)
    other = make_key(5, 3)
    spec = []
    for d in "AD":
        spec += [
            (d, "control", {}, "included"),
            (d, "accept_all_verifier", dict(target=ACCEPT_ALL), "rejected"),       # claim holds, wrong verifier
            (d, "other_design_verifier", dict(target=VERIFIER["D" if d == "A" else "A"]), "rejected"),
            (d, "missing_claim", dict(no_proof_frame=True), "rejected"),
            (d, "zero_key", dict(header=None, zero_key=True), "rejected"),        # static: key cannot be zero
            (d, "k_below_32", dict(header=bytes([31, 32])), "rejected"),          # static: k out of range
            (d, "m_above_64", dict(header=None, m_hdr=65), "rejected"),           # static: m out of range
            (d, "truncated_proof", dict(proof_fn=lambda s: s[:-1]), "rejected"),
            (d, "padded_proof_1_zero_byte", dict(proof_fn=lambda s: s + b"\x00"), "rejected"),
            (d, "empty_signature", dict(proof_fn=lambda s: b""), "rejected"),
            (d, "valid_signature_other_key_stored_verifier", dict(signer=other), "rejected"),
            (d, "two_proof_frames_same_claim_leaves_8_9", dict(extra_proof=9), "included"),
        ]
    rows, batch = [], []
    for i, (d, name, kw, expect) in enumerate(spec):
        kw = dict(kw)
        sender = Address(0x9F9F000000000000000000000000000000000000 + i)
        zero_key = kw.pop("zero_key", False)
        m_hdr = kw.pop("m_hdr", None)
        row = dict(design=d, case=name, expect=expect)
        try:
            if zero_key or m_hdr:
                tx = build(d, 32, key, 8, 2, 2, sender, **kw)
                data = bytearray(bytes(tx.frames[0].data))
                k = data[0]
                if zero_key:
                    data[2:2 + k] = bytes(k)
                if m_hdr:
                    data[1] = m_hdr
                tx.frames[0].data = Bytes(bytes(data))
                tx.sign()
            else:
                tx = build(d, 32, key, 8, 2, 2, sender, **kw)
        except Exception as e:  # refused while building: the encoder enforces the static rule
            row.update(got="rejected", ok=expect == "rejected", error=f"build: {type(e).__name__}: {e}")
            rows.append(row)
            continue
        batch.append((tx, sender, with_code(CODE_Z, d, 32, key, 2)))
        row["_i"] = len(batch) - 1
        rows.append(row)
    rejected = run(batch)
    for r in rows:
        if "_i" in r:
            i = r.pop("_i")
            r["got"] = "rejected" if i in rejected else "included"
            r["ok"] = r["got"] == r["expect"]
            r["error"] = rejected.get(i, "")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=pathlib.Path)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--controls-only", action="store_true", help="only the profile and controls (unpatched EELS)")
    args = ap.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    prof = profile()
    (args.results / "claim-z-profile.json").write_text(json.dumps(prof, indent=2) + "\n")
    print(prof)
    ctl = controls(prof)
    base.write(args.results / "claim-z-controls.csv", ctl)
    for r in ctl:
        print(f"control {r['account']} {r['design']} m{r['m']}: expect {r['expect']}, got {r['got']} {r['error']}")
    assert all(r["ok"] for r in ctl), "a control did not behave as expected"
    if args.controls_only:
        return
    assert not prof["txparam_sig_hash_present"], "run the measurement on the #12958-patched EELS"
    extra = negatives_extra()
    base.write(args.results / "claim-z-negative-extra.csv", extra)
    for r in extra:
        print(f"extra {r['design']} {r['case']}: expect {r['expect']}, got {r['got']} {r['error']}")
    base.ACCOUNT_CODE = CODE_Z
    sys.argv = [sys.argv[0], "--results", str(args.results)] + (["--quick"] if args.quick else [])
    base.main()  # DH6 cases and the measurement, on account Z
    bad = [r for r in extra if not r["ok"]]
    if bad:
        print(f"\n{len(bad)} extra case(s) differ from the expectation written before the run:")
        for r in bad:
            print(f"  {r['design']} {r['case']}: expected {r['expect']}, got {r['got']}")


if __name__ == "__main__":
    main()
