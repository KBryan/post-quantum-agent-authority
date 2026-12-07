"""Strategy B on EELS: PqaaFrameAccountB.yul, whose LMS signature covers the fee-agnostic digest D
(frame/strategy_b.py, frame/STRATEGY_B.md) and whose VERIFY frame data is a fee cap.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_strategy_b.py [--samples 8] [--negative-only]

Writes frame/results/eels-strategy-b-negative.csv (fee variants, field mutations, cross-strategy
and cross-account cases) and frame/results/eels-strategy-b.csv (VERIFY gas per parameter set,
for comparison with strategy A in eels-frames.csv).

Every transaction is built once as JSON (the format `pqaa frame-sign` reads). D is computed from
that JSON by strategy_b.py; the EELS Transaction is converted from the same JSON. A case is
"included" only if the account's on-chain D equals the reference D, so every inclusion is also
a differential check of the Yul encoder against strategy_b.py.
"""

import argparse
import copy
import csv
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import strategy_b as sb  # noqa: E402
from execution_testing import EOA, Address, Frame, FrameSignature, Hash, Transaction  # noqa: E402
from execution_testing.base_types.signer_types import FrameSignatureScheme  # noqa: E402

CODE_B = bytes.fromhex((ROOT / "out" / "PqaaFrameAccountB.hex").read_text().strip())
CAP = 10**17
VERIFY_GAS = er.VERIFY_GAS_LIMIT


def tx_json(key, nonce, max_fee=CAP, prio=1, cap=CAP, sender=None, chain_id=er.CHAIN_ID):
    return {
        "chainId": chain_id,
        "nonce": nonce,
        "sender": str(sender or er.sender_of(key)),
        "frames": [
            {"mode": 1, "flags": 3, "target": None, "executionGas": VERIFY_GAS, "stateGas": 0,
             "value": "0x0", "data": sb.cap_data(cap)},
            {"mode": 2, "flags": 0, "target": str(er.RECIPIENT), "executionGas": er.SENDER_GAS_LIMIT,
             "stateGas": 0, "value": "0x1", "data": "0x"},
        ],
        "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": key.signature_length()}],
        "maxFee": hex(max_fee),
        "maxPriorityFeePerGas": hex(prio),
        "blobVersionedHashes": [],
    }


_last_signers = []  # the signer objects of the last to_tx (tx.sign() replaces them by bytes)


def to_tx(j, sig: bytes, key, eoas=()) -> Transaction:
    """The EELS transaction for JSON `j`; every empty-msg ARBITRARY entry carries `sig`, an
    explicit-msg one its own `signature`. A
    secp256k1 (scheme 1) or P256 (scheme 2) entry is signed by the signer in `eoas` (EOA or
    P256Signer) whose address is its signer."""
    sigs = []
    _last_signers.clear()
    for s in j["signatures"]:
        if s["scheme"] in (1, 2):
            (eoa,) = [e for e in eoas if str(e).lower() == s["signer"].lower()]
            assert int(eoa.signature_scheme) == s["scheme"], (eoa, s)
            assert s["msg"] == "0x" and s["signatureLength"] == eoa.signature_length
            sigs.append(eoa)
            continue
        assert s["signer"] == "0x" and s["scheme"] == 0
        if s["msg"] != "0x":  # an explicit-msg ARBITRARY entry carries its own bytes
            sigs.append(FrameSignature(scheme=FrameSignatureScheme.ARBITRARY, msg=bytes.fromhex(s["msg"][2:]),
                                       signature=bytes.fromhex(s["signature"][2:])))
            continue
        signer = er.LmsSigner(key, 0, fixed=sig, extra=s["signatureLength"] - key.signature_length())
        _last_signers.append(signer)
        sigs.append(FrameSignature(scheme=FrameSignatureScheme.ARBITRARY, signer=signer))
    tx = Transaction(
        chain_id=j["chainId"],
        sender=EOA(Address(j["sender"]), key=None),
        nonce=j["nonce"],
        frames=[
            Frame(mode=f["mode"], flags=f["flags"], target=Address(f["target"]) if f["target"] else None,
                  gas_limit=f["executionGas"], state_gas_limit=f["stateGas"], value=int(f["value"], 0),
                  data=bytes.fromhex(f["data"][2:]))
            for f in j["frames"]
        ],
        signatures=sigs,
        max_fee=int(j["maxFee"], 0),
        max_priority_fee_per_gas=int(j["maxPriorityFeePerGas"], 0),
        blob_versioned_hashes=[Hash(h) for h in j["blobVersionedHashes"]] or None,
    )
    tx.sign()
    return tx


def sign_d(key, q, j) -> bytes:
    d = sb.fee_agnostic_digest(j)
    sig = key.sign(q, d, key.randomiser(q))
    assert key.verify(sig, d)
    return sig


def outcome(res):
    if res.rejected_transactions:
        return "rejected", str(res.rejected_transactions[0].error)
    return "included", ""


def negative_cases(sender=None, chain_id=er.CHAIN_ID, other=er.OTHER_SENDER) -> list:
    """The strategy-B cases, H5/W2 at account nonce 2 (admissible leaves [8, 12)), for
    transactions from `sender` (default er.sender_of(key)) on `chain_id`. Each is a dict: name,
    expect, j (the transaction JSON), sig, code, sender (the account it runs at), account_nonce.
    frame/nethermind_run.py submits the same cases to Nethermind, each from its own account."""
    key = er.make_key(5, 2)
    nonce = 2  # admissible leaves [8, 12)
    s = sender or er.sender_of(key)
    base = tx_json(key, nonce, sender=s, chain_id=chain_id)
    sig8 = sign_d(key, 8, base)
    cases = []

    def case(name, expect, j, sig, code=CODE_B, sender=None, account_nonce=nonce):
        cases.append(dict(name=name, expect=expect, j=j, sig=sig, code=code, sender=sender or s,
                          account_nonce=account_nonce))

    def mut(f):
        j = copy.deepcopy(base)
        f(j)
        return j

    def dcase(name, j, sender=None):
        """A field of D changed after signing: the old signature must be rejected, and (control) a
        signature over the changed transaction's own D must be included, so that the rejection
        is due to D alone and not to the change making the transaction invalid."""
        case(name, "rejected", j, sig8, sender=sender)
        case(name + "__control_resigned", "included", j, sign_d(key, 9, j), sender=sender)

    # Fee variants: the SAME signature bytes (one leaf) for every fee with max_fee <= cap.
    case("b_base_max_fee_eq_cap", "included", base, sig8)
    case("b_same_sig_max_fee_half_cap", "included", mut(lambda j: j.update(maxFee=hex(CAP // 2))), sig8)
    case("b_same_sig_priority_fee_changed", "included", mut(lambda j: j.update(maxPriorityFeePerGas="0x7")), sig8)
    case("b_upper_boundary_q11", "included", base, sign_d(key, 11, base))
    # The cap.
    case("b_max_fee_above_cap", "rejected", mut(lambda j: j.update(maxFee=hex(CAP + 1))), sig8)
    dcase("b_cap_raised_after_signing",
          mut(lambda j: (j["frames"][0].update(data=sb.cap_data(CAP * 2)), j.update(maxFee=hex(CAP * 2)))))
    case("b_cap_data_31_bytes", "rejected", mut(lambda j: j["frames"][0].update(data="0x" + "00" * 31)),
         sign_d(key, 9, mut(lambda j: j["frames"][0].update(data="0x" + "00" * 31))))
    # Every field of D, changed after signing.
    # (mode and flags are in D too, but no other value of them keeps this transaction valid; the
    # vectors in rust/tests/frame_strategy_b.rs cover them.)
    dcase("b_sender_frame_value", mut(lambda j: j["frames"][1].update(value="0x2")))
    dcase("b_sender_frame_target", mut(lambda j: j["frames"][1].update(target="0x9a9a0000000000000000000000000000000000ee")))
    dcase("b_sender_frame_execution_gas", mut(lambda j: j["frames"][1].update(executionGas=er.SENDER_GAS_LIMIT - 1)))
    dcase("b_sender_frame_state_gas", mut(lambda j: j["frames"][1].update(stateGas=1)))
    dcase("b_sender_frame_data", mut(lambda j: j["frames"][1].update(data="0x00")))
    dcase("b_verify_frame_execution_gas", mut(lambda j: j["frames"][0].update(executionGas=VERIFY_GAS - 1)))
    dcase("b_frame_appended", mut(lambda j: j["frames"].append(copy.deepcopy(j["frames"][1]))))
    dcase("b_frame_removed", mut(lambda j: j["frames"].pop()))
    # An explicit-msg ARBITRARY entry: since the S1 fix the account refuses an appended empty-msg one
    # outright, which would no longer isolate D's commitment to the entry list.
    dcase("b_signature_entry_appended", mut(lambda j: j["signatures"].append(
        {"scheme": 0, "signer": "0x", "msg": "0x" + "11" * 32, "signature": "0x" + "cc" * 64})))
    # Leaf range, as in strategy A.
    case("b_q_below_range_q7", "rejected", base, sign_d(key, 7, base))
    case("b_q_above_range_q12", "rejected", base, sign_d(key, 12, base))
    # Domain separation and replay.
    to_tx(base, sig8, key)  # only to learn the canonical hash the protocol asks to be signed
    canonical_hash = _last_signers[0].last_message
    assert canonical_hash != sb.fee_agnostic_digest(base)
    a_sig = key.sign(8, canonical_hash, key.randomiser(8))
    case("a_signature_on_b_account", "rejected", base, a_sig)
    case("b_signature_on_a_account", "rejected", base, sig8, code=er.ACCOUNT_CODE)
    case("a_signature_on_a_account_control", "included", base, a_sig, code=er.ACCOUNT_CODE)
    dcase("b_cross_account_same_key", mut(lambda j: j.update(sender=str(other))), sender=other)
    return cases


def negative() -> list:
    key = er.make_key(5, 2)
    rows = []
    for c in negative_cases():
        res = er.run(to_tx(c["j"], c["sig"], key), key, c["account_nonce"], code=c["code"], sender=c["sender"])
        got, err = outcome(res)
        verify_gas = int(res.receipts[0].frame_receipts[0].gas_used) if got == "included" else ""
        rows.append(dict(case=c["name"], outcome=got, expected=c["expect"], ok=got == c["expect"],
                         verify_gas=verify_gas, error=err))
        print({k: v for k, v in rows[-1].items() if k != "error"}, err[:60])
    return rows


def positive(samples: int) -> list:
    rows = []
    for lms_type, ots_type in er.CONFIGS:
        key = er.make_key(lms_type, ots_type)
        for s in range(samples):
            nonce = 1 + s
            q = er.K * nonce + (s % er.K)
            if q >= (1 << key.h):
                break
            j = tx_json(key, nonce)
            d = sb.fee_agnostic_digest(j)
            c = key.randomiser(q)
            sig = key.sign(q, d, c)
            res = er.run(to_tx(j, sig, key), key, nonce, code=CODE_B)
            got, err = outcome(res)
            row = dict(h=key.h, w=key.w, nonce=nonce, q=q, sig_bytes=key.signature_length(),
                       chain_hashes=key.chain_hashes(q, d, c), status=got, error=err)
            if got == "included":
                r = res.receipts[0]
                row.update(verify_gas=int(r.frame_receipts[0].gas_used), tx_gas=int(r.cumulative_gas_used))
            rows.append(row)
            print({k: row.get(k) for k in ("h", "w", "q", "chain_hashes", "status", "verify_gas", "tx_gas")})
    return rows


def scaling() -> list:
    """How the cost of computing D grows: VERIFY gas minus 267 gas per chain hash (the fitted
    per-hash cost), for 2..8 frames and for 0..8 KiB of data in one SENDER frame. H5/W2."""
    key = er.make_key(5, 2)
    rows = []
    shapes = [(f"frames={n}", n, 0) for n in (2, 3, 4, 6, 8)] + [(f"data={b}", 2, b) for b in (32, 1024, 8192)]
    for label, nframes, data_len in shapes:
        j = tx_json(key, 1)
        j["frames"][1]["data"] = "0x" + "ab" * data_len
        for _ in range(nframes - 2):
            extra = copy.deepcopy(j["frames"][1])
            extra.update(value="0x0", data="0x")
            j["frames"].append(extra)
        d = sb.fee_agnostic_digest(j)
        q = er.K
        c = key.randomiser(q)
        res = er.run(to_tx(j, key.sign(q, d, c), key), key, 1, code=CODE_B)
        got, err = outcome(res)
        hashes = key.chain_hashes(q, d, c)
        row = dict(shape=label, frames=nframes, data_bytes=data_len, chain_hashes=hashes, status=got, error=err)
        if got == "included":
            vg = int(res.receipts[0].frame_receipts[0].gas_used)
            row.update(verify_gas=vg, verify_gas_minus_hashes=vg - 267 * hashes)
        rows.append(row)
        print({k: row.get(k) for k in ("shape", "status", "verify_gas", "verify_gas_minus_hashes")}, err[:60])
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", type=int, default=8)
    ap.add_argument("--results", default=str(ROOT / "results"))
    ap.add_argument("--negative-only", action="store_true")
    args = ap.parse_args()
    results = pathlib.Path(args.results)
    results.mkdir(parents=True, exist_ok=True)
    neg = negative()
    er.write_csv(results / "eels-strategy-b-negative.csv", neg)
    if not args.negative_only:
        er.write_csv(results / "eels-strategy-b.csv", positive(args.samples))
        er.write_csv(results / "eels-strategy-b-scaling.csv", scaling())
    bad = [r["case"] for r in neg if not r["ok"]]
    if bad:
        sys.exit(f"unexpected outcome: {bad}")


if __name__ == "__main__":
    main()
