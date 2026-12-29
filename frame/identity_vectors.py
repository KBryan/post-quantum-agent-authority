"""Phase 9, Workstream C, part 1: check frame/txid.py against the upstream transaction-hash vectors.

The vectors are pinned copies, with their sources, in frame/upstream/ (CC0, from ethereum/EIPs):
    eip-8141-d2bd6d42-transaction-hash-vectors.json   master d2bd6d42           -> profile RLP-M
    eip-8141-pr12974-8fa14ad8-transaction-hash-vectors.json  PR #12974 head     -> profile RLP-74
    eip-8141-pr12845-63e36f07-transaction-hash-vectors.json  PR #12845 head     -> profile SSZ-45
    eip-8141-pr12845-0bbcebe8-transaction-hash-vectors.json  PR #12845, 2026-12-19 -> profile SSZ-45R
    eip-8141-c1f411a6-transaction-hash-vectors.json   master c1f411a6, 2026-12-19  -> profile RLP-M2
    eip-8141-pr12845-c3fefb29-transaction-hash-vectors.json  PR #12845, 2026-12-20 -> profile SSZ-45T
    eip-8250-pr12845-c3fefb29-transaction-hash-vectors.json  PR #12845, 2026-12-20 -> profile SSZ-45T-8250
    eip-8141-pr12845-1d62dd5e-transaction-hash-vectors.json  PR #12845, 2026-12-21 -> profile SSZ-45U
    eip-8250-pr12845-1d62dd5e-transaction-hash-vectors.json  PR #12845, 2026-12-21 -> profile SSZ-45U-8250
    eip-8141-pr12845-1d62dd5e-mixed-signatures.json          PR #12845, 2026-12-21 -> profile SSZ-45U-mixed
    eip-8141-pr12845-30041216-transaction-hash-vectors.json  PR #12845, 2026-12-28 -> profile SSZ-45U-30041216
SSZ-45R: RLP on the wire, the SSZ tree only for hashing, and a transaction hash over the payload root alone.
SSZ-45T: as SSZ-45R, but the transaction hash is sigHash (SHAKE256/320 [:32]) and peers' payload hash is txRoot[:32].
SSZ-45T-8250: the EIP-8250 vectors of the same head, under the same rules.
SSZ-45U*: #12845 @ 1d62dd5e, hashed as SSZ-45T (both vector files are byte-identical to c3fefb29's; the fee roots are
uint128, which gives the same root below 2**128), plus its one mixed-signatures vector (secp256k1 and leanSPHINCS).
SSZ-45U-30041216: the same rules; the file is 1d62dd5e's plus one vector, two-blob-hashes.
RLP-M2: an elided proof frame carries ELIDED_FLAG, and the transaction hash is the 32-byte signature hash.
All run with --profile; the default is the three profiles of Phase 9.

For RLP-M and RLP-74 each raw transaction is decoded and every hash recomputed. For SSZ-45 the
scenarios of #12845's vectors.py are rebuilt here (no remerkleable: no release has the SHAKE256/320
hasher) and the raw serialization is compared too. Each comparison is one row of the output.

    python3 frame/identity_vectors.py --results DIR [--profile P ...]     # needs hashlib keccak-256 (OpenSSL >= 3.2)
    python3 frame/identity_vectors.py --controls     # RLP-M2 with one rule broken at a time; each must be caught

Writes DIR/upstream-crosscheck.csv and exits non-zero if any comparison fails.
"""

import argparse
import csv
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import txid  # noqa: E402
from txid import PROOF, SENDER, VERIFY, RlpTx, SszTx  # noqa: E402

UP = ROOT / "upstream"
FILES = {
    "RLP-M": "eip-8141-d2bd6d42-transaction-hash-vectors.json",
    "RLP-74": "eip-8141-pr12974-8fa14ad8-transaction-hash-vectors.json",
    "SSZ-45": "eip-8141-pr12845-63e36f07-transaction-hash-vectors.json",
    "SSZ-45R": "eip-8141-pr12845-0bbcebe8-transaction-hash-vectors.json",
    "RLP-M2": "eip-8141-c1f411a6-transaction-hash-vectors.json",
    "SSZ-45T": "eip-8141-pr12845-c3fefb29-transaction-hash-vectors.json",
    "SSZ-45T-8250": "eip-8250-pr12845-c3fefb29-transaction-hash-vectors.json",
    "SSZ-45U": "eip-8141-pr12845-1d62dd5e-transaction-hash-vectors.json",
    "SSZ-45U-8250": "eip-8250-pr12845-1d62dd5e-transaction-hash-vectors.json",
    "SSZ-45U-mixed": "eip-8141-pr12845-1d62dd5e-mixed-signatures.json",
    "SSZ-45U-30041216": "eip-8141-pr12845-30041216-transaction-hash-vectors.json",
}
PHASE9 = ["RLP-M", "RLP-74", "SSZ-45"]


def hx(b: bytes) -> str:
    return "0x" + bytes(b).hex()


# The scenarios of #12845 assets/eip-8141/vectors.py @ 63e36f07, rebuilt for SszTx.
SENDER_ADDRESS = bytes.fromhex("11" * 20)
VERIFIER_ADDRESS = bytes.fromhex("22" * 20)
RECIPIENT_ADDRESS = bytes.fromhex("33" * 20)
BLOB = bytes.fromhex("010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014")


def word(v: int) -> bytes:
    return v.to_bytes(32, "big")


EMPTY_PROOF = (word(1), bytes(32), b"")
SIGHASH_PROOF = (word(1), bytes(32), bytes.fromhex("0001"))
EXPLICIT_PROOF = (word(2), word(3), bytes.fromhex("0002"))
KEY_32 = bytes(range(0x01, 0x21))
MIXED = dict(proofs=[SIGHASH_PROOF, EXPLICIT_PROOF], blobs=[BLOB])
SCENARIOS = {
    "no-proofs": dict(proofs=[]),
    "empty-proof": dict(proofs=[EMPTY_PROOF]),
    "mixed": MIXED,
    "replace-sighash-proof": {**MIXED, "proofs": [(word(1), bytes(32), bytes.fromhex("0002")), EXPLICIT_PROOF]},
    "replace-explicit-proof": {**MIXED, "proofs": [SIGHASH_PROOF, (word(2), word(3), bytes.fromhex("0001"))]},
    "variable-sighash": dict(proofs=[(bytes(32) + b"\x01" * 8, bytes(32), b"")]),
    "variable-32-40": dict(proofs=[(KEY_32, bytes(range(0x21, 0x49)), bytes.fromhex("00fe"))]),
    "variable-40-32": dict(proofs=[(bytes(range(0x01, 0x29)), bytes(range(0x29, 0x49)), bytes.fromhex("00fe"))]),
    "wide-40": dict(proofs=[(KEY_32, bytes(40), b"")]),
    "literal-40": dict(proofs=[(KEY_32, bytes(39) + b"\x01", b"")]),
    "literal-41": dict(proofs=[(KEY_32, bytes(41), b"")]),
}


def ssz_scenario(proofs, blobs=()) -> SszTx:
    frames = [(PROOF, 0, VERIFIER_ADDRESS, (8_000, 0), 0,
               bytes([len(k), len(m)]) + k + m + len(p).to_bytes(4, "big")) for k, m, p in proofs]
    frames += [(VERIFY, 0x3, bytes(20), (80_000, 0), 0, bytes.fromhex("12345678")),
               (SENDER, 0, RECIPIENT_ADDRESS, (30_000, 0), 0, bytes.fromhex("0080ff"))]
    return SszTx(1, [], 7, SENDER_ADDRESS, frames, (10**18, 10**9), list(blobs), [p for _, _, p in proofs])


def check_rlp(profile: str, vectors, rows):
    for v in vectors:
        tx = RlpTx.decode(bytes.fromhex(v["rawTransaction"][2:]))
        assert tx.encode() == bytes.fromhex(v["rawTransaction"][2:]), "RLP re-encoding differs"
        s40 = txid.rlp_sig_hash_40(tx)
        got = {"sigHash": hx(s40[:32]), "wideSigHash": hx(s40), "signingPreimage": hx(tx.signing_preimage()),
               "resolvedClaims": [hx(txid.resolve_claim(f[5], s40)) for f in tx.frames if f[0] == PROOF]}
        if profile == "RLP-M":
            got["witnessHash"] = hx(txid.rlp_witness_hash(tx))
            got["txHash"] = hx(txid.rlp_m_tx_hash(tx))
            got["proofDigests"] = [hx(txid.keccak(p)) for p in tx.proofs()]
        else:
            got["txHash"] = hx(s40[:32])
            got["fullHash"] = hx(txid.rlp_74_full_hash(tx))
        for field, want in v.items():
            if field in ("name", "rawTransaction"):
                continue
            if field == "partial":
                rows += check_rlp_partial(profile, v, tx)
                continue
            rows.append(row(profile, v["name"], field, want, got.get(field, "NOT COMPUTED")))


def check_rlp_partial(profile, v, tx):
    p = v["partial"]
    out = []
    if "signingPreimage" in p:
        out.append(row(profile, v["name"], "partial.signingPreimage", p["signingPreimage"], hx(tx.signing_preimage())))
    if "proofInputs" in p:  # RLP-M: rebuild the tx hash with the first proof known only by its digest
        digests = [bytes.fromhex(x["digest"][2:]) if "digest" in x else txid.keccak(bytes.fromhex(x["proof"][2:]))
                   for x in p["proofInputs"]]
        s32 = bytes.fromhex(v["sigHash"][2:])
        rebuilt = txid.keccak(bytes([txid.FRAME_TX_TYPE]) + txid.rlp([s32, txid.keccak(b"".join(digests))]))
        out.append(row(profile, v["name"], "partial.txHash", v["txHash"], hx(rebuilt)))
    for k in p:
        if k not in ("signingPreimage", "proofInputs"):
            out.append(row(profile, v["name"], f"partial.{k}", "present", "NOT CHECKED"))
    return out


def check_ssz(vectors, rows):
    for v in vectors:
        tx = ssz_scenario(**SCENARIOS[v["name"]])
        s40 = txid.ssz_sig_hash_40(tx)
        got = {
            "rawTransaction": hx(bytes([txid.FRAME_TX_TYPE]) + tx.encode()),
            "payloadRoot": hx(tx.payload_root()), "sigHash": hx(s40[:32]), "wideSigHash": hx(s40),
            "proofRoots": [hx(r) for r in tx.proof_roots()], "proofsRoot": hx(tx.proofs_root()),
            "txRoot": hx(tx.tx_root()), "txHash": hx(txid.ssz_45_tx_hash(tx)),
        }
        for field, want in v.items():
            if field == "name":
                continue
            if field == "partial":
                p = want
                rows.append(row("SSZ-45", v["name"], "partial.signingPreimage", p["signingPreimage"],
                                hx(txid.ssz_signing_preimage(tx))))
                roots = [bytes.fromhex(x["root"][2:]) if "root" in x
                         else txid.progressive_bytes_root(bytes.fromhex(x["proof"][2:])) for x in p["proofInputs"]]
                rows.append(row("SSZ-45", v["name"], "partial.txHash", v["txHash"],
                                hx(txid.ssz_45_tx_hash(tx, tx.proofs_root(roots)))))
                continue
            rows.append(row("SSZ-45", v["name"], field, want, got.get(field, "NOT COMPUTED")))


num, ssz_from_rlp = txid.num, txid.ssz_of_rlp


def payload_tx_hash(payload_root: bytes) -> bytes:
    return txid.keccak(bytes([txid.FRAME_TX_TYPE]) + payload_root)


def check_ssz_rlp(vectors, rows, profile="SSZ-45R"):
    """SSZ-45R (0bbcebe8), or with profile SSZ-45T* the hashes of c3fefb29: txHash = sigHash, payloadHash = txRoot[:32]."""
    t = profile.startswith(("SSZ-45T", "SSZ-45U"))

    def tx_hash(payload_root, s40):
        return s40[:32] if t else payload_tx_hash(payload_root)

    for v in vectors:
        raw = bytes.fromhex(v["rawTransaction"][2:])
        rtx = RlpTx.decode(raw)
        tx = ssz_from_rlp(rtx)
        s40 = txid.ssz_sig_hash_40(tx)
        got = {
            "rawTransaction": hx(rtx.encode()), "payloadRoot": hx(tx.payload_root()), "sigHash": hx(s40[:32]),
            "wideSigHash": hx(s40), "proofRoots": [hx(r) for r in tx.proof_roots()], "proofsRoot": hx(tx.proofs_root()),
            "txRoot": hx(tx.tx_root()), "txHash": hx(tx_hash(tx.payload_root(), s40)),
            "signingPreimage": hx(txid.ssz_signing_preimage(tx)), "payloadHash": hx(tx.tx_root()[:32]),
            "resolvedClaims": [hx(txid.resolve_claim(f[5], s40)) for f in rtx.frames if num(f[0]) == PROOF],
        }
        for field, want in v.items():
            if field == "partial":  # rebuild every hash from the preimage, a stripped proof's root and the other proof
                pre = bytes.fromhex(want["signingPreimage"][2:])
                roots = [bytes.fromhex(x["root"][2:]) if "root" in x
                         else txid.progressive_bytes_root(bytes.fromhex(x["proof"][2:])) for x in want["proofInputs"]]
                proofs_root = tx.proofs_root(roots)
                for f, w, g in (("signingPreimage", want["signingPreimage"], txid.ssz_signing_preimage(tx)),
                                ("payloadRoot", v["payloadRoot"], pre[1:41]), ("wideSigHash", v["wideSigHash"], txid.shake320(pre)),
                                ("proofsRoot", v["proofsRoot"], proofs_root), ("txRoot", v["txRoot"], txid.h(pre[1:41], proofs_root)),
                                ("txHash", v["txHash"], tx_hash(pre[1:41], txid.shake320(pre)))):
                    rows.append(row(profile, v["name"], f"partial.{f}", w, hx(g)))
            elif field != "name":
                rows.append(row(profile, v["name"], field, want, got.get(field, "NOT COMPUTED")))


def check_rlp_m2(vectors, rows):
    decoded = {v["name"]: RlpTx.decode(bytes.fromhex(v["rawTransaction"][2:])) for v in vectors}
    for v in vectors:
        tx = decoded[v["name"]]
        s40 = txid.rlp_m2_sig_hash_40(tx)
        proofs = [f for f in tx.frames if f[0] == PROOF]
        got = {
            "rawTransaction": hx(tx.encode()), "signingPreimage": hx(txid.rlp_m2_signing_preimage(tx)),
            "sigHash": hx(s40[:32]), "wideSigHash": hx(s40), "txHash": hx(txid.rlp_m2_tx_hash(tx)),
            "payloadHash": hx(txid.rlp_m2_payload_hash(tx)),
            "proofs": [{"elidedData": hx(txid.rlp_m2_elide(f)[5])} for f in proofs],
            "resolvedClaims": [hx(txid.resolve_claim(f[5], s40)) for f in proofs],
            # Only the rule these vectors exercise: a transaction that sets ELIDED_FLAG is invalid.
            "validTransaction": not any(f[1] & txid.ELIDED_FLAG for f in proofs),
        }
        for field, want in v.items():
            if field == "completeForm":  # the stripped form hashes as the complete transaction it names
                rows.append(row("RLP-M2", v["name"], field, hx(txid.rlp_m2_signing_preimage(decoded[want])),
                                got["signingPreimage"]))
            elif field not in ("name", "note"):
                rows.append(row("RLP-M2", v["name"], field, want, got.get(field, "NOT COMPUTED")))


def m2_controls() -> bool:
    """Break one RLP-M2 rule at a time in txid and count the mismatches. True if every break is caught."""
    vectors = json.loads((UP / FILES["RLP-M2"]).read_text())
    real = txid.rlp_m2_elide

    def no_flag(f):
        return f if real(f) is f else [f[0], f[1], *real(f)[2:]]

    def elide_again(f):
        return real([f[0], f[1] & ~txid.ELIDED_FLAG, *f[2:]]) if f[0] == PROOF else f

    breaks = [
        ("none (baseline)", {}),
        ("no ELIDED_FLAG in the preimage", {"rlp_m2_elide": no_flag}),
        ("an elided frame is elided again", {"rlp_m2_elide": elide_again}),
        ("transaction hash of d2bd6d42", {"rlp_m2_tx_hash": txid.rlp_m_tx_hash}),
        ("payload hash without proofs", {"rlp_m2_payload_hash": lambda tx: txid.keccak(txid.rlp_m2_signing_preimage(tx))}),
    ]
    caught = []
    for name, patch in breaks:
        saved = {k: getattr(txid, k) for k in patch}
        for k, f in patch.items():
            setattr(txid, k, f)
        rows = []
        try:
            check_rlp_m2(vectors, rows)
        finally:
            for k, f in saved.items():
                setattr(txid, k, f)
        bad = sum(not r["ok"] for r in rows)
        caught.append(bool(bad) == bool(patch))
        print(f"control: {name}: {bad}/{len(rows)} mismatches")
    return all(caught)


def row(profile, name, field, want, got):
    return dict(profile=profile, vector=name, field=field, ok=want == got,
                upstream=json.dumps(want) if isinstance(want, list) else want,
                computed=json.dumps(got) if isinstance(got, list) else got)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=pathlib.Path)
    ap.add_argument("--controls", action="store_true", help="break each RLP-M2 rule in turn; writes nothing")
    ap.add_argument("--profile", nargs="+", choices=list(FILES), default=PHASE9)
    args = ap.parse_args()
    if args.controls:
        sys.exit(not m2_controls())
    if args.results is None:
        ap.error("--results is required")
    args.results.mkdir(parents=True, exist_ok=True)
    rows = []
    for profile in args.profile:
        vectors = json.loads((UP / FILES[profile]).read_text())
        vectors = vectors if isinstance(vectors, list) else [vectors]  # the mixed-signatures file holds one vector
        if profile == "SSZ-45":
            check_ssz(vectors, rows)
        elif profile.startswith(("SSZ-45R", "SSZ-45T", "SSZ-45U")):
            check_ssz_rlp(vectors, rows, profile)
        elif profile == "RLP-M2":
            check_rlp_m2(vectors, rows)
        else:
            check_rlp(profile, vectors, rows)
    with open(args.results / "upstream-crosscheck.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for p in args.profile:
        sel = [r for r in rows if r["profile"] == p]
        print(f"{p}: {sum(r['ok'] for r in sel)}/{len(sel)} fields agree")
    bad = [r for r in rows if not r["ok"]]
    for r in bad[:20]:
        print("MISMATCH", r["profile"], r["vector"], r["field"], str(r["upstream"])[:60], str(r["computed"])[:60])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
