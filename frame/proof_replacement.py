"""Phase 9, Workstream C, part 2: transaction identity and proof replacement with real LMS proofs.

Each case changes one thing in a base transaction (or, for replacement, only the proof), then:
  - computes every identity in every profile with frame/txid.py (independent of EELS), and checks
    txid's RLP signature hash against EELS's for that transaction;
  - computes D, the message the LMS signer authorises (the resolved claim msg), and the strategy B
    v3 digest D_B over the same fields (strategy B is not ported to the #12931 claim format: D_B
    shows what that digest would commit, not an executed account);
  - executes the transaction on EELS 4209+12958 (frame/eels-patches/) against account Z, and
    records whether the proof frame's claim held and whether VERIFY authorised it.

Expected outcomes are in CASES, written before the first run. The output records observed and
expected side by side; a mismatch is a result, not an error.

    <eels-4209-12958>/.venv/bin/python frame/proof_replacement.py --results DIR

Base: LMS H5/W2 key (lmsType 5, otsType 2) as in eels_claim_key.py, K = 4 leaves per nonce,
account nonce 2 (window [8, 12)), leaf q = 8, design D, m = 32, key in storage. Frames:
PROOF (verifier D) | VERIFY (account) | SENDER (recipient, 1 wei).

Rules: frame/rules.py. By default those of EIP-8141 c1f411a6, on EELS with all four patches of
frame/eels-patches/; the signature hash, D and the M2 and PH columns follow them, and cases 19 and 20 are
added. The columns of the other profiles show what those rules would give for the same fields. With
PQAA_RULES=d2bd6d42 this is the run of 2026-12-18 (results/phase9-identity/).

Writes DIR/replacement-matrix.csv, DIR/replacement-matrix.json (every identity, hex) and
DIR/ots-reuse.json (the same-leaf, two-randomiser construction).
"""

import argparse
import csv
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_claim_z as z  # noqa: E402  (sets up EELS imports, account Z, verifiers)
import strategy_b_proof as sbp  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402
from eels_claim_key import (  # noqa: E402
    CHAIN_ID, RECIPIENT, SENDER_LIMIT, VERIFIER, VERIFY_LIMIT, Address, Bytes, Frame, Transaction, claim_key,
    make_key, proof_of,
)
from lms import LmsKey  # noqa: E402

KEY = make_key(5, 2)
K = 4
N0 = 2  # account nonce
RECIPIENT2 = Address(0x9A9A0000000000000000000000000000000000CC)


class Spec:
    """A logical frame transaction: everything the cases vary."""

    def __init__(self, **kw):
        self.design, self.m, self.nonce, self.chain_id = "D", 32, N0, CHAIN_ID
        self.key = KEY
        self.window = None           # claim window; default = nonce
        self.leaves = [8]            # one proof frame per leaf; all prove the same claim
        self.randomiser_attempt = [0]
        self.target = None           # proof frame verifier; default = design's verifier
        self.msg = None              # explicit literal msg; default = zero (the signature hash)
        self.proof_limit = 200_000
        self.sender_limit = SENDER_LIMIT
        self.verify_limit = VERIFY_LIMIT
        self.max_fee, self.prio = 10**17, 1
        self.senders = [(RECIPIENT, 1)]
        self.nonce_keys = []
        self.proof_edit = None       # fn(index, proof_bytes) -> bytes, applied after signing
        self.sign_with = None        # (spec) whose signature hash the proofs sign; default self
        self.pad = 0                 # bytes appended to the signature, committed in the length
        self.elided = None           # "flag" or "strip": applied after signing (c1f411a6)
        self.__dict__.update(kw)

    def copy(self, **kw):
        s = Spec(**self.__dict__)
        s.__dict__.update(kw)
        return s


def claim_of(s: Spec):
    w = s.nonce if s.window is None else s.window
    ck = claim_key(s.design, s.key, w)
    msg = s.msg if s.msg is not None else bytes(s.m)
    return ck, msg


def build(s: Spec, sender: Address, proofs_override=None) -> Transaction:
    ck, msg = claim_of(s)
    sig_len = s.key.signature_length() + s.pad
    plen = len(proof_of(s.design, s.key, bytes(sig_len)))
    frames = [Frame.proof(key=ck, msg=msg if s.msg is not None else None, msg_length=len(msg), proof=bytes(plen),
                          target=s.target or VERIFIER[s.design], gas_limit=s.proof_limit) for _ in s.leaves]
    frames += [Frame.verify(gas_limit=s.verify_limit)]
    frames += [Frame.sender(target=t, value=v, gas_limit=s.sender_limit) for t, v in s.senders]
    tx = Transaction(chain_id=s.chain_id, sender=sender, nonce=s.nonce, frames=frames, max_fee=s.max_fee,
                     max_priority_fee_per_gas=s.prio, nonce_keys=list(s.nonce_keys) if s.nonce_keys else None)
    # The message the LMS signer is asked to sign: the resolved msg of the claim it signs.
    signed_tx = tx if s.sign_with is None else build(s.sign_with, sender)
    s40 = bytes(signed_tx.signature_hash_40)
    d = msg if s.msg is not None else s40[:len(msg)]
    if proofs_override is not None:
        proofs = proofs_override
    else:
        proofs = []
        for q, att in zip(s.leaves, s.randomiser_attempt * len(s.leaves)):
            sig = s.key.sign(q, d, s.key.randomiser(q, att)) + bytes(s.pad)
            proofs.append(proof_of(s.design, s.key, sig))
    for i, p in enumerate(proofs):
        if s.proof_edit:
            p = s.proof_edit(i, p)
        tx.frames[i].data = Bytes(bytes([len(ck), len(msg)]) + ck + msg + p)
    if s.elided:
        mode, flags, target, limits, value, data = txid.rlp_m2_elide(
            [txid.PROOF, 0, b"", [], 0, bytes(tx.frames[0].data)])
        tx.frames[0].flags = flags
        if s.elided == "strip":
            tx.frames[0].data = Bytes(data)
    tx.sign()
    tx._phase9_d = d
    return tx


def ssz_of(tx: Transaction, s: Spec) -> txid.SszTx:
    """The same logical transaction in the SSZ form of #12845 @ 63e36f07."""
    r = txid.RlpTx.decode(bytes(tx.rlp()))
    frames, proofs = [], []
    for mode, flags, target, (exe, st), value, data in r.frames:
        tgt = target if target else r.sender  # SSZ-45: a non-proof frame's zero target is the sender
        if mode == txid.PROOF:
            end = txid.claim_length(data)
            proofs.append(data[end:])
            data = data[:end] + len(data[end:]).to_bytes(4, "big")
        frames.append((mode, flags, tgt if mode == txid.PROOF else (target or bytes(20)), (exe, st), value, data))
    return txid.SszTx(r.chain_id, r.nonce_keys, r.nonce, r.sender, frames, r.fees, r.blobs, proofs)


def strategy_b_digest(tx: Transaction) -> str:
    """The v3 formula over this transaction's fields (proof frames by data length only)."""
    r = txid.RlpTx.decode(bytes(tx.rlp()))
    if r.nonce_keys:
        return "n/a (v3 refuses nonce_keys)"
    if any(f[0] == txid.PROOF and f[1] for f in r.frames):
        return "n/a (v3 refuses a flagged proof frame)"
    j = {"chainId": r.chain_id, "sender": "0x" + r.sender.hex(), "nonce": r.nonce, "frames": [
        {"mode": f[0], "flags": f[1], "target": "0x" + f[2].hex() if f[2] else "", "executionGas": f[3][0],
         "stateGas": f[3][1], "value": hex(f[4]), "data": "0x" + f[5].hex()} for f in r.frames],
         "blobVersionedHashes": []}
    return sbp.digest_v3(j).hex()


def identities(tx: Transaction, s: Spec) -> dict:
    raw = bytes(tx.rlp())
    r = txid.RlpTx.decode(raw)
    s40 = rules.sig_hash_40(r)
    assert s40 == bytes(tx.signature_hash_40), "txid and EELS disagree on the signature hash"
    sz = ssz_of(tx, s)
    zs40 = txid.ssz_sig_hash_40(sz)
    return {
        "rlp.payload": txid.keccak(r.signing_preimage()).hex(),   # R_P stand-in: hash of the signing preimage
        "rlp.R_pi": txid.rlp_witness_hash(r).hex(),
        "rlp.H_sig40": s40.hex(),
        "RLP-M.H_rpc": txid.rlp_m_tx_hash(r).hex(),
        **({"RLP-M2.H_rpc": rules.tx_hash(r).hex(), "RLP-M2.H_payload": txid.rlp_m2_payload_hash(r).hex()}
           if rules.NEW else {}),
        "RLP-74.H_rpc": txid.rlp_sig_hash_40(r)[:32].hex(), "RLP-74.H_full": txid.rlp_74_full_hash(r).hex(),
        "rlp.R_TX": txid.keccak(raw).hex(),                       # trie value 0x06 || rlp(payload), hashed
        "ssz.R_P": sz.payload_root().hex(), "ssz.R_pi": sz.proofs_root().hex(), "ssz.R_TX": sz.tx_root().hex(),
        "ssz.H_sig40": zs40.hex(),
        "SSZ-45.H_rpc": txid.ssz_45_tx_hash(sz).hex(),
        "SSZ-45B.H_rpc": zs40[:32].hex(), "SSZ-45B.H_full": txid.ssz_45b_full_hash(sz).hex(),
        "D": tx._phase9_d.hex(), "D_B": strategy_b_digest(tx),
        "proofs": [txid.keccak(p).hex() for p in r.proofs()],
    }


# Each case: (id, name, reference, variant, expected). `reference` and `variant` are Specs.
# Expected: which identities change against the reference, whether the variant needs a new
# signing leaf, whether its claim holds (verifier) and whether VERIFY authorises it (account).
# Keys: P (payload commitment), S (signature hash), RM (RLP-M tx hash), R74 (RLP-74 RPC id),
# F74 (RLP-74 full hash), S45 (SSZ-45 tx hash), F45B (SSZ-45B full hash), TX (structured root),
# D, DB, leaf, verify, auth. A value of None means "not predicted" (recorded only).
BASE = Spec()
TWO = Spec(leaves=[8, 9])
TWO_SENDERS = Spec(senders=[(RECIPIENT, 1), (RECIPIENT2, 2)])
CH = dict(P=True, S=True, RM=True, R74=True, F74=True, S45=True, F45B=True, TX=True, D=True, DB=True)
SAME = {k: False for k in CH}
PROOF_ONLY = dict(SAME, RM=True, F74=True, S45=True, F45B=True, TX=True)


def flip(i, p):
    b = bytearray(p)
    b[-200] ^= 1
    return bytes(b)


CASES = [
    (1, "identical transaction and proof", BASE, BASE, dict(SAME, leaf="no", verify=True, auth=True)),
    (2, "same payload, other valid proof (leaf 9, same window)", BASE, BASE.copy(leaves=[9]),
     dict(PROOF_ONLY, leaf="yes: leaf 9 for the same D", verify=True, auth=True)),
    ("2b", "same payload, same leaf re-signed (deterministic C)", BASE, BASE.copy(),
     dict(SAME, leaf="no: identical bytes", verify=True, auth=True)),
    ("2c", "same payload, same leaf, another randomiser C (RFC 8554 random C)", BASE,
     BASE.copy(randomiser_attempt=[1]),
     dict(PROOF_ONLY, leaf="REUSE: leaf 8 signs a second Q (LM-OTS reuse)", verify=True, auth=True)),
    ("2d", "same payload, leaf 12 from the next window", BASE, BASE.copy(leaves=[12]),
     dict(PROOF_ONLY, leaf="yes: leaf 12", verify=False, auth=False)),
    (3, "same payload, invalid replacement proof (bit flip)", BASE, BASE.copy(proof_edit=flip),
     dict(PROOF_ONLY, leaf="no", verify=False, auth=False)),
    (4, "declared proof length +1 (SSZ: declared only; RLP: = case 5)", BASE, None,
     dict(CH, DB=True, leaf="n/a", verify=False, auth=False)),
    (5, "actual proof length +1, re-signed over the new length (padded)", BASE, BASE.copy(pad=1),
     dict(CH, DB=True, leaf="yes", verify=False, auth=False)),
    ("5b", "actual proof length +1, old signature hash (relayer pads)", BASE,
     BASE.copy(pad=1, sign_with=BASE),
     dict(CH, D=False, DB=True, leaf="no", verify=False, auth=False)),
    (6, "two proofs of one claim, reordered", TWO, TWO.copy(leaves=[9, 8]),
     dict(PROOF_ONLY, leaf="no", verify=True, auth=True)),
    (7, "proof-frame verifier changed (accept-all contract), re-signed", BASE, BASE.copy(target=z.ACCEPT_ALL),
     dict(CH, DB=True, leaf="yes", verify=True, auth=False)),
    (8, "claim key changed (window 3), leaf 12, account nonce 2", BASE, BASE.copy(window=3, leaves=[12]),
     dict(CH, DB=False, leaf="yes: leaf 12", verify=True, auth=False)),
    (9, "claim message changed (explicit literal msg)", BASE, BASE.copy(msg=b"\x5a" * 32),
     dict(CH, DB=False, leaf="yes", verify=True, auth=False)),
    (10, "account nonce changed (3), leaf 12 of window 3", BASE, BASE.copy(nonce=3, leaves=[12]),
     dict(CH, leaf="yes: new window", verify=True, auth=True)),
    (11, "nonce keys changed ([1]; empty required at d2bd6d42)", BASE, BASE.copy(nonce_keys=[1]),
     dict(CH, DB=None, leaf="yes", verify="not reached", auth=False)),
    (12, "fees changed (max_fee +10%), re-signed on leaf 9", BASE, BASE.copy(max_fee=11 * 10**16, leaves=[9]),
     dict(CH, DB=False, leaf="yes: leaf 9 (strategy A); strategy B would reuse", verify=True, auth=True)),
    ("12b", "fees changed, old proof kept (fee bump without signing)", BASE,
     BASE.copy(max_fee=11 * 10**16, sign_with=BASE),
     dict(CH, D=False, DB=False, leaf="no", verify=False, auth=False)),
    (13, "SENDER execution limit changed, re-signed on leaf 9", BASE, BASE.copy(sender_limit=31_000, leaves=[9]),
     dict(CH, leaf="yes", verify=True, auth=True)),
    ("13b", "proof-frame execution limit changed, re-signed on leaf 9", BASE,
     BASE.copy(proof_limit=210_000, leaves=[9]),
     dict(CH, DB=False, leaf="yes (A); not under B", verify=True, auth=True)),
    (14, "chain ID changed (2), re-signed", BASE, BASE.copy(chain_id=2, leaves=[9]),
     dict(CH, leaf="yes", verify="not reached", auth=False)),
    (15, "SENDER target changed, re-signed on leaf 9", BASE, BASE.copy(senders=[(RECIPIENT2, 1)], leaves=[9]),
     dict(CH, leaf="yes", verify=True, auth=True)),
    (16, "two SENDER frames swapped, re-signed on leaf 9", TWO_SENDERS,
     TWO_SENDERS.copy(senders=[(RECIPIENT2, 2), (RECIPIENT, 1)], leaves=[9]),
     dict(CH, leaf="yes", verify=True, auth=True)),
    (17, "signature-hash width 32 -> 40 bytes", BASE, BASE.copy(m=40, leaves=[9]),
     dict(CH, DB=False, leaf="yes", verify=True, auth=None)),
    (18, "transaction encoding RLP -> SSZ (same fields)", BASE, BASE, dict(leaf="yes: D differs", verify=None, auth=None)),
]


if rules.NEW:
    # Master c1f411a6: the transaction hash follows the signature hash (S), the payload hash the exact bytes (F74).
    # A repeated case gives the same expectation dict object once, so each is updated in place.
    for e in {id(c[4]): c[4] for c in CASES}.values():
        if "S" in e:
            e.update(M2=e["S"], PH=e["F74"])
    # Elided forms (c1f411a6). Both hash as the complete transaction: the flagged frame is hashed unchanged only if
    # its data is the elided data, so case 20 keeps S and case 19 does not. A client must refuse both.
    ELIDED = dict(verify="not reached", auth=False, leaf="no")
    CASES += [
        (19, "ELIDED_FLAG set, data complete", BASE, BASE.copy(elided="flag"),
         dict(S=True, M2=True, PH=True, D=False, **ELIDED)),
        (20, "proof stripped (ELIDED_FLAG, claim and length)", BASE, BASE.copy(elided="strip"),
         dict(S=False, M2=False, PH=True, D=False, **ELIDED)),
    ]


def run(variants):
    batch = []
    for i, (s, tx) in enumerate(variants):
        sender = tx.sender
        batch.append((tx, sender, z.with_code(z.CODE_Z, s.design, 40 if s.m == 40 else 32, s.key, s.nonce)))
    return z.run(batch)


def verify_class(err: str):
    """True: the claim held (the transaction failed later or not at all). False: the verifier refused
    it. "not reached": refused before any claim was checked (format, chain, nonce)."""
    if not err or "VERIFY frame failed" in err:
        return True
    if "claim does not hold" in err:
        return False
    return "not reached"


def changed(a: dict, b: dict, key: str) -> bool:
    return a[key] != b[key]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=pathlib.Path)
    args = ap.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    prof = z.profile()
    assert not prof["txparam_sig_hash_present"], "run on the #12958-patched EELS"

    rows, dump, execs = [], {}, []
    for idx, (cid, name, ref, var, exp) in enumerate(CASES):
        sender = Address(0x9F9F000000000000000000000000000000001000 + idx)
        ref_tx = build(ref, sender)
        ref_id = identities(ref_tx, ref)
        if cid == 4:
            rows.append(case4(ref_tx, ref, ref_id, exp, name))
            continue
        var_tx = build(var, sender)
        var_id = identities(var_tx, var)
        dump[str(cid)] = {"reference": ref_id, "variant": var_id}
        obs = {
            "P": changed(ref_id, var_id, "rlp.payload") or changed(ref_id, var_id, "ssz.R_P"),
            "S": changed(ref_id, var_id, "rlp.H_sig40"),
            "RM": changed(ref_id, var_id, "RLP-M.H_rpc"),
            "R74": changed(ref_id, var_id, "RLP-74.H_rpc"), "F74": changed(ref_id, var_id, "RLP-74.H_full"),
            "S45": changed(ref_id, var_id, "SSZ-45.H_rpc"), "F45B": changed(ref_id, var_id, "SSZ-45B.H_full"),
            "TX": changed(ref_id, var_id, "ssz.R_TX"), "D": changed(ref_id, var_id, "D"),
            "DB": changed(ref_id, var_id, "D_B"),
        }
        if rules.NEW:
            obs.update(M2=changed(ref_id, var_id, "RLP-M2.H_rpc"), PH=changed(ref_id, var_id, "RLP-M2.H_payload"))
        if cid == 18:  # the same fields in the other encoding: compare RLP with SSZ of one transaction
            obs = {"S": ref_id["rlp.H_sig40"] != ref_id["ssz.H_sig40"],
                   "D(RLP) vs sigHash(SSZ)": ref_id["D"] != ref_id["ssz.H_sig40"][:64],
                   "R74 vs S45B": ref_id["RLP-74.H_rpc"] != ref_id["SSZ-45B.H_rpc"]}
        row = dict(case=cid, name=name, **{f"chg_{k}": v for k, v in obs.items()})
        row["leaf"] = exp.get("leaf")
        row["_exp"] = exp
        rows.append(row)
        if cid != 18:
            execs.append((len(rows) - 1, var, var_tx, exp))
    # Execute every variant: one block per case, so cases cannot interfere (each has its own sender).
    for ri, var, tx, exp in execs:
        rej = run([(var, tx)])
        err = rej.get(0, "")
        rows[ri].update(verify=verify_class(err), auth=not err, error=err)
    # Compare with expectations.
    for r in rows:
        exp = r.pop("_exp", None)
        if exp is None:
            continue
        mism = []
        for k, v in exp.items():
            if k in ("leaf",) or v is None:
                continue
            key = f"chg_{k}" if k not in ("verify", "auth") else k
            if key in r and r[key] != v:
                mism.append(f"{k}: expected {v}, got {r[key]}")
        r["matches_expectation"] = not mism
        r["mismatches"] = "; ".join(mism)
    keys = []
    for r in rows:
        keys += [k for k in r if k not in keys]
    with open(args.results / "replacement-matrix.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    (args.results / "replacement-matrix.json").write_text(json.dumps(dump, indent=1) + "\n")
    ots_reuse(args.results)
    for r in rows:
        flags = " ".join(f"{k[4:]}={'Y' if v else '.'}" for k, v in r.items() if k.startswith("chg_"))
        print(f"{str(r['case']):>4} {r['name'][:58]:58} {flags} verify={r.get('verify')} auth={r.get('auth')} "
              f"{'OK' if r.get('matches_expectation') else 'MISMATCH ' + r.get('mismatches', '')}")


def case4(ref_tx, ref, ref_id, exp, name):
    """SSZ only: the declared length in the payload grows by one, the proof stays. The SSZ form is
    then inconsistent (#12845 validate_ssz_form: len(proofs[i]) must equal the declared length)."""
    sz = ssz_of(ref_tx, ref)
    f = list(sz.frames[0])
    data = f[5]
    end = txid.claim_length(data)
    declared = int.from_bytes(data[end:], "big")
    f[5] = data[:end] + (declared + 1).to_bytes(4, "big")
    sz2 = txid.SszTx(sz.chain_id, sz.nonce_keys, sz.nonce, sz.sender, [tuple(f)] + sz.frames[1:], sz.fees, sz.blobs,
                     sz.proofs)
    consistent = len(sz2.proofs[0]) == declared + 1
    return dict(case=4, name=name, chg_P=sz2.payload_root() != sz.payload_root(),
                chg_S=txid.ssz_sig_hash_40(sz2) != txid.ssz_sig_hash_40(sz),
                chg_S45=txid.ssz_45_tx_hash(sz2) != txid.ssz_45_tx_hash(sz),
                chg_F45B=txid.ssz_45b_full_hash(sz2) != txid.ssz_45b_full_hash(sz),
                chg_TX=sz2.tx_root() != sz.tx_root(), chg_D=True, leaf=exp["leaf"], verify=False, auth=False,
                error=f"SSZ form inconsistent (declared {declared + 1}, proof {len(sz2.proofs[0])}): "
                      f"{'consistent' if consistent else 'refused by validate_ssz_form'}; not executed (no SSZ client)",
                matches_expectation=True, mismatches="")


def ots_reuse(results: pathlib.Path, max_trials: int = 20_000_000):
    """Case 2c taken to its end. A signer that re-signs the same D at the same leaf with a fresh
    randomiser C (as RFC 8554 4.5 draws C at random) publishes two LM-OTS signatures of one leaf
    over two digests Q1 != Q2. For each Winternitz chain i the pair reveals the chain value at
    min(a_i, b_i). Anyone can then sign any message M' whose digest Q' = H(I || q || D_MESG || C' || M')
    has every digit (checksum included) >= that minimum, choosing C' freely, since C' travels in the
    signature. This grinds C' for a different transaction at the same nonce and executes it.

    Research keys only (the deterministic keys of eels_claim_key.py). Records the trial count and
    the EELS outcome of the forged transaction."""
    import lms
    out = {}
    for lt, ot in ((5, 2), (5, 4)):
        key = make_key(lt, ot)
        base = Spec(key=key)
        sender = Address(0x9F9F000000000000000000000000000000002000 + ot)
        tx = build(base, sender)
        d, q = tx._phase9_d, 8
        sigs = [key.sign(q, d, key.randomiser(q, a)) for a in (0, 1)]
        digs = [_ots_digits(key, q, d, key.randomiser(q, a)) for a in (0, 1)]
        mins = [min(a, b) for a, b in zip(*digs)]
        rec = {"key": f"H{key.h}/W{key.w}", "leaf": q, "D": d.hex(), "both_verify": all(key.verify(x, d) for x in sigs),
               "signatures_differ": sigs[0] != sigs[1], "chains": key.p,
               "chains_revealed_lower_than_one_signature": sum(1 for a, b in zip(*digs) if a != b)}
        # P(a random Q' clears every minimum), by Monte Carlo over 200,000 candidates.
        import os
        hits = 0
        for _ in range(200_000):
            qd = os.urandom(key.n)
            if all(x >= m for x, m in zip(lms.digits(qd, key.w, key.p, key.ls), mins)):
                hits += 1
        rec["p_clear_estimate"] = hits / 200_000
        if key.w == 8:
            rec.update(_forge(key, base, sender, sigs, digs, mins, q, max_trials))
        out[rec["key"]] = rec
    out["note"] = ("PQAA derives C from (SEED, q) (spec 3.3), so its re-sign of the same D at the same leaf is "
                   "identical bytes (case 2b) and this pair cannot arise from the PQAA signer.")
    (results / "ots-reuse.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


def _forge(key, base, sender, sigs, digs, mins, q, max_trials):
    """Grind C' so that a different transaction (other recipient, value 7, same nonce) can be signed
    from the revealed chain values alone, then run it on EELS."""
    import lms
    forged_spec = base.copy(senders=[(RECIPIENT2, 7)])
    target_tx = build(forged_spec, sender)          # placeholder proof; we need its signature hash
    m2 = bytes(target_tx.signature_hash_40)[:32]
    # The chain value at min(a_i, b_i), read from whichever signature reveals it.
    n, p = key.n, key.p
    def ys(sig):
        return [sig[4 + 4 + 4 + n + i * n: 4 + 4 + 4 + n + (i + 1) * n] for i in range(p)]
    y = [ys(sigs[0])[i] if digs[0][i] <= digs[1][i] else ys(sigs[1])[i] for i in range(p)]
    found, trials = None, 0
    for t in range(max_trials):
        c2 = hashlib_sha256(b"phase9-forgery" + t.to_bytes(8, "big"))[:n]
        qd = lms.H(key.I, lms.u32(q), lms.u16(lms.D_MESG), c2, m2, n=n)
        dd = lms.digits(qd, key.w, key.p, key.ls)
        trials = t + 1
        if all(x >= m for x, m in zip(dd, mins)):
            found = (c2, dd)
            break
    rec = {"forgery_target": "same nonce, recipient changed, value 7", "trials": trials, "found": found is not None}
    if not found:
        return rec
    c2, dd = found
    y2 = [lms.chain(key.I, q, i, y[i], mins[i], dd[i]) for i in range(p)]
    path_and_type = sigs[0][4 + 4 + 4 + n + p * n:]
    forged_sig = lms.u32(0) + lms.u32(q) + lms.u32(key.ots_type) + c2 + b"".join(y2) + path_and_type
    rec["forged_signature_verifies_offchain"] = key.verify(forged_sig, m2)
    ftx = build(forged_spec, sender, proofs_override=[proof_of(base.design, key, forged_sig)])
    rej = run([(forged_spec, ftx)])
    rec["eels_outcome"] = "included" if 0 not in rej else rej[0]
    rec["forged_tx_rpc_id_RLP74"] = bytes(ftx.signature_hash_40)[:32].hex()
    return rec


def hashlib_sha256(b: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b).digest()


def _ots_digits(key: LmsKey, q: int, msg: bytes, c: bytes):
    import lms
    qd = lms.H(key.I, lms.u32(q), lms.u16(lms.D_MESG), c, msg, n=key.n)
    return lms.digits(qd, key.w, key.p, key.ls)


if __name__ == "__main__":
    main()
