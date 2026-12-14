"""Strategy B on EIP-8141 proof frames, on EELS (specs/proof-frame-strategy-b.md, ticket 2).

Run with the EELS virtualenv of a forks/bogota checkout (ab54779a2 or later, with the 4ac9c0fd floor):
    <eels>/.venv/bin/python frame/eels_proof_b.py --results DIR

PqaaProofAccountB (yul/PqaaProofAccountB.yul) tests the claim (LmsProofVerifier,
keccak256(pkHash || nonce), D), where D is the version 3 digest of strategy_b_proof.py: it leaves
out the fees and every proof frame's execution limit and claim. The LMS signature is computed over
the Python D before the transaction exists; inclusion shows the Yul D equals it.

Frames:   0  PROOF   target = LmsProofVerifier, data = key || D || k0 || T1 || sig
          1  VERIFY  target = sender, data = cap (32 bytes), APPROVE_PAYMENT | APPROVE_EXECUTION
          2  SENDER  target = recipient, value 1 wei

Positive cases (one account per parameter set, each case its own block from the same pre-state,
the same LMS bytes throughout): fee variants within the cap, and proof limits at a probe, at the
exact gas the signature needs (`needed`, from a tracer), above it, and one below it, which must be
rejected without costing the leaf.

Negative cases: one per refusal in the spec's Contract, each with a control where a control can
exist. The `mode` and `flags` fields are covered by strategy_b_proof.py's self-test only: no other
value of them keeps this test transaction valid on EELS (as for v2, frame/STRATEGY_B.md).

--measure (ticket 3) runs, instead of the cases, the prefix measurement: for H5/H10 x W1/W2/W4
(the samples of eels_proof.py: nonces 1..7 at H5, 1..8 at H10, leaf q = K*n + n%K), each
transaction is signed once, run at a probe proof limit to find `needed`, then included with the
same bytes at exactly `needed`. The VERIFY limit, which D commits, is fixed beforehand from one
calibration transaction (VERIFY gas does not depend on the signature). Prefix = needed + VERIFY
limit, as the mempool counts it. Strategy A's p99.99 rows come from
results/eels-proof-4ac9c0fd/eels-proof-frames.csv. The share of signatures whose prefix fits
100,000 is estimated from a fit of needed on chain hashes over the seeded chain-hash distribution
eels_proof.py uses for its p99.99 bound (200,000 digests) [ARITH].

Writes DIR/eels-proof-b-cases.csv, or with --measure DIR/eels-proof-b-prefix.csv. Nothing else.
"""

import argparse
import csv
import dataclasses
import pathlib
import random
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_proof as ep  # noqa: E402
import strategy_b_proof as sbp  # noqa: E402

from execution_testing import EOA, Account, Address, Alloc, Bytes, Environment, Frame, Hash, Transaction  # noqa: E402
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool  # noqa: E402
from execution_testing.client_clis.transition_tool import TransitionTool  # noqa: E402
from execution_testing.evm_tools.t8n import T8N  # noqa: E402
from execution_testing.evm_tools.t8n.evm_trace.group import GroupTracer  # noqa: E402
from execution_testing.forks import Bogota  # noqa: E402

ACCOUNT_B_CODE = bytes.fromhex((ROOT / "out" / "PqaaProofAccountB.hex").read_text().strip())
ALWAYS_OK = Address(0x9B9B0000000000000000000000000000000000AA)  # a contract verifier that accepts anything
OTHER_RECIPIENT = Address(0x9A9A0000000000000000000000000000000000CC)
SPONSOR = EOA(key=0x5EC0DE)  # secp256k1 claim over the canonical hash, beside the LMS proof
CAP = 10**17
PROBE_LIMIT = 600_000
VERIFY_LIMIT_B = 12_000  # generous for ticket 2; ticket 3 measures and tightens it
SENDER_LIMIT = 30_000
DEFAULT_STATE = int(Frame.sender(target=ep.RECIPIENT).state_gas_limit)


@dataclasses.dataclass
class P:
    """Everything about a transaction except the LMS signature."""
    sender: Address
    nonce: int
    chain_id: int = ep.CHAIN_ID
    max_fee: int = CAP
    prio: int = 1
    cap: int = CAP
    proof_limit: int = PROBE_LIMIT
    verify_limit: int = VERIFY_LIMIT_B
    sender_kw: dict = dataclasses.field(default_factory=lambda: dict(
        target=ep.RECIPIENT, value=1, gas_limit=SENDER_LIMIT, state_gas_limit=DEFAULT_STATE))
    extra_proofs: tuple = ()     # builders of further proof frames, after ours
    extra_after: tuple = ()      # builders of further frames after the SENDER frame
    blobs: tuple = ()
    pad: int = 0                 # zero bytes appended to the LMS proof

    def but(self, **kw) -> "P":
        return dataclasses.replace(self, **kw)


@dataclasses.dataclass
class Signed:
    key: bytes      # claim key, keccak256(pkHash || floor(q / K))
    d: bytes        # the digest the LMS key signed
    proof: bytes    # k0 || T1 || sig (|| padding)
    hashes: int


def frames_of(p: P, proof_frame: Frame) -> list:
    return [
        proof_frame,
        *(b() for b in p.extra_proofs),
        Frame.verify(gas_limit=p.verify_limit, data=Bytes(p.cap.to_bytes(32, "big"))),
        Frame.sender(**p.sender_kw),
        *(b() for b in p.extra_after),
    ]


def frame_json(fr: Frame) -> dict:
    return {"mode": int(fr.mode), "flags": int(fr.flags),
            "target": "0x" + bytes(fr.target).hex() if fr.target is not None else "",
            "executionGas": int(fr.gas_limit), "stateGas": int(fr.state_gas_limit),
            "value": hex(int(fr.value)), "data": "0x" + bytes(fr.data).hex()}


def digest(p: P, proof_len: int) -> bytes:
    """The Python D of the transaction p describes, with an LMS proof of proof_len bytes."""
    placeholder = Frame.proof(key=b"\x01" * 32, msg=b"\x01" * 32, proof=bytes(proof_len),
                              target=ep.VERIFIER, gas_limit=p.proof_limit)
    tx = {"chainId": p.chain_id, "sender": "0x" + bytes(p.sender).hex(), "nonce": p.nonce,
          "frames": [frame_json(f) for f in frames_of(p, placeholder)],
          "blobVersionedHashes": ["0x" + bytes(h).hex() for h in p.blobs]}
    return sbp.digest_v3(tx)


def sign(key, q: int, window: int, p: P, corrupt=None) -> Signed:
    s = ep.LmsProofSigner(key, q, window, corrupt)
    d = digest(p, s.signature_length + p.pad)
    proof = bytes(s.sign_message(d)) + bytes(p.pad)
    return Signed(bytes(s), d, proof, s.last_hashes)


def assemble(sig: Signed, p: P) -> Transaction:
    fr = Frame.proof(key=sig.key, msg=sig.d, proof=sig.proof, target=ep.VERIFIER, gas_limit=p.proof_limit)
    kw = dict(blob_versioned_hashes=list(p.blobs)) if p.blobs else {}
    tx = Transaction(chain_id=p.chain_id, sender=p.sender, nonce=p.nonce, frames=frames_of(p, fr),
                     max_fee=p.max_fee, max_priority_fee_per_gas=p.prio, **kw)
    tx.sign()  # signs the sponsor's proof frame, if any, over the canonical hash
    return tx


def assemble_a(key, q: int, window: int, p: P) -> Transaction:
    """A strategy-A claim (msg = canonical signature hash) in the frames of p."""
    s = ep.LmsProofSigner(key, q, window)
    tx = Transaction(chain_id=p.chain_id, sender=p.sender, nonce=p.nonce,
                     frames=frames_of(p, Frame.proof(s, target=ep.VERIFIER, gas_limit=p.proof_limit)),
                     max_fee=p.max_fee, max_priority_fee_per_gas=p.prio)
    tx.sign()
    return tx


def run_block(entries):
    """entries: (tx, sender, nonce, key, code). One block, each transaction from its own account."""
    pre = {ep.VERIFIER: Account(code=ep.VERIFIER_CODE), ep.RECIPIENT: Account(balance=1),
           OTHER_RECIPIENT: Account(balance=1), ALWAYS_OK: Account(code=b"\x00")}
    for _, sender, nonce, key, code in entries:
        pre[sender] = Account(
            code=code,
            storage={0: int.from_bytes(ep.pk_hash(key), "big"), 1: int.from_bytes(bytes(ep.VERIFIER), "big")},
            balance=10**18, nonce=nonce)
    tracer = ep.VerifierGas()
    tool = ExecutionSpecsTransitionTool()
    data = TransitionTool.TransitionToolData(
        alloc=Alloc(pre), txs=[e[0] for e in entries],
        env=Environment(number=1, block_hashes={0: Hash(b"\x11" * 32)}).set_fork_requirements(Bogota),
        fork=Bogota, chain_id=ep.CHAIN_ID, reward=0, blob_schedule=Bogota.blob_schedule(), state_test=False)
    group = GroupTracer()
    group.add(tracer)
    res = T8N(data, cache=tool.fork_cache, tracers=group, exception_mapper=tool.exception_mapper).run().result
    rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
    out, prev, ri = [], 0, 0
    for i in range(len(entries)):
        if i in rejected:
            out.append(dict(got="rejected", error=rejected[i]))
            continue
        r = res.receipts[ri]
        ri += 1
        gas = int(r.cumulative_gas_used) - prev
        prev = int(r.cumulative_gas_used)
        fr = r.frame_receipts
        # Frame indices: proof frames first, then VERIFY, then SENDER (and any extra frames).
        n_proofs = sum(1 for f in entries[i][0].frames if int(f.mode) == 3)
        out.append(dict(got="included", error="", tx_gas=gas, proof_frame_gas=int(fr[0].gas_used),
                        verify_gas=int(fr[n_proofs].gas_used), verify_status=int(fr[n_proofs].status)))
    return out, tracer.runs


def needed_from(runs, sig: Signed, limit: int):
    run = runs.get(sig.key + sig.d)
    if run is None:
        return None
    start, end = run
    return limit - end


# ---------------------------------------------------------------------------------------------

def addr(prefix: int, i: int) -> Address:
    return Address((prefix << 144) + i)


def positive_cases(rows):
    """AC2: one signature per set, the same bytes at several fees and proof limits."""
    for h, w in [(5, 2), (10, 4)]:
        key = ep.make_key(ep.LMS_OF_H[h], ep.OTS_OF_W[w])
        sender = addr(0x9E9E, (h << 8) + w)
        base = P(sender=sender, nonce=2)
        sig = sign(key, 8, 2, base)  # q = 8 in window 2

        def one(name, p, expect):
            res, runs = run_block([(assemble(sig, p), sender, 2, key, ACCOUNT_B_CODE)])
            r = res[0]
            rows.append(dict(section="positive", case=name, lms=f"H{h}/W{w}", expect=expect, got=r["got"],
                             ok=r["got"] == expect, error=r["error"], proof_limit=p.proof_limit,
                             max_fee=p.max_fee, prio=p.prio, tx_gas=r.get("tx_gas"),
                             verify_gas=r.get("verify_gas"), needed=needed_from(runs, sig, p.proof_limit),
                             chain_hashes=sig.hashes))
            return rows[-1]

        probe = one("probe limit, max_fee = cap", base, "included")
        needed = probe["needed"]
        assert needed, "the tracer did not see the verifier"
        one("max_fee = cap / 2", base.but(max_fee=CAP // 2), "included")
        one("priority fee 7", base.but(prio=7), "included")
        one("proof limit = needed", base.but(proof_limit=needed), "included")
        one("proof limit = needed + 1,000", base.but(proof_limit=needed + 1_000), "included")
        one("proof limit = needed - 1", base.but(proof_limit=needed - 1), "rejected")
        one("proof limit = needed again, same bytes", base.but(proof_limit=needed), "included")


def negative_cases(rows):
    """AC3: every refusal, with controls. One block, one account per case."""
    key = ep.make_key(*ep.NEGATIVE_KEY)  # H5/W2
    other_key = ep.make_key(ep.LMS_OF_H[10], ep.OTS_OF_W[2])
    cases = []  # (name, expect, tx, sender, nonce, code)
    counter = [0]

    def acct():
        counter[0] += 1
        return addr(0x9F9F, counter[0])

    def changed(name, mutate, control=True):
        """Signed for p, sent as p' (rejected); the control is signed and sent as p'."""
        s = acct()
        p = P(sender=s, nonce=2)
        cases.append((name, "rejected", assemble(sign(key, 8, 2, p), mutate(p)), s, 2, ACCOUNT_B_CODE))
        if control:
            s2 = acct()
            p2 = mutate(P(sender=s2, nonce=2))
            cases.append((name + " (control, re-signed)", "included", assemble(sign(key, 8, 2, p2), p2), s2, 2,
                          ACCOUNT_B_CODE))

    def other_sender_frame(**kw):
        def m(p):
            d = dict(p.sender_kw)
            d.update(kw)
            return p.but(sender_kw=d)
        return m

    s = acct()
    p = P(sender=s, nonce=2)
    cases.append(("control", "included", assemble(sign(key, 8, 2, p), p), s, 2, ACCOUNT_B_CODE))
    s = acct()
    p = P(sender=s, nonce=2)
    cases.append(("max_fee = cap + 1", "rejected", assemble(sign(key, 8, 2, p), p.but(max_fee=CAP + 1)), s, 2,
                  ACCOUNT_B_CODE))

    changed("SENDER execution limit changed", other_sender_frame(gas_limit=SENDER_LIMIT - 1))
    changed("SENDER state limit changed", other_sender_frame(state_gas_limit=DEFAULT_STATE + 1))
    changed("SENDER target changed", other_sender_frame(target=OTHER_RECIPIENT))
    changed("SENDER value changed", other_sender_frame(value=2))
    changed("SENDER data changed", other_sender_frame(data=Bytes(b"\x00")))
    changed("VERIFY cap changed", lambda p: p.but(cap=CAP + 1))
    changed("VERIFY limit changed", lambda p: p.but(verify_limit=VERIFY_LIMIT_B + 1))
    changed("frame added", lambda p: p.but(extra_after=(
        lambda: Frame.sender(target=ep.RECIPIENT, value=1, gas_limit=SENDER_LIMIT, state_gas_limit=DEFAULT_STATE),)))
    changed("blob hash added", lambda p: p.but(blobs=(Hash(b"\x01" + b"\x11" * 31),)))
    # Padding the proof after signing changes the proof frame's data length, which D commits. A
    # padded proof signed as such is refused too, by LmsProofVerifier itself (it takes exactly the
    # signature's length), so this case has no included control.
    s = acct()
    p = P(sender=s, nonce=2)
    sig = sign(key, 8, 2, p)
    padded = Signed(sig.key, sig.d, sig.proof + bytes(32), sig.hashes)
    cases.append(("proof padded by 32 bytes after signing", "rejected", assemble(padded, p), s, 2, ACCOUNT_B_CODE))
    s = acct()
    p = P(sender=s, nonce=2, pad=32)
    cases.append(("proof padded by 32 bytes and signed so (verifier refuses)", "rejected",
                  assemble(sign(key, 8, 2, p), p), s, 2, ACCOUNT_B_CODE))

    # Proof-frame rule: another contract verifier, or a second proof frame to ours, is refused
    # however the signature was made; a protocol verifier's claim (a sponsor) is allowed.
    def extra_ok():
        return Frame.proof(key=b"\x02" * 32, msg=b"\x03" * 32, proof=b"", target=ALWAYS_OK, gas_limit=10_000)

    def extra_ours():
        o = ep.LmsProofSigner(other_key, 0, 0)
        return Frame.proof(key=bytes(o), msg=b"\x03" * 32, proof=o.sign_message(b"\x03" * 32),
                           target=ep.VERIFIER, gas_limit=PROBE_LIMIT)

    def extra_sponsor():
        return Frame.proof(SPONSOR, gas_limit=3_100)

    for name, b, expect in [("extra proof frame to another contract verifier", extra_ok, "rejected"),
                            ("second proof frame to the stored verifier", extra_ours, "rejected"),
                            ("extra secp256k1 proof frame (sponsor claim)", extra_sponsor, "included")]:
        s = acct()
        p = P(sender=s, nonce=2, extra_proofs=(b,))
        cases.append((name, expect, assemble(sign(key, 8, 2, p), p), s, 2, ACCOUNT_B_CODE))

    # The nonce binding, unchanged from PqaaProofAccount.
    def flip(sig):
        b = bytearray(sig)
        b[100] ^= 1
        return bytes(b)

    for name, q, window in [("leaf from another window", 12, 2), ("valid claim for another nonce", 12, 3)]:
        s = acct()
        p = P(sender=s, nonce=2)
        cases.append((name, "rejected", assemble(sign(key, q, window, p), p), s, 2, ACCOUNT_B_CODE))
    s = acct()
    p = P(sender=s, nonce=2)
    cases.append(("corrupted signature", "rejected", assemble(sign(key, 8, 2, p, corrupt=flip), p), s, 2,
                  ACCOUNT_B_CODE))

    # Replay: another account holding the same key, another chain.
    s, s2 = acct(), acct()
    p = P(sender=s, nonce=2)
    cases.append(("signed for one account, sent from another with the same key", "rejected",
                  assemble(sign(key, 8, 2, p), p.but(sender=s2)), s2, 2, ACCOUNT_B_CODE))
    s = acct()
    p = P(sender=s, nonce=2)
    cases.append(("sent on chain id 2", "rejected", assemble(sign(key, 8, 2, p), p.but(chain_id=2)), s, 2,
                  ACCOUNT_B_CODE))

    # Strategies A and B do not accept each other's signatures.
    s = acct()
    p = P(sender=s, nonce=2)
    cases.append(("strategy-A claim on PqaaProofAccountB", "rejected", assemble_a(key, 8, 2, p), s, 2, ACCOUNT_B_CODE))
    s = acct()
    p = P(sender=s, nonce=2)
    cases.append(("v3 claim on PqaaProofAccount", "rejected", assemble(sign(key, 8, 2, p), p), s, 2, ep.ACCOUNT_CODE))
    s = acct()
    tx = ep.build_tx(ep.LmsProofSigner(key, 8, 2), s, 2, 200_000)
    cases.append(("strategy-A claim on PqaaProofAccount (control)", "included", tx, s, 2, ep.ACCOUNT_CODE))

    res, _ = run_block([(c[2], c[3], c[4], key, c[5]) for c in cases])
    for (name, expect, *_), r in zip(cases, res):
        rows.append(dict(section="negative", case=name, lms="H5/W2", expect=expect, got=r["got"],
                         ok=r["got"] == expect, error=r["error"], tx_gas=r.get("tx_gas"),
                         verify_gas=r.get("verify_gas")))


MEASURE_CONFIGS = [(5, 1), (5, 2), (5, 4), (10, 1), (10, 2), (10, 4)]  # (h, w)
MEMPOOL_CAP = 100_000
A_RESULTS = ROOT / "results" / "eels-proof-4ac9c0fd" / "eels-proof-frames.csv"


def calibrate_verify() -> int:
    """The VERIFY gas of the measured transaction shape, and a check that exactly it suffices."""
    key = ep.make_key(*ep.NEGATIVE_KEY)
    s = addr(0x9D9E, 1)
    p = P(sender=s, nonce=2)
    res, _ = run_block([(assemble(sign(key, 8, 2, p), p), s, 2, key, ACCOUNT_B_CODE)])
    v = res[0]["verify_gas"]
    s2 = addr(0x9D9E, 2)
    p2 = P(sender=s2, nonce=2, verify_limit=v)
    res2, _ = run_block([(assemble(sign(key, 8, 2, p2), p2), s2, 2, key, ACCOUNT_B_CODE)])
    assert res2[0]["got"] == "included" and res2[0]["verify_gas"] == v, res2
    return v


def chain_hash_distribution(ots_type: int):
    """eels_proof.hashes_quantile's seeded sample, as a list (200,000 digests)."""
    rng = random.Random(ots_type)
    n, w, p, ls = ep.ots_params(ots_type)
    top = (1 << w) - 1
    return [sum(top - a for a in ep.digits(rng.randbytes(n), w, p, ls)) for _ in range(ep.QUANTILE_SAMPLES)]


def a_p9999():
    """Strategy A at its p99.99 declared limit, per (h, w): prefix and tx gas range."""
    out = {}
    for r in csv.DictReader(open(A_RESULTS)):
        if r["pass"] != "declared_p99.99":
            continue
        k = (int(r["h"]), int(r["w"]))
        o = out.setdefault(k, dict(prefix=int(r["proof_limit"]) + ep.VERIFY_LIMIT, gas=[]))
        o["gas"].append(int(r["tx_gas"]))
    return out


def measure(verify_limit: int):
    rows = []
    for h, w in MEASURE_CONFIGS:
        lt, ot = ep.LMS_OF_H[h], ep.OTS_OF_W[w]
        key = ep.make_key(lt, ot)
        sigs, probe_entries = [], []
        for n in ep.samples(lt):
            q = ep.K * n + (n % ep.K)
            s = ep.sender_of(lt, ot, n)
            p = P(sender=s, nonce=n, verify_limit=verify_limit)
            sig = sign(key, q, n, p)
            sigs.append((n, q, s, p, sig))
            probe_entries.append((assemble(sig, p), s, n, key, ACCOUNT_B_CODE))
        probe, runs = run_block(probe_entries)
        exact_entries, needs = [], []
        for (n, q, s, p, sig), r in zip(sigs, probe):
            assert r["got"] == "included", (h, w, n, r)
            need = needed_from(runs, sig, p.proof_limit)
            needs.append(need)
            exact_entries.append((assemble(sig, p.but(proof_limit=need)), s, n, key, ACCOUNT_B_CODE))
        exact, _ = run_block(exact_entries)
        for (n, q, s, p, sig), need, r in zip(sigs, needs, exact):
            assert r["got"] == "included", (h, w, n, r)
            rows.append(dict(h=h, w=w, nonce=n, q=q, sig_bytes=key.signature_length(), chain_hashes=sig.hashes,
                             needed=need, verify_gas=r["verify_gas"], verify_limit=verify_limit,
                             prefix=need + verify_limit, fits_100k=need + verify_limit <= MEMPOOL_CAP,
                             tx_gas=r["tx_gas"]))
    return rows


def summarise(rows, verify_limit: int):
    a = a_p9999()
    out = []
    for h, w in MEASURE_CONFIGS:
        rs = [r for r in rows if (r["h"], r["w"]) == (h, w)]
        pts = [(r["chain_hashes"], r["needed"]) for r in rs]
        mx = sum(x for x, _ in pts) / len(pts)
        my = sum(y for _, y in pts) / len(pts)
        b = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
        a0 = my - b * mx
        resid = max(abs(y - (a0 + b * x)) for x, y in pts)
        dist = chain_hash_distribution(ep.OTS_OF_W[w])
        budget = MEMPOOL_CAP - verify_limit
        point = sum(1 for x in dist if a0 + b * x <= budget) / len(dist)
        cons = sum(1 for x in dist if a0 + b * x + resid <= budget) / len(dist)
        out.append(dict(h=h, w=w, samples=len(rs), sig_bytes=rs[0]["sig_bytes"],
                        needed=(min(r["needed"] for r in rs), max(r["needed"] for r in rs)),
                        prefix=(min(r["prefix"] for r in rs), max(r["prefix"] for r in rs)),
                        fits=sum(r["fits_100k"] for r in rs),
                        gas=(min(r["tx_gas"] for r in rs), max(r["tx_gas"] for r in rs)),
                        fit=(a0, b, resid), share_point=point, share_cons=cons,
                        a_prefix=a[(h, w)]["prefix"], a_gas=(min(a[(h, w)]["gas"]), max(a[(h, w)]["gas"]))))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=pathlib.Path)
    ap.add_argument("--measure", action="store_true", help="ticket 3: per-signature prefixes, strategy B vs A")
    args = ap.parse_args()
    if args.measure:
        v = calibrate_verify()
        rows = measure(v)
        args.results.mkdir(parents=True, exist_ok=True)
        with open(args.results / "eels-proof-b-prefix.csv", "w", newline="") as f:
            wr = csv.DictWriter(f, fieldnames=list(rows[0]))
            wr.writeheader()
            wr.writerows(rows)
        print(f"VERIFY limit (calibrated, exact): {v}")
        for o in summarise(rows, v):
            a0, b, resid = o["fit"]
            print(f"H{o['h']}/W{o['w']} sig {o['sig_bytes']}: needed {o['needed'][0]}-{o['needed'][1]}, "
                  f"B prefix {o['prefix'][0]}-{o['prefix'][1]}, fits 100k {o['fits']}/{o['samples']}, "
                  f"B tx {o['gas'][0]}-{o['gas'][1]} | A p99.99 prefix {o['a_prefix']}, A tx {o['a_gas'][0]}-{o['a_gas'][1]} "
                  f"| fit {a0:.1f} + {b:.2f}*h (resid {resid:.0f}); share <= 100k: point {o['share_point']:.4%}, "
                  f"with residual {o['share_cons']:.4%}")
        return
    rows = []
    positive_cases(rows)
    negative_cases(rows)
    for r in rows:
        print(f"{'ok ' if r['ok'] else 'BAD'} {r['section']:8} {r['lms']:6} {r['case']}: expect {r['expect']}, "
              f"got {r['got']} {r.get('tx_gas') or ''} {r['error'][:90]}")
    keys = list(dict.fromkeys(k for r in rows for k in r))
    args.results.mkdir(parents=True, exist_ok=True)
    with open(args.results / "eels-proof-b-cases.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    bad = [r for r in rows if not r["ok"]]
    assert not bad, f"{len(bad)} case(s) did not behave as expected"


if __name__ == "__main__":
    main()
