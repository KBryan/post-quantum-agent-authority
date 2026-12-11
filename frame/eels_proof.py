"""LMS under EIP-8141 proof frames on EELS (ethereum/execution-specs, branch forks/bogota).

Run with the EELS virtualenv of a forks/bogota checkout:
    <eels>/.venv/bin/python frame/eels_proof.py --results DIR

EIP-8141 7188434f replaced the signature list with proof frames. The LMS check moves from the
account's VERIFY frame into a contract verifier (yul/LmsProofVerifier.yul) that runs in a proof
frame, and the account (yul/PqaaProofAccount.yul) only tests the claim with HASCLAIM.

Frames:   0  PROOF   target = LmsProofVerifier, data = key || 0 (canonical hash) || k0 || T1 || sig
          1  VERIFY  target = sender, APPROVE_PAYMENT | APPROVE_EXECUTION
          2  SENDER  target = recipient, value 1 wei

A proof frame is charged its full execution limit, and the limit is covered by the signature
hash, so the gas a signature needs cannot be found by searching over the limit: each limit gives
a different hash, hence a different signature. The verifier's own gas is read instead with a
tracer: `needed` is the limit minus the gas left when the verifier stops, which is the smallest
limit that admits this exact signature.

Pass 1 measures each signature at a generous limit (PROBE_LIMIT). A wallet must declare its limit
before it signs, so pass 2 re-signs each transaction at the worst case of its parameter set (all
chain hashes, from a linear fit of pass 1) and records what the transaction then pays.

Writes DIR/eels-proof-frames.csv and DIR/eels-proof-negative.csv. Nothing else.

--n24 runs the same measurement for SHA-256/192 LMS (RFC 9858, H5 and H10 x W2, W4, W8) with
yul/LmsProofVerifierN24.yul, which takes T1 as its high 24 bytes. Test-only:
specs/lms-sha256-192-measurement.md. Without the flag nothing changes.
"""

import argparse
import csv
import math
import random
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from lms import LmsKey, digits, ots_params  # noqa: E402
import hashlib  # noqa: E402

from ethereum.trace import EvmStop, EvmTracer, OpStart  # noqa: E402
from execution_testing import Account, Address, Alloc, Bytes, Environment, Frame, Hash, Transaction  # noqa: E402
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool  # noqa: E402
from execution_testing.client_clis.transition_tool import TransitionTool  # noqa: E402
from execution_testing.evm_tools.t8n import T8N  # noqa: E402
from execution_testing.evm_tools.t8n.evm_trace.group import GroupTracer  # noqa: E402
from execution_testing.forks import Bogota  # noqa: E402

VERIFIER_CODE = bytes.fromhex((ROOT / "out" / "LmsProofVerifier.hex").read_text().strip())
VERIFIER_CODE_N24 = bytes.fromhex((ROOT / "out" / "LmsProofVerifierN24.hex").read_text().strip())
ACCOUNT_CODE = bytes.fromhex((ROOT / "out" / "PqaaProofAccount.hex").read_text().strip())
VERIFIER = Address(0x9B9B000000000000000000000000000000000001)
RECIPIENT = Address(0x9A9A0000000000000000000000000000000000BB)
K = 4  # keys per nonce, as in both Yul objects
CHAIN_ID = 1
PROBE_LIMIT = 3_000_000  # W8 needs about 1.4M
VERIFY_LIMIT = 6_000  # the account uses 4,529; the mempool counts the declared limit
SENDER_LIMIT = 30_000
# (lmsType, otsType): H5 = 5, H10 = 6; W1, W2, W4, W8 = 1, 2, 3, 4. As in eels_run.py.
CONFIGS = [(5, 1), (5, 2), (5, 3), (5, 4), (6, 1), (6, 2), (6, 3), (6, 4)]
W_OF = {1: 1, 2: 2, 3: 4, 4: 8}
# Type codes by (h, w), and the key the negative cases use. set_n24() switches all of these.
LMS_OF_H = {5: 5, 10: 6}
OTS_OF_W = {1: 1, 2: 2, 4: 3, 8: 4}
NEGATIVE_KEY = (5, 2)


def set_n24() -> None:
    """Switch to SHA-256/192 (RFC 9858): H5 = 10, H10 = 11; W2, W4, W8 = 6, 7, 8. W1 is left out
    (no independent implementation was available to check it)."""
    global VERIFIER_CODE, CONFIGS, W_OF, LMS_OF_H, OTS_OF_W, NEGATIVE_KEY
    VERIFIER_CODE = VERIFIER_CODE_N24
    CONFIGS = [(10, 6), (10, 7), (10, 8), (11, 6), (11, 7), (11, 8)]
    W_OF = {6: 2, 7: 4, 8: 8}
    LMS_OF_H = {5: 10, 10: 11}
    OTS_OF_W = {2: 6, 4: 7, 8: 8}
    NEGATIVE_KEY = (10, 6)


def keccak(b: bytes) -> bytes:
    return bytes(Bytes(b).keccak256())


def make_key(lms_type: int, ots_type: int) -> LmsKey:
    """The keys of eels_run.py, so the two revisions sign with the same trees."""
    tag = f"pqaa-frame-{lms_type}-{ots_type}".encode()
    return LmsKey(hashlib.sha256(tag).digest(), hashlib.sha256(tag + b"-id").digest()[:16], lms_type, ots_type)


def k0_of(key: LmsKey) -> bytes:
    return key.lms_type.to_bytes(4, "big") + key.ots_type.to_bytes(4, "big") + key.I + bytes(8)


def t1_of(key: LmsKey) -> bytes:
    """T1 as a 32-byte word: an N24 root in its high 24 bytes, the low 8 zero."""
    return key.root + bytes(32 - len(key.root))


def pk_hash(key: LmsKey) -> bytes:
    return keccak(k0_of(key) + t1_of(key))


def claim_key(key: LmsKey, window: int) -> bytes:
    return keccak(pk_hash(key) + window.to_bytes(32, "big"))


class LmsProofSigner:
    """A proof-frame signer for the EELS test framework (execution_testing Signer protocol).

    bytes() is the claim key for `window` (the account's nonce); the proof is k0 || T1 || sig
    for leaf q. A negative case sets them apart, or corrupts the signature."""

    proof_verifier = VERIFIER

    def __init__(self, key: LmsKey, q: int, window: int, corrupt=None):
        self.key, self.q, self.window, self.corrupt = key, q, window, corrupt
        self.last_hashes = None

    def __bytes__(self) -> bytes:
        return claim_key(self.key, self.window)

    @property
    def signature_length(self) -> int:
        return 64 + self.key.signature_length()

    def sign_message(self, message) -> Bytes:
        msg = bytes(message)
        c = self.key.randomiser(self.q)  # PQAA spec §3.3, no grinding
        self.last_hashes = self.key.chain_hashes(self.q, msg, c)
        sig = self.key.sign(self.q, msg, c)
        assert self.key.verify(sig, msg)
        if self.corrupt:
            sig = self.corrupt(sig)
        return Bytes(k0_of(self.key) + t1_of(self.key) + sig)


class VerifierGas(EvmTracer):
    """Records, for each top-level run of the verifier, its gas at the first opcode and at stop,
    keyed by its calldata claim (key || msg)."""

    def __init__(self):
        self.runs = {}
        self._start = {}

    def __call__(self, evm, event) -> None:
        if getattr(evm, "current_target", None) != VERIFIER or int(evm.depth) != 0:
            return
        if isinstance(event, OpStart) and id(evm) not in self._start:
            self._start[id(evm)] = int(evm.gas_meter.gas_left)
        elif isinstance(event, EvmStop):
            claim = bytes(evm.call_data[:64])
            self.runs[claim] = (self._start.pop(id(evm)), int(evm.gas_meter.gas_left))


def sender_of(lms_type: int, ots_type: int, i: int) -> Address:
    return Address(0x9C9C000000000000000000000000000000000000 + (lms_type << 16) + (ots_type << 8) + i)


def build_tx(signer: LmsProofSigner, sender: Address, nonce: int, proof_limit: int) -> Transaction:
    tx = Transaction(
        chain_id=CHAIN_ID,
        sender=sender,
        nonce=nonce,
        frames=[
            Frame.proof(signer, target=VERIFIER, gas_limit=proof_limit),
            Frame.verify(gas_limit=VERIFY_LIMIT),
            Frame.sender(target=RECIPIENT, value=1, gas_limit=SENDER_LIMIT),
        ],
        max_fee=10**17,
        max_priority_fee_per_gas=1,
    )
    tx.sign()
    return tx


def run_block(entries):
    """entries: (tx, sender, nonce, key). Runs them as one block, each from its own account."""
    pre = {VERIFIER: Account(code=VERIFIER_CODE), RECIPIENT: Account(balance=1)}
    for _, sender, nonce, key in entries:
        pre[sender] = Account(
            code=ACCOUNT_CODE,
            storage={0: int.from_bytes(pk_hash(key), "big"), 1: int.from_bytes(bytes(VERIFIER), "big")},
            balance=10**18,
            nonce=nonce,
        )
    tracer = VerifierGas()
    tool = ExecutionSpecsTransitionTool()
    data = TransitionTool.TransitionToolData(
        alloc=Alloc(pre),
        txs=[e[0] for e in entries],
        env=Environment(number=1, block_hashes={0: Hash(b"\x11" * 32)}).set_fork_requirements(Bogota),
        fork=Bogota,
        chain_id=CHAIN_ID,
        reward=0,
        blob_schedule=Bogota.blob_schedule(),
        state_test=False,
    )
    group = GroupTracer()
    group.add(tracer)
    out = T8N(data, cache=tool.fork_cache, tracers=group, exception_mapper=tool.exception_mapper).run()
    res = out.result
    rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
    receipts, prev, ri = {}, 0, 0
    for i in range(len(entries)):
        if i in rejected:
            continue
        r = res.receipts[ri]
        ri += 1
        receipts[i] = (r, int(r.cumulative_gas_used) - prev)
        prev = int(r.cumulative_gas_used)
    return receipts, rejected, tracer.runs


def samples(lms_type: int):
    return range(1, 8) if lms_type == LMS_OF_H[5] else range(1, 9)  # H5 has 32 leaves: nonces 1..7


def pass_measure(proof_limit_of):
    """One block per parameter set, so the probe limits stay under the block gas limit."""
    rows = []
    for lt, ot in CONFIGS:
        rows += measure_config(lt, ot, proof_limit_of(lt, ot))
    return rows


def measure_config(lt, ot, limit):
    if limit is None:
        return []
    entries, meta = [], []
    key = make_key(lt, ot)
    if True:
        for n in samples(lt):
            q = K * n + (n % K)  # every offset in the window occurs
            signer = LmsProofSigner(key, q, n)
            sender = sender_of(lt, ot, n)
            entries.append((build_tx(signer, sender, n, limit), sender, n, key))
            meta.append(dict(h=key.h, w=W_OF[ot], nonce=n, q=q, sig_bytes=key.signature_length(),
                             proof_bytes=signer.signature_length, chain_hashes=signer.last_hashes,
                             proof_limit=limit, claim=bytes(signer) + bytes(32)))
    receipts, rejected, runs = run_block(entries)
    rows = []
    for i, m in enumerate(meta):
        # The verifier sees the canonical hash in place of the zero msg; match on the key only.
        run = next((v for k, v in runs.items() if k[:32] == m["claim"][:32]), None)
        row = {k: v for k, v in m.items() if k != "claim"}
        if run is not None:
            start, end = run
            row.update(entry_charge=m["proof_limit"] - start, verifier_evm_gas=start - end,
                       proof_limit_needed=m["proof_limit"] - end)
        if i in rejected:
            row.update(status="rejected", error=rejected[i])
        else:
            r, gas = receipts[i]
            fr = r.frame_receipts
            row.update(status="included", proof_frame_gas=int(fr[0].gas_used), verify_status=int(fr[1].status),
                       verify_gas=int(fr[1].gas_used), sender_gas=int(fr[2].gas_used), tx_gas=gas)
        rows.append(row)
    return rows


QUANTILE = 0.9999
QUANTILE_SAMPLES = 200_000


def hashes_quantile(ots_type: int) -> int:
    """Chain hashes at QUANTILE over uniformly random message digests (seeded, reproducible)."""
    rng = random.Random(ots_type)
    n, w, p, ls = ots_params(ots_type)
    top = (1 << w) - 1
    hs = sorted(sum(top - a for a in digits(rng.randbytes(n), w, p, ls)) for _ in range(QUANTILE_SAMPLES))
    return hs[int(QUANTILE * QUANTILE_SAMPLES)]


def worst_case_limits(rows):
    """Per (h, w): fit proof_limit_needed = a + b * chain_hashes, evaluated at all chain hashes
    (worst) and at the QUANTILE of chain hashes (quantile). Both add the fit's largest residual."""
    out = {}
    for (h, w) in sorted({(r["h"], r["w"]) for r in rows}):
        pts = [(r["chain_hashes"], r["proof_limit_needed"]) for r in rows if (r["h"], r["w"]) == (h, w)]
        n = len(pts)
        mx = sum(x for x, _ in pts) / n
        my = sum(y for _, y in pts) / n
        b = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
        a = my - b * mx
        resid = max(abs(y - (a + b * x)) for x, y in pts)
        key = make_key(LMS_OF_H[h], OTS_OF_W[w])
        max_hashes = key.p * ((1 << key.w) - 1)
        q_hashes = hashes_quantile(key.ots_type) if w != 8 else max_hashes
        out[(h, w)] = dict(a=a, b=b, resid=resid, max_hashes=max_hashes, q_hashes=q_hashes,
                           worst=math.ceil(a + b * max_hashes + resid),
                           quantile=math.ceil(a + b * q_hashes + resid))
    return out


def negatives():
    """Each must be rejected. Also a control that must be included."""
    cases = []
    key = make_key(*NEGATIVE_KEY)

    def flip(sig):
        s = bytearray(sig)
        s[100] ^= 1
        return bytes(s)

    # (name, q, claimed window, account nonce, corrupt, expect)
    spec = [
        ("control", 8, 2, 2, None, "included"),
        ("q_in_other_window", 12, 2, 2, None, "rejected"),        # leaf of nonce 3, claimed for 2
        ("claim_for_other_nonce", 12, 3, 2, None, "rejected"),    # valid claim for 3; account at 2
        ("corrupt_signature", 8, 2, 2, flip, "rejected"),
    ]
    for i, (name, q, window, nonce, corrupt, expect) in enumerate(spec):
        signer = LmsProofSigner(key, q, window, corrupt)
        sender = Address(0x9D9D000000000000000000000000000000000000 + i)
        cases.append((name, expect, (build_tx(signer, sender, nonce, 200_000), sender, nonce, key)))
    receipts, rejected, _ = run_block([c[2] for c in cases])
    rows = []
    for i, (name, expect, _) in enumerate(cases):
        got = "rejected" if i in rejected else "included"
        rows.append(dict(case=name, expect=expect, got=got, ok=got == expect, error=rejected.get(i, "")))
    return rows


def write(path, rows):
    keys = []
    for r in rows:
        keys += [k for k in r if k not in keys]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=pathlib.Path)
    ap.add_argument("--n24", action="store_true", help="SHA-256/192 LMS (RFC 9858), test-only")
    args = ap.parse_args()
    if args.n24:
        set_n24()
    args.results.mkdir(parents=True, exist_ok=True)

    neg = negatives()
    write(args.results / "eels-proof-negative.csv", neg)
    for r in neg:
        print(f"negative {r['case']}: expect {r['expect']}, got {r['got']} {r['error']}")
    assert all(r["ok"] for r in neg), "a negative case did not behave as expected"

    probe = pass_measure(lambda lt, ot: PROBE_LIMIT if W_OF[ot] == 8 else 600_000)
    for r in probe:
        r["pass"] = "probe"
    bad = [r for r in probe if r["status"] != "included"]
    assert not bad, bad
    fits = worst_case_limits(probe)
    for (h, w), f in fits.items():
        print(f"H{h}/W{w}: needed = {f['a']:.1f} + {f['b']:.2f} * hashes (max residual {f['resid']:.1f}); "
              f"worst case {f['max_hashes']} hashes -> limit {f['worst']}; "
              f"p{QUANTILE * 100:g} {f['q_hashes']} hashes -> limit {f['quantile']}")

    by_type = {(LMS_OF_H[h], OTS_OF_W[w]): f["worst"] for (h, w), f in fits.items()}
    declared = pass_measure(lambda lt, ot: by_type[(lt, ot)])
    for r in declared:
        r["pass"] = "declared_worst_case"
    bad = [r for r in declared if r["status"] != "included"]
    assert not bad, bad
    by_q = {(LMS_OF_H[h], OTS_OF_W[w]): f["quantile"]
            for (h, w), f in fits.items() if w != 8}
    quant = pass_measure(lambda lt, ot: by_q.get((lt, ot)))
    for r in quant:
        r["pass"] = f"declared_p{QUANTILE * 100:g}"
    write(args.results / "eels-proof-frames.csv", probe + declared + quant)

    print(f"\nMempool-counted validation prefix = proof limit + VERIFY limit ({VERIFY_LIMIT:,}).")
    print("H/W     sig  needed min-max    VERIFY  | worst: limit  prefix  tx gas      "
          f"| p{QUANTILE * 100:g}: limit  prefix  tx gas       included")
    for (h, w), f in fits.items():
        sel = lambda rows: [r for r in rows if (r["h"], r["w"]) == (h, w)]
        p, d, q = sel(probe), sel(declared), sel(quant)
        need = [r["proof_limit_needed"] for r in p]
        ver = max(r["verify_gas"] for r in d)
        rng = lambda xs: f"{min(xs)}-{max(xs)}" if min(xs) != max(xs) else f"{xs[0]}"
        line = (f"H{h}/W{w}  {p[0]['sig_bytes']:5}  {min(need):7}-{max(need):7}  {ver:6}  | "
                f"{f['worst']:8} {f['worst'] + VERIFY_LIMIT:8}  {rng([r['tx_gas'] for r in d]):15}")
        if q:
            inc = [r for r in q if r["status"] == "included"]
            line += (f"| {f['quantile']:8} {f['quantile'] + VERIFY_LIMIT:8}  "
                     f"{rng([r['tx_gas'] for r in inc]) if inc else '-':15}  {len(inc)}/{len(q)}")
        print(line)


if __name__ == "__main__":
    main()
