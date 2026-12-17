"""LMS claim designs A and D on the EIP-8141 17e50434 claim format, on EELS PR #4209.

Study: specs/lms-direct-key-claim.md. Run with the virtualenv of an execution-specs checkout of
PR #4209 (spencer-tb/execution-specs, feat/frames-40-byte-sig-hash):
    <eels-4209>/.venv/bin/python frame/eels_claim_key.py --results DIR [--quick]

Design A: key = keccak256(keccak256(k0 || T1) || window), proof = k0 || T1 || sig
          (yul/LmsClaimVerifierA.yul).
Design D: key = u32 lmsType || u32 otsType || I || T1 || u64 window (64 bytes), proof = sig
          (yul/LmsClaimVerifierD.yul).
Both:     msg = m zero bytes, standing for the first m bytes of the 40-byte signature hash
          (m = 32 or 40). The account (yul/PqaaClaimAccount.yul) rebuilds the claim from its
          stored public key and nonce and tests it with HASCLAIM. A 4-byte tail on its code picks
          the design, m and whether the public key and verifier address are read from storage
          or from code.

Frames:   0  PROOF   target = the design's verifier, data = k || m || key || 0^m || proof
          1  VERIFY  target = sender, APPROVE_PAYMENT | APPROVE_EXECUTION
          2  SENDER  target = recipient, value 1 wei

Measurement follows eels_proof.py: the same keys, leaves and nonces. Pass 1 signs at a generous
limit and reads the verifier's gas with a tracer (`proof_limit_needed`). Pass 2 re-signs each
transaction at the worst case of its parameter set and records what it pays. The worst case is the
largest fixed cost pass 1 observed plus 267 gas per chain hash at all chain hashes (eels_proof.py
fits a line instead; with the exact per-hash cost, the fit's noise does not enter the comparison).
The verifier's gas does not depend on where the account stores the key, so pass 1 runs once per
(design, m) with the key in storage, and pass 2 runs for all eight variants.

Writes DIR/claim-key-frames.csv and DIR/claim-key-negative.csv. Nothing else.
"""

import argparse
import csv
import hashlib
import math
import pathlib
import sys
from functools import lru_cache

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from lms import LmsKey  # noqa: E402

from ethereum.trace import EvmStop, EvmTracer, OpStart  # noqa: E402
from execution_testing import Account, Address, Alloc, Bytes, Environment, Frame, Hash, Transaction  # noqa: E402
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool  # noqa: E402
from execution_testing.client_clis.transition_tool import TransitionTool  # noqa: E402
from execution_testing.evm_tools.t8n import T8N  # noqa: E402
from execution_testing.evm_tools.t8n.evm_trace.group import GroupTracer  # noqa: E402
from execution_testing.forks import Bogota  # noqa: E402

OUT = ROOT / "out"
VERIFIER_CODE = {d: bytes.fromhex((OUT / f"LmsClaimVerifier{d}.hex").read_text().strip()) for d in "AD"}
ACCOUNT_CODE = bytes.fromhex((OUT / "PqaaClaimAccount.hex").read_text().strip())
VERIFIER = {"A": Address(0x9B9B0000000000000000000000000000000000A1),
            "D": Address(0x9B9B0000000000000000000000000000000000D1)}
RECIPIENT = Address(0x9A9A0000000000000000000000000000000000BB)
K = 4  # keys per nonce, as in the Yul objects
CHAIN_ID = 1
VERIFY_LIMIT = 10_000  # design D with the key in storage reads three cold words
SENDER_LIMIT = 30_000
CONFIGS = [(5, 1), (5, 2), (5, 3), (5, 4), (6, 1), (6, 2), (6, 3), (6, 4)]  # (lmsType, otsType)
W_OF = {1: 1, 2: 2, 3: 4, 4: 8}
H_OF = {5: 5, 6: 10}
VARIANTS = [(d, m, src) for d in "AD" for m in (32, 40) for src in ("storage", "code")]


def keccak(b: bytes) -> bytes:
    return bytes(Bytes(b).keccak256())


@lru_cache(maxsize=None)
def make_key(lms_type: int, ots_type: int) -> LmsKey:
    """The keys of eels_run.py and eels_proof.py."""
    tag = f"pqaa-frame-{lms_type}-{ots_type}".encode()
    return LmsKey(hashlib.sha256(tag).digest(), hashlib.sha256(tag + b"-id").digest()[:16], lms_type, ots_type)


def k0_of(key: LmsKey) -> bytes:
    return key.lms_type.to_bytes(4, "big") + key.ots_type.to_bytes(4, "big") + key.I + bytes(8)


def t1_of(key: LmsKey) -> bytes:
    return key.root


def pk_hash(key: LmsKey) -> bytes:
    return keccak(k0_of(key) + t1_of(key))


def claim_key(design: str, key: LmsKey, window: int) -> bytes:
    if design == "A":
        return keccak(pk_hash(key) + window.to_bytes(32, "big"))
    return k0_of(key)[:24] + t1_of(key) + window.to_bytes(8, "big")


def proof_of(design: str, key: LmsKey, sig: bytes) -> bytes:
    return k0_of(key) + t1_of(key) + sig if design == "A" else sig


def account(design: str, m: int, src: str, key: LmsKey, nonce: int) -> Account:
    words = ([pk_hash(key)] if design == "A" else [k0_of(key), t1_of(key)]) + [bytes(12) + bytes(VERIFIER[design])]
    tail = bytes([0 if design == "A" else 1, m, 0 if src == "storage" else 1, 0])
    if src == "storage":
        return Account(code=ACCOUNT_CODE + tail, storage={i: int.from_bytes(w, "big") for i, w in enumerate(words)},
                       balance=10**18, nonce=nonce)
    return Account(code=ACCOUNT_CODE + b"".join(words) + tail, balance=10**18, nonce=nonce)


class Case:
    """One transaction. `header` overrides the claim's (k, m) bytes, `key_for` signs with another
    LMS key than the account stores, `claim_m` is the m the proof frame claims (the account's m
    comes from its variant)."""

    def __init__(self, design, m, src, key, q, window, nonce, sender, limit, corrupt=None, key_for=None,
                 claim_m=None, header=None):
        self.design, self.m, self.src, self.key, self.q = design, m, src, key, q
        self.window, self.nonce, self.sender, self.limit = window, nonce, sender, limit
        self.corrupt, self.signer_key = corrupt, key_for or key
        self.claim_m = claim_m or m
        self.header = header
        self.tx = self._build()

    def _build(self) -> Transaction:
        sk = self.signer_key
        ck = claim_key(self.design, sk, self.window)
        plen = len(proof_of(self.design, sk, bytes(sk.signature_length())))
        frame0 = Frame.proof(key=ck, msg_length=self.claim_m, proof=bytes(plen), target=VERIFIER[self.design],
                             gas_limit=self.limit)
        tx = Transaction(
            chain_id=CHAIN_ID, sender=self.sender, nonce=self.nonce,
            frames=[frame0, Frame.verify(gas_limit=VERIFY_LIMIT),
                    Frame.sender(target=RECIPIENT, value=1, gas_limit=SENDER_LIMIT)],
            max_fee=10**17, max_priority_fee_per_gas=1,
        )
        msg = bytes(tx.signature_hash_40)[: self.claim_m]
        c = sk.randomiser(self.q)
        self.chain_hashes = sk.chain_hashes(self.q, msg, c)
        sig = sk.sign(self.q, msg, c)
        assert sk.verify(sig, msg)
        if self.corrupt:
            sig = self.corrupt(sig)
        header = self.header or bytes([len(ck), self.claim_m])
        tx.frames[0].data = Bytes(header + ck + bytes(self.claim_m) + proof_of(self.design, sk, sig))
        tx.sign()
        self.encoded_proof_frame_data = len(tx.frames[0].data)
        self.msg = msg
        return tx


class VerifierGas(EvmTracer):
    """For each top-level run of a claim verifier: its gas at the first opcode and at stop, keyed by
    (verifier, calldata claim key)."""

    def __init__(self):
        self.runs = {}
        self._start = {}
        self._targets = {VERIFIER["A"]: "A", VERIFIER["D"]: "D"}

    def __call__(self, evm, event) -> None:
        target = getattr(evm, "current_target", None)
        if target not in self._targets or int(evm.depth) != 0:
            return
        if isinstance(event, OpStart) and id(evm) not in self._start:
            self._start[id(evm)] = int(evm.gas_meter.gas_left)
        elif isinstance(event, EvmStop):
            cd = bytes(evm.call_data)
            self.runs[(self._targets[target], cd[2: 2 + cd[0]])] = (self._start.pop(id(evm)),
                                                                     int(evm.gas_meter.gas_left))


def run_block(cases):
    pre = {VERIFIER["A"]: Account(code=VERIFIER_CODE["A"]), VERIFIER["D"]: Account(code=VERIFIER_CODE["D"]),
           RECIPIENT: Account(balance=1)}
    for c in cases:
        pre[c.sender] = account(c.design, c.m, c.src, c.key, c.nonce)
    tracer = VerifierGas()
    tool = ExecutionSpecsTransitionTool()
    data = TransitionTool.TransitionToolData(
        alloc=Alloc(pre), txs=[c.tx for c in cases],
        env=Environment(number=1, block_hashes={0: Hash(b"\x11" * 32)}).set_fork_requirements(Bogota),
        fork=Bogota, chain_id=CHAIN_ID, reward=0, blob_schedule=Bogota.blob_schedule(), state_test=False,
    )
    group = GroupTracer()
    group.add(tracer)
    out = T8N(data, cache=tool.fork_cache, tracers=group, exception_mapper=tool.exception_mapper).run()
    res = out.result
    rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
    receipts, prev, ri = {}, 0, 0
    for i in range(len(cases)):
        if i in rejected:
            continue
        r = res.receipts[ri]
        ri += 1
        receipts[i] = (r, int(r.cumulative_gas_used) - prev)
        prev = int(r.cumulative_gas_used)
    return receipts, rejected, tracer.runs


def sender_of(variant_index: int, lt: int, ot: int, n: int) -> Address:
    return Address(0x9C9C000000000000000000000000000000000000 + (variant_index << 24) + (lt << 16) + (ot << 8) + n)


def samples(lt: int, quick: bool):
    if quick:
        return range(1, 4)
    return range(1, 8) if lt == 5 else range(1, 9)  # H5 has 32 leaves: nonces 1..7


def measure(design, m, src, lt, ot, limit, quick):
    vi = VARIANTS.index((design, m, src))
    key = make_key(lt, ot)
    cases = []
    for n in samples(lt, quick):
        q = K * n + (n % K)  # every offset in the window occurs
        cases.append(Case(design, m, src, key, q, n, n, sender_of(vi, lt, ot, n), limit))
    receipts, rejected, runs = run_block(cases)
    rows = []
    for i, c in enumerate(cases):
        row = dict(design=design, m=m, src=src, h=H_OF[lt], w=W_OF[ot], nonce=c.nonce, q=c.q,
                   sig_bytes=key.signature_length(), proof_frame_data_bytes=c.encoded_proof_frame_data,
                   chain_hashes=c.chain_hashes, proof_limit=limit)
        run = runs.get((design, claim_key(design, key, c.window)))
        if run is not None:
            start, end = run
            row.update(entry_charge=limit - start, verifier_evm_gas=start - end, proof_limit_needed=limit - end)
        if i in rejected:
            row.update(status="rejected", error=rejected[i])
        else:
            r, gas = receipts[i]
            fr = r.frame_receipts
            row.update(status="included", proof_frame_gas=int(fr[0].gas_used), verify_status=int(fr[1].status),
                       verify_gas=int(fr[1].gas_used), sender_gas=int(fr[2].gas_used), tx_gas=gas)
        rows.append(row)
    return rows


PER_HASH = 267  # gas per chain hash in lms_ots_candidate_m: 84 (SHA-256) + 100 (warm STATICCALL) + 83 (loop)


def fixed_costs(rows):
    """proof_limit_needed - PER_HASH * chain_hashes for each sample: the part that does not scale
    with the chain hashes (it varies a little with the leaf's Merkle path)."""
    return [r["proof_limit_needed"] - PER_HASH * r["chain_hashes"] for r in rows]


def worst_case_limit(rows, max_hashes):
    """The largest observed fixed cost plus PER_HASH at all chain hashes. Pass 1 checks PER_HASH:
    the fixed costs of a set must not spread more than a Merkle path's branch differences."""
    fixed = fixed_costs(rows)
    assert max(fixed) - min(fixed) < 200, f"PER_HASH does not explain the samples: {fixed}"
    return max(fixed) + PER_HASH * max_hashes, min(fixed), max(fixed)


def negatives():
    """DH6: each must be rejected; each design's controls must be included."""
    key = make_key(5, 2)
    other = make_key(5, 3)

    def flip(sig):
        s = bytearray(sig)
        s[100] ^= 1
        return bytes(s)

    spec = []
    for d in "AD":
        spec += [
            (d, "control_m32", dict(m=32), "included"),
            (d, "control_m40", dict(m=40), "included"),
            (d, "q_in_other_window", dict(m=32, q=12), "rejected"),               # leaf of nonce 3, claimed for 2
            (d, "claim_for_other_nonce", dict(m=32, q=12, window=3), "rejected"),  # valid claim for 3; account at 2
            (d, "corrupt_signature", dict(m=32, corrupt=flip), "rejected"),
            (d, "other_public_key", dict(m=32, key_for=other), "rejected"),        # valid under a key not stored
            (d, "claim_m40_account_m32", dict(m=32, claim_m=40), "rejected"),
            (d, "claim_m32_account_m40", dict(m=40, claim_m=32), "rejected"),
        ]
        if d == "D":  # the same 96 bytes split as k = 32, m = 64 (A's 64 bytes split only one way)
            spec.append((d, "resplit_k32_m64", dict(m=32, header=bytes([32, 64])), "rejected"))
    cases, meta = [], []
    for i, (d, name, kw, expect) in enumerate(spec):
        m = kw.pop("m")
        q = kw.pop("q", 8)
        window = kw.pop("window", 2)
        sender = Address(0x9D9D000000000000000000000000000000000000 + i)
        try:
            c = Case(d, m, "storage", key, q, window, 2, sender, 200_000, **kw)
        except Exception as e:  # a malformed claim refused while building is a refusal too
            meta.append((d, name, expect, f"build: {type(e).__name__}: {e}"))
            continue
        cases.append(c)
        meta.append((d, name, expect, c))
    built = [x[3] for x in meta if isinstance(x[3], Case)]
    receipts, rejected, _ = run_block(built)
    rows = []
    idx = {id(c): i for i, c in enumerate(built)}
    for d, name, expect, c in meta:
        if isinstance(c, Case):
            i = idx[id(c)]
            got = "rejected" if i in rejected else "included"
            err = rejected.get(i, "")
        else:
            got, err = "rejected", c
        rows.append(dict(design=d, case=name, expect=expect, got=got, ok=got == expect, error=err))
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
    ap.add_argument("--quick", action="store_true", help="three samples per set, H5 only (smoke test)")
    args = ap.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    configs = [c for c in CONFIGS if c[0] == 5] if args.quick else CONFIGS

    neg = negatives()
    write(args.results / "claim-key-negative.csv", neg)
    for r in neg:
        print(f"negative {r['design']} {r['case']}: expect {r['expect']}, got {r['got']} {r['error']}")
    assert all(r["ok"] for r in neg), "a negative case did not behave as expected"

    rows, limits = [], {}
    for d in "AD":
        for m in (32, 40):
            for lt, ot in configs:
                probe = measure(d, m, "storage", lt, ot, 3_000_000 if W_OF[ot] == 8 else 600_000, args.quick)
                for r in probe:
                    r["pass"] = "probe"
                assert all(r["status"] == "included" for r in probe), probe
                key = make_key(lt, ot)
                max_hashes = key.p * ((1 << key.w) - 1)
                limit, lo, hi = worst_case_limit(probe, max_hashes)
                limits[(d, m, lt, ot)] = limit
                print(f"{d} m{m} H{H_OF[lt]}/W{W_OF[ot]}: fixed {lo}-{hi} + {PER_HASH} * hashes; "
                      f"worst case {max_hashes} hashes -> limit {limit}", flush=True)
                rows += probe
    for d, m, src in VARIANTS:
        for lt, ot in configs:
            dec = measure(d, m, src, lt, ot, limits[(d, m, lt, ot)], args.quick)
            for r in dec:
                r["pass"] = "declared_worst_case"
            assert all(r["status"] == "included" for r in dec), dec
            rows += dec
    write(args.results / "claim-key-frames.csv", rows)

    print("\nDeclared worst case: tx gas min-max, VERIFY gas, proof-frame data bytes, per variant")
    for lt, ot in configs:
        for d, m, src in VARIANTS:
            sel = [r for r in rows if r["pass"] == "declared_worst_case" and (r["design"], r["m"], r["src"]) == (d, m, src)
                   and (r["h"], r["w"]) == (H_OF[lt], W_OF[ot])]
            tg = [r["tx_gas"] for r in sel]
            print(f"H{H_OF[lt]}/W{W_OF[ot]} {d} m{m} {src:7}  limit {limits[(d, m, lt, ot)]:8}  tx {min(tg):8}-{max(tg):8}  "
                  f"verify {max(r['verify_gas'] for r in sel):6}  data {sel[0]['proof_frame_data_bytes']}")


if __name__ == "__main__":
    main()
