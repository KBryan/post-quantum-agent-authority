#!/usr/bin/env python3
"""Phase 9 stage 6: which claim-account transactions fit MAX_VERIFY_GAS at EIP-8141 master d2bd6d42.

Reads a claim-key-frames.csv written by eels_claim_z.py (EELS 4209 + #12958 [+ #12966]); needs no EELS.

    python3 -I frame/phase9_verify_budget.py frame/results/eels-claim-z-4209-12958-12966 > OUT

Model (same as eels_proof.py, which the frame/README.md table uses):
    needed proof limit = fixed + PER_HASH * chain_hashes
`fixed` is the largest (needed - PER_HASH * chain_hashes) over the probe pass of the (design, m, H, W) set;
the model is checked against every row of the declared-worst-case pass, which it must not under-predict.
Chain hashes are drawn from 200,000 uniformly random LM-OTS digests, seeded per OTS type as in
eels_proof.hashes_quantile. A wallet that counts the chain hashes before signing can declare the exact
limit (`counting`); one that does not declares a fixed bound for its parameter set.

The validation prefix the mempool counts (master, rule 6): proof frame limits.execution + VERIFY frame
limits.execution. Since #12617 the text says that frame data cost (intrinsic gas) is not part of it.
`alt_data_reading` shows what the prefix would be if it were: tokens * TX_DATA_TOKEN_STANDARD.
"""
import collections
import csv
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from lms import digits, ots_params  # noqa: E402

PER_HASH = 267
SAMPLES = 200_000
CAPS = (100_000, 300_000)
TOKEN_GAS = 4  # TX_DATA_TOKEN_STANDARD, EELS 4209
OTS_OF_W = {1: 1, 2: 2, 4: 3, 8: 4}  # RFC 8554 LMOTS_SHA256_N32_W{1,2,4,8}


def chain_hash_samples(w: int):
    ots = OTS_OF_W[w]
    rng = random.Random(ots)
    n, ww, p, ls = ots_params(ots)
    top = (1 << ww) - 1
    return sorted(sum(top - a for a in digits(rng.randbytes(n), ww, p, ls)) for _ in range(SAMPLES)), p * top


def main():
    d = pathlib.Path(sys.argv[1])
    rows = list(csv.DictReader(open(d / "claim-key-frames.csv")))
    for r in rows:
        for k in ("h", "w", "m", "chain_hashes", "proof_limit_needed", "verify_gas", "sig_bytes",
                  "proof_frame_data_bytes"):
            r[k] = int(r[k])
    fixed = collections.defaultdict(int)
    for r in rows:
        if r["pass"] == "probe":
            k = (r["design"], r["m"], r["h"], r["w"])
            fixed[k] = max(fixed[k], r["proof_limit_needed"] - PER_HASH * r["chain_hashes"])
    under = [r for r in rows if r["pass"] != "probe"
             and r["proof_limit_needed"] > fixed[(r["design"], r["m"], r["h"], r["w"])] + PER_HASH * r["chain_hashes"]]
    print(f"model check: {len(rows) - len(under)}/{len(rows)} rows at or under fixed + {PER_HASH}*hashes "
          f"(under-predicted: {len(under)})")
    verify = {(r["design"], r["src"]): r["verify_gas"] for r in rows}
    data = {(r["design"], r["m"], r["h"], r["w"]): (r["sig_bytes"], r["proof_frame_data_bytes"]) for r in rows}
    dist = {w: chain_hash_samples(w) for w in (1, 2, 4, 8)}

    print("\nPrefix = proof limit + VERIFY limit (VERIFY limit = its measured gas). Fits: share of signatures")
    print("whose exact prefix is under the cap (counting wallet). p99.99/worst: declared bound for the set.\n")
    print("| set | design | key | fixed | VERIFY | prefix min–median–max | p99.99 prefix | worst prefix "
          "| fits 100k | fits 300k | proof data gas (alt reading) |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for h in (5, 10):
        for w in (1, 2, 4, 8):
            hs, top = dist[w]
            for design in ("A", "D"):
                for src in ("code", "storage"):
                    m = 32
                    f = fixed[(design, m, h, w)]
                    v = verify[(design, src)]
                    pre = [f + PER_HASH * x + v for x in hs]
                    q = f + PER_HASH * hs[int(0.9999 * SAMPLES)] + v
                    worst = f + PER_HASH * top + v
                    fits = [sum(1 for p in pre if p <= c) / SAMPLES for c in CAPS]
                    sig, dat = data[(design, m, h, w)]
                    alt = ((dat - sig) + 4 * sig) * TOKEN_GAS  # upper bound: claim bytes as non-zero tokens
                    print(f"| H{h}/W{w} m{m} | {design} | {src} | {f:,} | {v:,} | {pre[0]:,}–{pre[SAMPLES // 2]:,}–"
                          f"{pre[-1]:,} | {q:,} | {worst:,} | {fits[0]:.2%} | {fits[1]:.2%} | +{alt:,} |")
    print("\nm = 40 adds 6 gas to the fixed cost (summary §1) and nothing to VERIFY; its fit shares are the m32")
    print("shares to within 6 gas of each cap. Samples: 200,000 seeded digests per OTS type.")


if __name__ == "__main__":
    main()
