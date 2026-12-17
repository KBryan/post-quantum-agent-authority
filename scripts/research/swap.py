#!/usr/bin/env python3
"""A corrupt last mix that swaps letters and denies service (docs/research/sybil-swap-denial-study.md).

Research only. Python standard library only.

Each epoch, the last mix swaps one final item, of a chosen kind, picked uniformly among the
senders of that kind. The adversary denies m principals chosen uniformly at random. Honest misses
are n1000.Outages first-run misses. The swap is detected if its sender checks; otherwise the
roster installs with the Sybil if at most b applicants are unchecked, and expires if more are.

Usage: python3 -I scripts/research/swap.py <outdir>
"""

import json
import math
import multiprocessing
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import n1000 as nk  # noqa: E402

N = 1000
CASES = {"lomax": 100.0, "exp": 4.0}
POLICIES = {"P1": 0, "H-5": 5, "H-10": 10, "H-20": 20, "FO": math.inf}
BUDGETS = (0, 2, 5, 10, 15, 20)
FO_EXTRA = (100, 250, 500)
EPOCHS = 200_000


def configs(n=N):
    """(policy, m, kind) triples, with m at most n."""
    out = []
    for p, b in POLICIES.items():
        ms = [m for m in BUDGETS if m <= b] if p != "P1" else [0, 5]
        if p == "FO":
            ms += list(FO_EXTRA)
        for m in ms:
            out.append((p, m, "dummy"))
        top = 5 if p == "P1" else (20 if p == "FO" else b)
        for m in sorted({0, top}):
            out.append((p, m, "real"))
    return [c for c in out if c[1] <= n]


def outcome(b, absent, swapped):
    """'success', 'detected' or 'expired' for one attempt."""
    if swapped not in absent:
        return "detected"
    return "success" if len(absent) <= b else "expired"


def pick(rng, n, bits, kind):
    """A uniformly chosen sender of the given kind (bit 1 = real)."""
    want = 1 if kind == "real" else 0
    while True:
        c = rng.randrange(n)
        if (bits >> c) & 1 == want:
            return c


def run_case(dist, seed, epochs=EPOCHS, n=N):
    d = CASES[dist]
    out = nk.Outages(n, dist, d, random.Random(f"{seed}/outages"), nk.WARMUP[dist])
    draws = random.Random(f"{seed}/cover")
    cfgs = configs(n)
    rngs = {c: random.Random(f"{seed}/{c[0]}/{c[1]}/{c[2]}") for c in cfgs}
    tally = {c: {"success": 0, "detected": 0, "expired": 0} for c in cfgs}
    honest_absent = 0
    for e in range(epochs):
        s = e * nk.T_EPOCH
        out.advance_to(s + d, s)
        misses = out.misses(s, d)
        honest_absent += len(misses)
        bits = draws.getrandbits(n)
        for c in cfgs:
            p, m, kind = c
            rng = rngs[c]
            absent = misses | set(rng.sample(range(n), m)) if m else misses
            swapped = pick(rng, n, bits, kind)
            tally[c][outcome(POLICIES[p], absent, swapped)] += 1
    rows = []
    for (p, m, kind), t in tally.items():
        ps, pd = t["success"] / epochs, t["detected"] / epochs
        rows.append({"policy": p, "m": m, "kind": kind, **t, "p_s": ps, "p_d": pd,
                     "k1_sybils_before_detection": ps / pd if pd else None,
                     "k2_discards_per_sybil": pd / ps if ps else None})
    return {"a": nk.a_formula(dist, d), "mean_honest_absent": honest_absent / epochs,
            "epochs": epochs, "rows": rows}


def main(outdir):
    with multiprocessing.Pool(len(CASES)) as pool:
        done = pool.starmap(run_case, [(dist, 95_000_000 + i) for i, dist in enumerate(CASES)])
    res = {"N": N, "cases": dict(zip(CASES, done))}
    with open(f"{outdir}/sh.json", "w") as f:
        json.dump(res, f, indent=1)
    for dist, c in res["cases"].items():
        print(f"{dist}: a(D) = {c['a']:.5f}, mean honest absent {c['mean_honest_absent']:.3f}")
        for r in c["rows"]:
            k1 = r["k1_sybils_before_detection"]
            k2 = r["k2_discards_per_sybil"]
            print(f"  {r['policy']:5s} m={r['m']:3d} {r['kind']:5s}  p_s {r['p_s']:.5f}"
                  f"  p_d {r['p_d']:.5f}  expired {r['expired']:6d}"
                  f"  K1 {k1 if k1 is None else round(k1, 5)}  K2 {k2 if k2 is None else round(k2, 1)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
