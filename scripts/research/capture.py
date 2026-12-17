#!/usr/bin/env python3
"""Cascade capture through deadline removal (docs/research/withheld-lists-study.md WH5).

Research only. Python standard library only.

A pool of M mixes, c corrupt, in a random order. The cascade is the first `cascade` of them, and
replacements come from the rest in order. In each run the adversary denies one honest mix in the
cascade past its publication deadline. Under T-remove that mix is removed and the next in the
order replaces it; under T-stall nothing changes. A cascade of only corrupt mixes is captured.

Usage: python3 -I scripts/research/capture.py <outdir>
"""

import json
import random
import statistics
import sys

M = 100
C = 10
CASCADE = 3
TRIALS = 10_000
RUN_CAP = 1_000


def trial(rng, policy, m=M, c=C, cascade=CASCADE, run_cap=RUN_CAP):
    """Forced removals until capture, or None if not captured within run_cap runs."""
    order = list(range(m))
    rng.shuffle(order)  # ids below c are corrupt
    active = order[:cascade]
    queue = order[cascade:]
    removals = 0
    for _ in range(run_cap):
        honest = [x for x in active if x >= c]
        if not honest:
            return removals
        if policy == "T-stall":
            continue  # the denied mix stays; the run stalls
        if not queue:
            return None  # halted: no replacement left
        victim = rng.choice(honest)
        active[active.index(victim)] = queue.pop(0)
        removals += 1
    return None


def run(trials=TRIALS, seed=98_000_000):
    out = {"M": M, "c": C, "cascade": CASCADE, "trials": trials,
           "predicted_mean_removals": CASCADE * (M + 1) / (C + 1) - CASCADE}
    for policy in ("T-remove", "T-stall"):
        rng = random.Random(f"{seed}/{policy}")
        res = [trial(rng, policy) for _ in range(trials)]
        got = [r for r in res if r is not None]
        out[policy] = {"captured": len(got),
                       "mean_removals": statistics.mean(got) if got else None,
                       "median_removals": statistics.median(got) if got else None,
                       "p90_removals": sorted(got)[int(0.9 * len(got))] if got else None,
                       "captured_with_no_removal": sum(1 for r in got if r == 0)}
    return out


def main(outdir):
    out = run()
    with open(f"{outdir}/wh5.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
