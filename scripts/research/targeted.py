#!/usr/bin/env python3
"""The target's episode rate and its rivals' (docs/research/target-episode-rate-study.md).

Research only. Python standard library only.

As fresh.py, but the target T (principal 0) has its own exclusion chain with persistence p_t,
separate from the rivals' persistence p_r, and T's exclusion can be suppressed before an epoch W
(W = None: never suppressed; W = inf: never excluded).

Usage: python3 -I scripts/research/targeted.py <outdir>
"""

import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fresh as fr  # noqa: E402
import intersection as ix  # noqa: E402
import n1000 as nk  # noqa: E402

N = fr.N
S = fr.S

CONFIGS = {
    "A": {"p_r": 0.0, "p_t": 0.99, "W": None},
    "B": {"p_r": 0.99, "p_t": 0.0, "W": None},
    "C": {"p_r": 0.99, "p_t": 0.99, "W": None},
    "D": {"p_r": 0.0, "p_t": 0.0, "W": math.inf},
    "E": {"p_r": 0.99, "p_t": 0.0, "W": 2000},
}


def trial(p_r, p_t, w, seed, cap=20_000, check_every=10, n=N, s=S):
    rivals = fr.MarkovExclusion(n, s, p_r, random.Random(f"{seed}/rivals"))
    target = fr.MarkovExclusion(1, s, p_t, random.Random(f"{seed}/target"))
    draws = random.Random(f"{seed}/cover")
    sc = nk.Scorer(n)
    t_excluded = 0
    for e in range(1, cap + 1):
        r_set, _ = rivals.step()
        t_set, _ = target.step()
        excluded = set(r_set)
        excluded.discard(0)
        if t_set and (w is None or e > w):
            excluded.add(0)
            t_excluded += 1
        sc.add(excluded, draws.getrandbits(n))
        if e % check_every == 0 and sc.posterior_t() >= 0.95:
            return {"epochs": e, "target_excluded_epochs": t_excluded}
    return {"epochs": None, "target_excluded_epochs": t_excluded}


def run(trials=100, seed0=80_000_000):
    out = {"N": N, "s": S, "configs": {}}
    for i, (name, c) in enumerate(CONFIGS.items()):
        res = [trial(c["p_r"], c["p_t"], c["W"], seed0 + 1000 * i + t) for t in range(trials)]
        ts = [r["epochs"] for r in res if r["epochs"] is not None]
        out["configs"][name] = {
            "p_r": c["p_r"], "p_t": c["p_t"], "W": None if c["W"] is None else str(c["W"]),
            "trials": trials, "identified": len(ts),
            "median_epochs": ix.median_or_none(ts, trials),
            "min_epochs": min(ts) if ts else None, "max_epochs": max(ts) if ts else None,
            "identified_with_target_never_excluded": sum(
                1 for r in res if r["epochs"] is not None and r["target_excluded_epochs"] == 0)}
    return out


def main(outdir):
    out = run()
    with open(f"{outdir}/eh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
