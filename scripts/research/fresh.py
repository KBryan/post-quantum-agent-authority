#!/usr/bin/env python3
"""Fresh and repeated exclusions (docs/research/fresh-exclusions-study.md).

Research only. Python standard library only.

Each principal's exclusion is a two-state Markov chain over epochs, with stationary probability s
and persistence p = P(excluded next | excluded now); it enters with probability s (1 - p) / (1 - s).
The excluded share is s whatever p is. Dummy cover at rate 0.5 and a perfect behaviour signal; T is
principal 0. Scoring is n1000.Scorer.

Usage: python3 -I scripts/research/fresh.py <outdir>
"""

import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intersection as ix  # noqa: E402
import n1000 as nk  # noqa: E402

N = 1000
S = 0.02
PS = (0.0, 0.5, 0.9, 0.97, 0.99)


class MarkovExclusion:
    def __init__(self, n, s, p, rng):
        self.n, self.s, self.p, self.rng = n, s, p, rng
        self.q_in = s * (1.0 - p) / (1.0 - s)
        self.excluded = {c for c in range(n) if rng.random() < s}  # stationary start
        self.log_out = math.log(1.0 - self.q_in) if 0.0 < self.q_in < 1.0 else None

    def step(self):
        """Moves one epoch on; returns the new excluded set and how many entered fresh."""
        rng = self.rng
        stay = {c for c in self.excluded if rng.random() < self.p}
        fresh = set()
        if self.log_out is not None:
            # Every position not excluded now enters with probability q_in: geometric skipping.
            pos = -1
            while True:
                pos += 1 + int(math.log(1.0 - rng.random()) / self.log_out)
                if pos >= self.n:
                    break
                if pos not in self.excluded:
                    fresh.add(pos)
        elif self.q_in >= 1.0:
            fresh = set(range(self.n)) - self.excluded
        self.excluded = stay | fresh
        return self.excluded, len(fresh)


def trial(p, seed, cap=20_000, check_every=10, n=N, s=S):
    ex = MarkovExclusion(n, s, p, random.Random(f"{seed}/exclusion"))
    draws = random.Random(f"{seed}/cover")
    sc = nk.Scorer(n)
    total = fresh_total = 0
    for e in range(1, cap + 1):
        excluded, fresh = ex.step()
        total += len(excluded)
        fresh_total += fresh
        sc.add(excluded, draws.getrandbits(n))
        if e % check_every == 0 and sc.posterior_t() >= 0.95:
            ruled_out = sum(1 for c, v in sc.corr.items() if c != 0 and v == -math.inf)
            return {"epochs": e, "ruled_out": ruled_out,
                    "share": total / (n * e), "fresh_share": fresh_total / max(total, 1)}
    return {"epochs": None, "ruled_out": None, "share": total / (n * cap),
            "fresh_share": fresh_total / max(total, 1)}


def run(trials=100, seed0=70_000_000):
    rows = []
    for i, p in enumerate(PS):
        res = [trial(p, seed0 + 1000 * i + t) for t in range(trials)]
        ts = [r["epochs"] for r in res if r["epochs"] is not None]
        ro = [r["ruled_out"] for r in res if r["ruled_out"] is not None]
        rows.append({"p": p, "trials": trials, "identified": len(ts),
                     "median_epochs": ix.median_or_none(ts, trials),
                     "mean_ruled_out_at_identification": sum(ro) / len(ro) if ro else None,
                     "mean_share": sum(r["share"] for r in res) / trials,
                     "mean_fresh_fraction": sum(r["fresh_share"] for r in res) / trials,
                     "rival_elimination_rate": 0.5 * S * (1 - p) / (1 - 0.5 * p)})
    base = rows[0]["median_epochs"]
    for r in rows:
        r["ratio_to_p0"] = r["median_epochs"] / base if r["median_epochs"] and base else None
    return {"N": N, "s": S, "ln20N_over_s": math.log(20 * N) / S,
            "k_over_s": math.log2(19 * (N - 1)) / S, "rows": rows}


def main(outdir):
    out = run()
    with open(f"{outdir}/fh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
