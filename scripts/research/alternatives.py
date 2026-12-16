#!/usr/bin/env python3
"""Alternatives to excluding non-checkers (docs/research/exclusion-alternatives-study.md).

Research only. Python standard library only.

H-b: a run installs if at most b of its applicants are unchecked; otherwise every unchecked
applicant is excluded and the epoch is re-run (P1 is H-0, fail open FO is H-inf). Outages, the
posterior and the epoch timing are n1000.py's. Every policy and scenario in a trial sees the same
outages and cover draws.

Usage: python3 -I scripts/research/alternatives.py <outdir>
"""

import json
import math
import multiprocessing
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intersection as ix  # noqa: E402
import n1000 as nk  # noqa: E402

N = 1000
CASES = {"lomax": 100.0, "exp": 4.0}
POLICIES = {"P1": 0, "H-5": 5, "H-10": 10, "H-20": 20, "FO": math.inf}
HYBRIDS = ("H-5", "H-10", "H-20")
K = math.log2(19 * (N - 1))


def install(misses_of_run, b, forced):
    """One epoch under H-b. misses_of_run(r) gives run r's honest non-checkers; forced
    principals never check. Returns (excluded set or None if capped, runs, unchecked at install)."""
    excluded = set()
    for run in range(nk.CAP_RUNS):
        unchecked = (misses_of_run(run) | forced) - excluded
        if len(unchecked) <= b:
            return excluded, run + 1, len(unchecked)
        excluded |= unchecked
    return None, nk.CAP_RUNS, None


class Track:
    """One (scenario, policy): its scorer and its per-epoch statistics."""

    def __init__(self, n):
        self.sc = nk.Scorer(n)
        self.t_ind = None
        self.epochs = self.fallback = self.capped = self.runs = 0
        self.unchecked_total = self.unchecked_max = 0
        self.excluded_total = 0

    def add(self, result, bits, e, check):
        excluded, runs, unchecked = result
        self.epochs += 1
        self.runs += runs
        if excluded is None:
            self.capped += 1
            return
        if excluded:
            self.fallback += 1
            self.excluded_total += len(excluded)
        self.unchecked_total += unchecked
        self.unchecked_max = max(self.unchecked_max, unchecked)
        if self.t_ind is None:
            if excluded:
                self.sc.add(excluded, bits)
            if check and self.sc.posterior_t() >= 0.95:
                self.t_ind = e

    def summary(self):
        installed = self.epochs - self.capped
        return {"t_ind": self.t_ind, "epochs": self.epochs, "fallback": self.fallback,
                "capped": self.capped, "runs": self.runs, "unchecked_total": self.unchecked_total,
                "installed": installed, "unchecked_max": self.unchecked_max,
                "excluded_total": self.excluded_total}


def trial(args):
    dist, seed, cap, check_every, n = args
    d = CASES[dist]
    out = nk.Outages(n, dist, d, random.Random(f"{seed}/outages"), nk.WARMUP[dist])
    draws = random.Random(f"{seed}/cover")
    decoy_rng = random.Random(f"{seed}/decoys")
    corrupt_rng = random.Random(f"{seed}/corrupt")
    corrupt = {h: set(corrupt_rng.sample(range(1, n), POLICIES[h] + 1)) for h in HYBRIDS}
    tracks = {}
    for p in POLICIES:
        tracks[("passive", p)] = Track(n)
        tracks[("single", p)] = Track(n)
    for h in HYBRIDS:
        tracks[("decoys", h)] = Track(n)
        tracks[("corrupt", h)] = Track(n)
    target = {0}
    for e in range(1, cap + 1):
        s = (e - 1) * nk.T_EPOCH
        out.advance_to(s + nk.CAP_RUNS * d, s)
        cache = {}

        def misses_of_run(r):
            if r not in cache:
                cache[r] = out.misses(s + r * d, d)
            return cache[r]

        bits = draws.getrandbits(n)
        check = e % check_every == 0
        for p, b in POLICIES.items():
            tracks[("passive", p)].add(install(misses_of_run, b, set()), bits, e, check)
            tracks[("single", p)].add(install(misses_of_run, b, target), bits, e, check)
        for h in HYBRIDS:
            b = POLICIES[h]
            decoys = set(decoy_rng.sample(range(1, n), b))
            tracks[("decoys", h)].add(install(misses_of_run, b, target | decoys), bits, e, check)
            tracks[("corrupt", h)].add(install(misses_of_run, b, corrupt[h]), bits, e, check)
    return {f"{k[0]}/{k[1]}": t.summary() for k, t in tracks.items()}


def aggregate(results, trials):
    out = {}
    for key in results[0]:
        rs = [r[key] for r in results]
        ts = [r["t_ind"] for r in rs if r["t_ind"] is not None]
        epochs = sum(r["epochs"] for r in rs)
        installed = sum(r["installed"] for r in rs)
        out[key] = {
            "identified": len(ts), "median_epochs": ix.median_or_none(ts, trials),
            "fallback_rate": sum(r["fallback"] for r in rs) / epochs,
            "capped_epochs": sum(r["capped"] for r in rs),
            "mean_runs": sum(r["runs"] for r in rs) / epochs,
            "mean_unchecked_installed": sum(r["unchecked_total"] for r in rs) / installed,
            "max_unchecked_installed": max(r["unchecked_max"] for r in rs),
            "excluded_share": sum(r["excluded_total"] for r in rs) / (N * epochs)}
    return out


def run(trials=100, cap=20_000, check_every=10, seed0=90_000_000, processes=None):
    out = {"N": N, "k": K, "a": {dist: nk.a_formula(dist, d) for dist, d in CASES.items()},
           "trials": trials, "cap": cap, "cases": {}}
    with multiprocessing.Pool(processes) as pool:
        for i, dist in enumerate(CASES):
            jobs = [(dist, seed0 + 1000 * i + t, cap, check_every, N) for t in range(trials)]
            out["cases"][dist] = aggregate(pool.map(trial, jobs), trials)
    return out


def main(outdir):
    out = run()
    with open(f"{outdir}/ah.json", "w") as f:
        json.dump(out, f, indent=1)
    for dist, case in out["cases"].items():
        print(f"{dist}: a(D) = {out['a'][dist]:.5f}, N a = {N * out['a'][dist]:.2f}")
        for key, r in case.items():
            print(f"  {key:14s} identified {r['identified']:3d}  median {r['median_epochs']}"
                  f"  fallback {r['fallback_rate']:.5f}  unchecked {r['mean_unchecked_installed']:.3f}"
                  f" (max {r['max_unchecked_installed']})  excluded {r['excluded_share']:.5f}"
                  f"  runs {r['mean_runs']:.3f}  capped {r['capped_epochs']}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
