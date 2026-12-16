#!/usr/bin/env python3
"""Identification at N = 1,000 (docs/research/n1000-identification-study.md).

Research only. Python standard library only. The availability model is an assumption, not data.

Only offline periods of length >= D can cause a miss, so each principal's long outages are
modelled as a Poisson process with rate S(D) / c (c the mean on/off cycle) and lengths drawn from
the offline distribution conditioned on >= D. This reproduces a(D) exactly (study §1.1). The
superposition over N independent principals is one Poisson process of rate N S(D) / c with each
outage assigned to a principal uniformly at random.

Dummy cover at rate 0.5 and a perfect behaviour signal (q = 1, r = 0): T (principal 0) shows the
behaviour exactly when it is present and real. Two paired variants: first (the roster installs
after run 1) and all (after the last P1 run).

Usage: python3 -I scripts/research/n1000.py <outdir>
"""

import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intersection as ix  # noqa: E402

PI_OFF = 0.1
MU_ON = (1.0 - PI_OFF) / PI_OFF
CYCLE = MU_ON + 1.0
LAM = 0.5  # Lomax scale for mean 1 at alpha = 1.5
ALPHA = 1.5
T_EPOCH = 100.0
CAP_RUNS = 50


def survival(dist, d):
    return math.exp(-d) if dist == "exp" else (1.0 + d / LAM) ** (-ALPHA)


def mean_excess(dist, d):
    """E[L - d | L >= d]."""
    return 1.0 if dist == "exp" else (LAM + d) / (ALPHA - 1.0)


def a_formula(dist, d):
    return survival(dist, d) / CYCLE * mean_excess(dist, d)


def long_length(dist, d, rng):
    """An offline period length conditioned on >= d."""
    if dist == "exp":
        return d + rng.expovariate(1.0)
    u = 1.0 - rng.random()
    return (LAM + d) * u ** (-1.0 / ALPHA) - LAM


class Outages:
    """Long outages of N principals, generated in time order, with the active ones kept."""

    def __init__(self, n, dist, d, rng, warmup):
        self.n, self.dist, self.d, self.rng = n, dist, d, rng
        self.rate = n * survival(dist, d) / CYCLE
        self.t = -warmup
        self.active = []  # (principal, start, end)
        self._next = self.t + rng.expovariate(self.rate)

    def advance_to(self, until, prune_before):
        """Generates every outage starting at or before `until`, and drops those that ended
        before `prune_before`."""
        while self._next <= until:
            p = self.rng.randrange(self.n)
            self.active.append((p, self._next, self._next + long_length(self.dist, self.d, self.rng)))
            self._next += self.rng.expovariate(self.rate)
        self.active = [o for o in self.active if o[2] >= prune_before]

    def misses(self, t, d):
        """Principals offline throughout [t, t + d): an outage with start <= t <= end - d."""
        return {p for p, s, e in self.active if s <= t <= e - d}


def epoch(out, s, d):
    """(first-run excluded set, all-runs excluded set or None if capped, runs)."""
    out.advance_to(s + CAP_RUNS * d, s)
    excluded = set()
    first = None
    for run in range(1, CAP_RUNS + 1):
        t = s + (run - 1) * d
        missed = out.misses(t, d) - excluded
        if first is None:
            first = set(missed)
        if not missed:
            return first, excluded, run
        excluded |= missed
    return first, None, CAP_RUNS


class Scorer:
    """Log-posterior over principals: a common term plus a per-principal correction for the
    epochs in which the principal was excluded (only those are stored)."""

    def __init__(self, n):
        self.n = n
        self.corr = {}
        self.cache = {}
        self.t_ind = None
        self.excluded_total = 0
        self.observed = 0

    def add(self, excluded, bits):
        self.observed += 1
        self.excluded_total += len(excluded)
        mask = 0
        for p in excluded:
            mask |= 1 << p
        present_bits = bits & ~mask
        n_real = bin(present_bits).count("1")
        m = 1 if (present_bits & 1) else 0  # T present and real
        key = (self.n - len(excluded), n_real, m)
        if key not in self.cache:
            l_in, l_out = ix.exclusion_likelihoods(key[0], 0.5, n_real, m, 1.0, 0.0)
            self.cache[key] = (ix.log_or_neg_inf(l_in), ix.log_or_neg_inf(l_out))
        a, b = self.cache[key]
        if a == -math.inf:
            # Every present principal is ruled out (possible only when all present are real and
            # m = 0, so only at small N). The common term cannot absorb -inf, so write it out.
            for c in range(self.n):
                if c in excluded:
                    self.corr[c] = self.corr.get(c, 0.0) + b
                else:
                    self.corr[c] = -math.inf
            return
        for p in excluded:
            self.corr[p] = self.corr.get(p, 0.0) + (b - a)

    def posterior_t(self):
        vals = list(self.corr.values())
        top = max(vals + [0.0])
        zeros = self.n - len(vals)
        total = zeros * math.exp(-top) + sum(math.exp(v - top) for v in vals if v != -math.inf)
        ct = self.corr.get(0, 0.0)
        return 0.0 if ct == -math.inf else math.exp(ct - top) / total


def paired(n, dist, d, seed, cap, check_every, warmup):
    rng_out = random.Random(f"{seed}/outages")
    draws = random.Random(f"{seed}/cover")
    out = Outages(n, dist, d, rng_out, warmup)
    first, every = Scorer(n), Scorer(n)
    runs_total = capped = 0
    for e in range(1, cap + 1):
        s = (e - 1) * T_EPOCH
        x1, xall, runs = epoch(out, s, d)
        runs_total += runs
        bits = draws.getrandbits(n)
        if first.t_ind is None:
            first.add(x1, bits)
        if every.t_ind is None:
            if xall is None:
                capped += 1
            else:
                every.add(xall, bits)
        if e % check_every == 0:
            if first.t_ind is None and first.posterior_t() >= 0.95:
                first.t_ind = e
            if every.t_ind is None and every.posterior_t() >= 0.95:
                every.t_ind = e
            if first.t_ind is not None and every.t_ind is not None:
                break
    share = lambda sc: sc.excluded_total / (n * sc.observed) if sc.observed else None  # noqa: E731
    return {"first": (first.t_ind, share(first)), "all": (every.t_ind, share(every)),
            "mean_runs": runs_total / e, "capped": capped}


def run_case(n, dist, d, trials, cap, check_every, seed0, warmup):
    res = [paired(n, dist, d, seed0 + t, cap, check_every, warmup) for t in range(trials)]
    out = {"N": n, "dist": dist, "D": d, "a": a_formula(dist, d), "trials": trials, "cap": cap,
           "check_every": check_every}
    pred = math.log(20 * n)
    for v in ("first", "all"):
        ts = [x[v][0] for x in res if x[v][0] is not None]
        sh = sum(x[v][1] for x in res) / trials
        med = ix.median_or_none(ts, trials)
        out[v] = {"identified": len(ts), "median_epochs": med, "mean_excluded_share": sh,
                  "ln20N_over_s": pred / sh, "median_over_prediction": med / (pred / sh) if med else None}
    inf = float("inf")
    out["all_no_later"] = sum(1 for x in res if (x["all"][0] or inf) <= (x["first"][0] or inf)) / trials
    mf, ma = out["first"]["median_epochs"], out["all"]["median_epochs"]
    out["median_ratio_first_over_all"] = mf / ma if mf and ma else None
    out["share_ratio_all_over_first"] = out["all"]["mean_excluded_share"] / out["first"]["mean_excluded_share"]
    out["mean_runs"] = sum(x["mean_runs"] for x in res) / trials
    out["capped_epochs"] = sum(x["capped"] for x in res)
    return out


def epoch_stats(n, dist, d, epochs_n, seed, warmup):
    """Mean runs and excluded share per epoch, for NH1(b)."""
    out = Outages(n, dist, d, random.Random(f"{seed}/epochs"), warmup)
    runs, shares, capped = [], [], 0
    for e in range(epochs_n):
        _, xall, r = epoch(out, e * T_EPOCH, d)
        runs.append(r)
        if xall is None:
            capped += 1
        else:
            shares.append(len(xall) / n)
    return {"N": n, "dist": dist, "D": d, "epochs": epochs_n, "mean_runs": sum(runs) / epochs_n,
            "mean_excluded_share": sum(shares) / len(shares) if shares else None, "capped": capped}


WARMUP = {"exp": 1_000.0, "lomax": 1_000_000.0}


def nh1():
    a = run_case(40, "lomax", 10.0, 200, 4000, 1, 60_000_000, WARMUP["lomax"])
    b = [epoch_stats(1000, "lomax", 100.0, 1000, 61_000_000, WARMUP["lomax"]),
         epoch_stats(1000, "exp", 4.0, 1000, 61_100_000, WARMUP["exp"])]
    return {"n40": a, "n1000_epochs": b,
            "reference": {"n40_first": 386.5, "n40_all": 308.5,
                          "lomax_D100": {"mean_runs": 7.51, "share": 0.02062},
                          "exp_D4": {"mean_runs": 6.07, "share": 0.0105}}}


def nh2(trials=100, cap=20_000):
    return [run_case(1000, "lomax", 100.0, trials, cap, 10, 62_000_000, WARMUP["lomax"]),
            run_case(1000, "exp", 4.0, trials, cap, 10, 62_100_000, WARMUP["exp"])]


def main(outdir):
    out = {"nh1": nh1(), "nh2": nh2()}
    with open(f"{outdir}/nh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
