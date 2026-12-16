#!/usr/bin/env python3
"""Correlated outages and the check window (docs/research/correlated-outages-study.md).

Research only. Python standard library only. The availability model is an assumption, not data.

A principal is online when its own on/off process and its provider's are both online. Both have
exponential online and offline periods; the mean offline period is 1, the time unit. The total
offline share is 0.1, and rho of it comes from the provider: pi_s = 0.1 rho, and
(1 - pi_i)(1 - pi_s) = 0.9.

Usage: python3 -I scripts/research/outages.py <outdir>
"""

import bisect
import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deadline as dl  # noqa: E402
import intersection as ix  # noqa: E402

PI_OFF = 0.1
CAP_RUNS = dl.CAP_RUNS


def shares(rho):
    """(pi_i, pi_s): the individual and provider offline shares for total PI_OFF."""
    pi_s = PI_OFF * rho
    pi_i = 1.0 - (1.0 - PI_OFF) / (1.0 - pi_s)
    return pi_i, pi_s


class Recorded:
    """An exponential on/off process from a stationary start at time 0, queryable at any t >= 0
    in any order (a provider is queried by many principals)."""

    def __init__(self, pi_off, rng):
        self.pi_off, self.rng = pi_off, rng
        self.mu_on = (1.0 - pi_off) / pi_off if pi_off > 0 else math.inf
        online = pi_off <= 0 or rng.random() >= pi_off
        self.starts = [0.0]  # starts[k] begins period k
        self.online = [online]
        self.ends = [self._draw(online)]

    def _draw(self, online):
        if online:
            return math.inf if self.mu_on == math.inf else self.rng.expovariate(1.0 / self.mu_on)
        return self.rng.expovariate(1.0)

    def _extend_to(self, t):
        while self.ends[-1] <= t:
            s = self.ends[-1]
            on = not self.online[-1]
            self.starts.append(s)
            self.online.append(on)
            self.ends.append(s + self._draw(on))

    def first_online(self, t):
        self._extend_to(t)
        k = bisect.bisect_right(self.starts, t) - 1
        return t if self.online[k] else self.ends[k]


class Principal:
    """Online when both its own process and its provider's are online."""

    def __init__(self, own, provider):
        self.own, self.provider = own, provider

    def first_online(self, t):
        while True:
            t1 = self.own.first_online(t)
            t2 = self.provider.first_online(t1)
            if t2 == t1:
                return t1
            t = t2


def population(n, groups, rho, rng):
    pi_i, pi_s = shares(rho)
    providers = [Recorded(pi_s, rng) for _ in range(groups)]
    return [Principal(Recorded(pi_i, rng), providers[c * groups // n]) for c in range(n)]


def miss_rate(rho, ds, samples, seed, groups=10, per_group=10):
    """Marginal a(d): the share of principals whose first online time is at or after d."""
    rng = random.Random(seed)
    misses = [0] * len(ds)
    total = 0
    n = groups * per_group
    for _ in range(samples // n):
        for p in population(n, groups, rho, rng):
            w = p.first_online(0.0)
            total += 1
            for i, d in enumerate(ds):
                misses[i] += w > 0.0 and w >= d
    rows = []
    for d, k in zip(ds, misses):
        f = PI_OFF * math.exp(-d)
        lo, hi = dl.interval99(f, total)
        rows.append({"rho": rho, "D": d, "formula": f, "observed": k / total, "ci99": [lo, hi],
                     "inside": lo <= k / total <= hi, "rel_err": k / total / f - 1.0})
    return rows


def epoch(n, groups, rho, d, rng):
    """(runs, latency or None if capped, honest share excluded) under P1."""
    ps = population(n, groups, rho, rng)
    remaining = list(range(n))
    excluded = 0
    start = 0.0
    for run in range(1, CAP_RUNS + 1):
        missed, last = [], 0.0
        for i in remaining:
            w = ps[i].first_online(start) - start
            if w >= d:
                missed.append(i)
            else:
                last = max(last, w)
        if not missed:
            return run, start + last, excluded / n
        excluded += len(missed)
        gone = set(missed)
        remaining = [i for i in remaining if i not in gone]
        start += d
    return CAP_RUNS, None, excluded / n


def epochs(n, groups, rho, d, trials, seed):
    rng = random.Random(seed)
    runs, lats, shs, capped = [], [], [], 0
    for _ in range(trials):
        r, lat, sh = epoch(n, groups, rho, d, rng)
        runs.append(r)
        shs.append(sh)
        if lat is None:
            capped += 1
        else:
            lats.append(lat)
    shs_sorted = sorted(shs)
    return {"rho": rho, "N": n, "G": groups, "D": d, "trials": trials,
            "mean_runs": sum(runs) / trials, "max_runs": max(runs), "capped": capped,
            "mean_latency_uncapped": sum(lats) / len(lats) if lats else None,
            "mean_excluded_share": sum(shs) / trials,
            "p99_excluded_share": shs_sorted[min(trials - 1, int(0.99 * trials))],
            "max_excluded_share": shs_sorted[-1],
            "epochs_excluding_10pct": sum(1 for s in shs if s >= 0.1)}


# ─────────────── identification with grouped exclusion (Q3) ───────────────

def group_rates(rho, a=0.1):
    a_g = a * rho
    a_i = 1.0 - (1.0 - a) / (1.0 - a_g)
    return a_g, a_i


def identify(n, groups, rho, seed, cap, rate=0.5, q=1.0, r=0.0):
    """(epochs until posterior on T >= 0.95, epochs until T's group mass >= 0.95)."""
    rng = random.Random(seed)
    a_g, a_i = group_rates(rho)
    size = n // groups
    logpost = [0.0] * n
    t_ind = t_grp = None
    for e in range(1, cap + 1):
        g_out = [rng.random() < a_g for _ in range(groups)]
        excluded = [g_out[c // size] or rng.random() < a_i for c in range(n)]
        nn = m = 0
        for c in range(n):
            if not excluded[c] and rng.random() < rate:
                nn += 1
                m += rng.random() < (q if c == 0 else r)
        l_in, l_out = ix.exclusion_likelihoods(n - sum(excluded), rate, nn, m, q, r)
        a, b = ix.log_or_neg_inf(l_in), ix.log_or_neg_inf(l_out)
        for c in range(n):
            logpost[c] += b if excluded[c] else a
        post = ix.normalise(logpost)
        if t_grp is None and sum(post[:size]) >= 0.95:
            t_grp = e
        if t_ind is None and post[0] >= 0.95:
            t_ind = e
        if t_ind is not None and t_grp is not None:
            break
    return t_ind, t_grp


# ───────────────────────────── experiments ─────────────────────────────

def oh1():
    return miss_rate(0.0, (0.0, 1.0, 2.0, 4.0), 40_000, 30_000_000)


def oh2():
    return miss_rate(0.5, (1.0, 2.0, 4.0), 40_000, 31_000_000) + \
        miss_rate(0.9, (1.0, 2.0, 4.0), 40_000, 31_500_000)


def oh3(trials=200):
    rows = []
    for i, d in enumerate((2.0, 4.0, 8.0)):
        for j, rho in enumerate((0.0, 0.5, 0.9)):
            rows.append(epochs(1000, 10, rho, d, trials, 32_000_000 + 100 * i + j))
    return rows


def oh4(trials=1000):
    return [epochs(1000, 10, rho, 4.0, trials, 33_000_000 + j) for j, rho in enumerate((0.0, 0.9))]


def oh5(trials=200, cap=4000):
    rows = []
    for j, rho in enumerate((0.0, 0.5, 0.9)):
        ind, grp = [], []
        for t in range(trials):
            a, b = identify(40, 4, rho, 34_000_000 + 10_000 * j + t, cap)
            if a is not None:
                ind.append(a)
            if b is not None:
                grp.append(b)
        a_g, a_i = group_rates(rho)
        rows.append({"rho": rho, "a_g": a_g, "a_i": a_i, "trials": trials, "cap": cap,
                     "identified": len(ind), "median_epochs_target": ix.median_or_none(ind, trials),
                     "group_found": len(grp), "median_epochs_group": ix.median_or_none(grp, trials)})
    return rows


def main(outdir):
    out = {"oh1": oh1(), "oh2": oh2(), "oh3": oh3(), "oh4": oh4(), "oh5": oh5()}
    with open(f"{outdir}/oh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
