#!/usr/bin/env python3
"""Heavy-tailed correlated outages (docs/research/heavy-correlated-outages-study.md).

Research only. Python standard library only. The availability model is an assumption, not data.

As outages.py, but offline periods may be Lomax (alpha = 1.5, mean 1): "provider-heavy" makes
provider outages Lomax and individual ones exponential; "both-heavy" makes both Lomax. Each
process starts stationary, with a remaining offline period drawn from the equilibrium distribution.

Usage: python3 -I scripts/research/heavy.py <outdir>
"""

import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deadline as dl  # noqa: E402
import intersection as ix  # noqa: E402
import outages as ou  # noqa: E402

CASES = {"provider-heavy": ("lomax", "exp"), "both-heavy": ("lomax", "lomax"),
         "both-exp": ("exp", "exp")}
T_EPOCH = 100.0
D_ID = 10.0


class RecordedH(ou.Recorded):
    """ou.Recorded with exponential or Lomax offline periods and a stationary start."""

    def __init__(self, pi_off, dist, rng):
        self.rng, self.pi_off = rng, pi_off
        self.always_on = pi_off <= 0.0
        self.model = None if self.always_on else dl.Avail(dist, pi_off)
        online = self.always_on or rng.random() >= pi_off
        self.starts, self.online = [0.0], [online]
        if self.always_on:
            self.ends = [math.inf]
        else:
            self.ends = [self.model.on(rng) if online else self.model.off_residual(rng)]

    def _draw(self, online):
        return self.model.on(self.rng) if online else self.model.off(self.rng)


def population(n, groups, rho, case, rng):
    prov_dist, ind_dist = CASES[case]
    pi_i, pi_s = ou.shares(rho)
    providers = [RecordedH(pi_s, prov_dist, rng) for _ in range(groups)]
    return [ou.Principal(RecordedH(pi_i, ind_dist, rng), providers[c * groups // n])
            for c in range(n)]


def a_formula(dist, pi, d):
    return dl.Avail(dist, pi).a(d) if pi > 0 else 0.0


def hh1(samples=100_000, seed=40_000_000):
    rng = random.Random(seed)
    ds = (0.0, 1.0, 10.0, 100.0)
    misses = [0] * len(ds)
    for _ in range(samples):
        p = population(1, 1, 0.0, "both-heavy", rng)[0]
        w = p.first_online(0.0)
        for i, d in enumerate(ds):
            misses[i] += w > 0.0 and w >= d
    rows = []
    for d, k in zip(ds, misses):
        f = a_formula("lomax", 0.1, d)
        lo, hi = dl.interval99(f, samples)
        rows.append({"D": d, "formula": f, "observed": k / samples, "ci99": [lo, hi],
                     "inside": lo <= k / samples <= hi})
    return rows


def epoch(n, groups, rho, case, d, rng):
    """(runs, latency or None if capped, honest share excluded) under P1, as outages.epoch."""
    ps = population(n, groups, rho, case, rng)
    remaining = list(range(n))
    excluded = 0
    start = 0.0
    for run in range(1, dl.CAP_RUNS + 1):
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
    return dl.CAP_RUNS, None, excluded / n


def events(n, groups, rho, case, d):
    """The expected miss events per run, N a_i(D) + G a_s(D) (study §1.2)."""
    prov_dist, ind_dist = CASES[case]
    pi_i, pi_s = ou.shares(rho)
    return n * a_formula(ind_dist, pi_i, d) + groups * a_formula(prov_dist, pi_s, d)


def epochs(n, groups, rho, case, d, trials, seed):
    rng = random.Random(seed)
    runs, lats, shs, capped = [], [], [], 0
    for _ in range(trials):
        r, lat, sh = epoch(n, groups, rho, case, d, rng)
        runs.append(r)
        shs.append(sh)
        if lat is None:
            capped += 1
        else:
            lats.append(lat)
    return {"case": case, "rho": rho, "N": n, "G": groups, "D": d, "trials": trials,
            "events": events(n, groups, rho, case, d),
            "mean_runs": sum(runs) / trials, "max_runs": max(runs), "capped": capped,
            "mean_latency_uncapped": sum(lats) / len(lats) if lats else None,
            "mean_excluded_share": sum(shs) / trials, "max_excluded_share": max(shs),
            "epochs_excluding_10pct": sum(1 for s in shs if s >= 0.1)}


def hh2(trials=200):
    rows = []
    points = [("provider-heavy", 0.5), ("provider-heavy", 0.9), ("both-heavy", 0.0),
              ("both-heavy", 0.9)]
    for i, (case, rho) in enumerate(points):
        for j, d in enumerate((10.0, 100.0, 1000.0)):
            rows.append(epochs(1000, 10, rho, case, d, trials, 41_000_000 + 100 * i + j))
    return rows


def persistence(dist, epochs_n, seed, pi_s=0.09, t=T_EPOCH, d=D_ID):
    """P(excluded at epoch e+1 | excluded at e) for one provider; also the exclusion rate."""
    tl = dl.Timeline(dl.Avail(dist, pi_s), random.Random(seed))
    prev = False
    excl = both = 0
    for e in range(epochs_n):
        s = e * t
        now = tl.first_online(s) - s >= d
        excl += now
        both += prev and now
        prev = now
    return {"dist": dist, "epochs": epochs_n, "exclusion_rate": excl / epochs_n,
            "formula_rate": a_formula(dist, pi_s, d),
            "p_next_given_now": both / excl if excl else None, "excluded_epochs": excl}


def hh3(epochs_n=200_000):
    return [persistence("lomax", epochs_n, 42_000_000), persistence("exp", epochs_n, 42_100_000)]


def identify(case, rho, seed, cap, n=40, groups=4, rate=0.5, q=1.0, r=0.0):
    """(epochs to posterior 0.95 on T, epochs to group mass 0.95, mean share excluded)."""
    rng = random.Random(seed)
    ps = population(n, groups, rho, case, rng)
    size = n // groups
    logpost = [0.0] * n
    t_ind = t_grp = None
    excluded_total = 0
    for e in range(1, cap + 1):
        s = (e - 1) * T_EPOCH
        excluded = [p.first_online(s) - s >= D_ID for p in ps]
        excluded_total += sum(excluded)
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
    return t_ind, t_grp, excluded_total / (n * e)


def hh4(trials=200, cap=4000):
    rows = []
    for j, (case, rho) in enumerate((("provider-heavy", 0.9), ("both-heavy", 0.9),
                                     ("both-heavy", 0.0))):
        ind, grp, shares_ = [], [], []
        for t in range(trials):
            a, b, sh = identify(case, rho, 43_000_000 + 10_000 * j + t, cap)
            shares_.append(sh)
            if a is not None:
                ind.append(a)
            if b is not None:
                grp.append(b)
        rows.append({"case": case, "rho": rho, "trials": trials, "cap": cap, "T": T_EPOCH,
                     "D": D_ID, "identified": len(ind),
                     "median_epochs_target": ix.median_or_none(ind, trials),
                     "group_found": len(grp),
                     "median_epochs_group": ix.median_or_none(grp, trials),
                     "mean_excluded_share": sum(shares_) / trials})
    return rows


def main(outdir):
    out = {"hh1": hh1(), "hh2": hh2(), "hh3": hh3(), "hh4": hh4()}
    with open(f"{outdir}/hh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
