#!/usr/bin/env python3
"""Identification from re-run exclusions (docs/research/rerun-identification-study.md).

Research only. Python standard library only. The availability model is an assumption, not data.

The world of heavy.py, with each epoch's registration re-run under P1 until a run has no
non-checker. Two variants share every outage and every cover draw of a trial:
  first: the roster installs after the first run, minus its non-checkers (heavy.py HH4);
  all:   the roster installs after the last run, minus the non-checkers of every run.

Usage: python3 -I scripts/research/rerun.py <outdir>
"""

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import heavy as hv  # noqa: E402
import intersection as ix  # noqa: E402
import outages as ou  # noqa: E402

CAP_RUNS = 50
T_EPOCH = hv.T_EPOCH


def world(n, groups, rho, case, seed):
    """Principals whose processes each have their own seeded stream, so the outages do not
    depend on the order or number of queries."""
    prov_dist, ind_dist = hv.CASES[case]
    pi_i, pi_s = ou.shares(rho)
    providers = [hv.RecordedH(pi_s, prov_dist, random.Random(f"{seed}/provider/{g}"))
                 for g in range(groups)]
    return [ou.Principal(hv.RecordedH(pi_i, ind_dist, random.Random(f"{seed}/own/{c}")),
                         providers[c * groups // n]) for c in range(n)]


def epoch_exclusions(ps, s, d):
    """(first-run excluded, all-runs excluded or None if the cap was reached, runs)."""
    n = len(ps)
    remaining = list(range(n))
    excluded = [False] * n
    first = None
    for run in range(1, CAP_RUNS + 1):
        start = s + (run - 1) * d
        missed = [i for i in remaining if ps[i].first_online(start) - start >= d]
        if first is None:
            first = [False] * n
            for i in missed:
                first[i] = True
        if not missed:
            return first, excluded, run
        for i in missed:
            excluded[i] = True
        gone = set(missed)
        remaining = [i for i in remaining if i not in gone]
    return first, None, CAP_RUNS


class Scorer:
    def __init__(self, n, size, rate, q, r):
        self.n, self.size, self.rate, self.q, self.r = n, size, rate, q, r
        self.logpost = [0.0] * n
        self.t_ind = self.t_grp = None
        self.excluded_total = 0
        self.epochs = 0

    def add(self, e, excluded, u_real, u_b):
        self.epochs += 1
        if excluded is None:  # no roster installed: nothing observed
            return
        self.excluded_total += sum(excluded)
        nn = m = 0
        for c in range(self.n):
            if not excluded[c] and u_real[c] < self.rate:
                nn += 1
                m += u_b[c] < (self.q if c == 0 else self.r)
        l_in, l_out = ix.exclusion_likelihoods(self.n - sum(excluded), self.rate, nn, m, self.q, self.r)
        a, b = ix.log_or_neg_inf(l_in), ix.log_or_neg_inf(l_out)
        for c in range(self.n):
            self.logpost[c] += b if excluded[c] else a
        post = ix.normalise(self.logpost)
        if self.t_grp is None and sum(post[:self.size]) >= 0.95:
            self.t_grp = e
        if self.t_ind is None and post[0] >= 0.95:
            self.t_ind = e

    def done(self):
        return self.t_ind is not None and self.t_grp is not None


def paired(case, rho, d, seed, cap, n=40, groups=4, rate=0.5, q=1.0, r=0.0):
    ps = world(n, groups, rho, case, seed)
    draws = random.Random(f"{seed}/cover")
    first, every = Scorer(n, n // groups, rate, q, r), Scorer(n, n // groups, rate, q, r)
    runs_total = capped = 0
    for e in range(1, cap + 1):
        s = (e - 1) * T_EPOCH
        x1, xall, runs = epoch_exclusions(ps, s, d)
        runs_total += runs
        capped += xall is None
        u_real = [draws.random() for _ in range(n)]
        u_b = [draws.random() for _ in range(n)]
        if not first.done():
            first.add(e, x1, u_real, u_b)
        if not every.done():
            every.add(e, xall, u_real, u_b)
        if first.done() and every.done():
            break
    return {"first": (first.t_ind, first.t_grp, first.excluded_total / (n * first.epochs)),
            "all": (every.t_ind, every.t_grp, every.excluded_total / (n * every.epochs)),
            "mean_runs": runs_total / e, "capped_epochs": capped}


CASE_LIST = (("both-heavy", 0.0, 10.0), ("both-heavy", 0.9, 10.0),
             ("provider-heavy", 0.9, 10.0), ("both-exp", 0.0, 1.0))


def run_case(case, rho, d, trials, cap, seed0):
    res = [paired(case, rho, d, seed0 + t, cap) for t in range(trials)]
    out = {"case": case, "rho": rho, "D": d, "trials": trials, "cap": cap}
    for v in ("first", "all"):
        ind = [x[v][0] for x in res if x[v][0] is not None]
        grp = [x[v][1] for x in res if x[v][1] is not None]
        out[v] = {"identified": len(ind), "median_epochs_target": ix.median_or_none(ind, trials),
                  "group_found": len(grp), "median_epochs_group": ix.median_or_none(grp, trials),
                  "mean_excluded_share": sum(x[v][2] for x in res) / trials}
    inf = float("inf")
    out["all_no_later_than_first"] = sum(
        1 for x in res if (x["all"][0] or inf) <= (x["first"][0] or inf)) / trials
    out["mean_runs_per_epoch"] = sum(x["mean_runs"] for x in res) / trials
    out["capped_epochs"] = sum(x["capped_epochs"] for x in res)
    mf, ma = out["first"]["median_epochs_target"], out["all"]["median_epochs_target"]
    out["median_ratio_first_over_all"] = mf / ma if mf and ma else None
    out["share_ratio_all_over_first"] = (out["all"]["mean_excluded_share"]
                                         / out["first"]["mean_excluded_share"])
    return out


def main(outdir):
    out = {"cases": [run_case(c, rho, d, 200, 4000, 50_000_000 + 1000 * i)
                     for i, (c, rho, d) in enumerate(CASE_LIST)]}
    with open(f"{outdir}/rh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
