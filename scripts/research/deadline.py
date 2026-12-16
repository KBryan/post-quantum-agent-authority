#!/usr/bin/env python3
"""Check-window deadline length (docs/research/deadline-length-study.md).

Research only. Python standard library only. The availability models are assumptions, not data.

Each principal alternates online and offline periods. Online periods are exponential with mean
mu_on; offline periods are exponential or Lomax (shape alpha) with mean mu_off = 1, the time unit.
A principal checks at the first moment it is online after a window opens, and misses a deadline D
if it is offline at the opening and stays offline for D or longer.

Usage: python3 -I scripts/research/deadline.py <outdir>
"""

import json
import math
import random
import sys

MU_OFF = 1.0
ALPHA = 1.5
CAP_RUNS = 50


# ───────────────────────────── availability ─────────────────────────────

class Avail:
    """An on/off model: offline periods `dist` in ("exp", "lomax"), share offline `pi_off`."""

    def __init__(self, dist, pi_off, alpha=ALPHA):
        self.dist, self.pi_off, self.alpha = dist, pi_off, alpha
        self.mu_on = MU_OFF * (1.0 - pi_off) / pi_off
        self.lam = MU_OFF * (alpha - 1.0)  # Lomax scale for mean MU_OFF

    def on(self, rng):
        return rng.expovariate(1.0 / self.mu_on)

    def off(self, rng):
        if self.dist == "exp":
            return rng.expovariate(1.0 / MU_OFF)
        return self.lam * ((1.0 - rng.random()) ** (-1.0 / self.alpha) - 1.0)

    def off_residual(self, rng):
        """A draw from the equilibrium (residual) distribution of an offline period."""
        if self.dist == "exp":
            return rng.expovariate(1.0 / MU_OFF)
        return self.lam * ((1.0 - rng.random()) ** (-1.0 / (self.alpha - 1.0)) - 1.0)

    def a(self, d):
        """Closed-form miss probability for deadline d (study §1.1)."""
        if self.dist == "exp":
            return self.pi_off * math.exp(-d / MU_OFF)
        return self.pi_off * (1.0 + d / self.lam) ** (-(self.alpha - 1.0))

    def deadline_for(self, target):
        """The d with a(d) = target."""
        if self.dist == "exp":
            return MU_OFF * math.log(self.pi_off / target)
        return self.lam * ((self.pi_off / target) ** (1.0 / (self.alpha - 1.0)) - 1.0)


class Timeline:
    """One principal's on/off process, generated lazily forward in time."""

    def __init__(self, model, rng, start_stationary=True, t0=0.0):
        self.m, self.rng = model, rng
        if start_stationary:
            if rng.random() < model.pi_off:
                self.online, self.end = False, t0 + model.off_residual(rng)
            else:
                self.online, self.end = True, t0 + model.on(rng)  # exponential: memoryless
        else:
            # A fresh period beginning at t0, for the burn-in check of the formula.
            self.online = rng.random() >= model.pi_off
            self.end = t0 + (model.on(rng) if self.online else model.off(rng))

    def _advance_past(self, t):
        while self.end <= t:
            self.online = not self.online
            self.end += self.m.on(self.rng) if self.online else self.m.off(self.rng)

    def first_online(self, t):
        """The first moment at or after t at which the principal is online."""
        self._advance_past(t)
        return t if self.online else self.end


def burn_in_misses(model, ds, samples, burn_cycles, seed):
    """Monte Carlo of a(d) from a process started burn_cycles mean cycles before the window."""
    rng = random.Random(seed)
    t0 = -burn_cycles * (model.mu_on + MU_OFF)
    misses = [0] * len(ds)
    for _ in range(samples):
        tl = Timeline(model, rng, start_stationary=False, t0=t0)
        wait = tl.first_online(0.0)
        for i, d in enumerate(ds):
            misses[i] += wait >= d and wait > 0.0
    return misses


def interval99(p, n):
    half = 2.576 * math.sqrt(max(p * (1 - p), 0.0) / n)
    return p - half, p + half


def check_formula(model, ds, samples=20_000, burn_cycles=500, seed=0):
    rows = []
    for d, k in zip(ds, burn_in_misses(model, ds, samples, burn_cycles, seed)):
        p = model.a(d)
        lo, hi = interval99(p, samples)
        rows.append({"D": d, "formula": p, "observed": k / samples, "ci99": [lo, hi],
                     "inside": lo <= k / samples <= hi})
    return rows


# ───────────────────────────── epochs under P1 ─────────────────────────────

def epoch(model, n, d, rng, corrupt=0):
    """One epoch: n honest applicants plus `corrupt` that each withhold in a different run.
    Returns (runs, latency or None if capped, honest principals excluded)."""
    honest = [Timeline(model, rng) for _ in range(n)]
    remaining = list(range(n))
    excluded = 0
    start = 0.0
    for run in range(1, CAP_RUNS + 1):
        missed, last = [], 0.0
        for i in remaining:
            wait = honest[i].first_online(start) - start
            if wait >= d:
                missed.append(i)
            else:
                last = max(last, wait)
        corrupt_withholds = run <= corrupt  # corrupt applicant `run - 1` withholds now
        if not missed and not corrupt_withholds:
            return run, start + last, excluded
        excluded += len(missed)
        gone = set(missed)
        remaining = [i for i in remaining if i not in gone]
        start += d
    return CAP_RUNS, None, excluded


def epochs(model, n, d, trials, seed, corrupt=0):
    rng = random.Random(seed)
    runs, lats, shares, capped = [], [], [], 0
    for _ in range(trials):
        r, lat, ex = epoch(model, n, d, rng, corrupt)
        runs.append(r)
        shares.append(ex / n)
        if lat is None:
            capped += 1
        else:
            lats.append(lat)
    mean_runs = sum(runs) / trials
    a = model.a(d)
    return {"dist": model.dist, "pi_off": model.pi_off, "N": n, "D": d, "corrupt": corrupt,
            "trials": trials, "a": a, "N_a": n * a,
            "mean_runs": mean_runs, "max_runs": max(runs), "capped": capped,
            "mean_latency_uncapped": sum(lats) / len(lats) if lats else None,
            "excluded_share": sum(shares) / trials, "R_times_a": mean_runs * a}


# ───────────────────────────── experiments ─────────────────────────────

D_EXP = (0.5, 1.0, 2.0, 4.0, 8.0)
D_LOMAX = (1.0, 10.0, 100.0, 1000.0)


def lh1():
    return check_formula(Avail("exp", 0.1), (0.0, 1.0, 2.0, 4.0), seed=20_000_000)


def lh2():
    return check_formula(Avail("lomax", 0.1), (0.0, 1.0, 10.0, 100.0), seed=21_000_000)


def lh3(trials=100):
    rows = []
    for dist, ds in (("exp", D_EXP), ("lomax", D_LOMAX)):
        model = Avail(dist, 0.1)
        for n in (100, 1000):
            for i, d in enumerate(ds):
                rows.append(epochs(model, n, d, trials, 22_000_000 + n * 100 + i + (0 if dist == "exp" else 50)))
    return rows


def lh5(trials=100):
    model = Avail("exp", 0.1)
    rows = []
    for c in (1, 2, 3):
        rng = random.Random(23_000_000 + c)
        exact = clean = 0
        lats = []
        for _ in range(trials):
            r, lat, ex = epoch(model, 100, 8.0, rng, corrupt=c)
            if ex == 0:
                clean += 1
                exact += r == c + 1
                lats.append(lat)
        rows.append({"corrupt": c, "D": 8.0, "N": 100, "epochs_without_honest_miss": clean,
                     "runs_equal_c_plus_1": exact,
                     "mean_latency": sum(lats) / len(lats), "c_times_D": c * 8.0})
    return rows


def deadlines_table():
    out = []
    for dist in ("exp", "lomax"):
        m = Avail(dist, 0.1)
        for target in (0.01, 0.001, 0.0001):
            out.append({"dist": dist, "pi_off": 0.1, "target_a": target, "D": m.deadline_for(target)})
    return out


def main(outdir):
    out = {"deadlines": deadlines_table(), "lh1": lh1(), "lh2": lh2(), "lh3": lh3(), "lh5": lh5()}
    with open(f"{outdir}/lh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
