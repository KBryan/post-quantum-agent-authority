#!/usr/bin/env python3
"""Probabilistic intersection analysis (docs/research/intersection-study.md).

Research only. Python standard library only.

Model: N principals; principal 0 is the target T. In each epoch every other principal registers
independently with probability p, and T with probability p_t. The adversary observes the set of
registrants A_e. Pseudonyms are fresh and ideally unlinkable within an epoch, so the adversary
sees only m_e, the number of the epoch's pseudonyms showing a behaviour B. T's pseudonym shows B
with probability q, every other participant's with probability r.

The adversary computes the exact posterior over which principal is the recurrent B-principal:
  c not in A_e:  m_e ~ Binomial(|A_e|, r)
  c in A_e:      m_e ~ Bernoulli(q) + Binomial(|A_e| - 1, r)

Usage: python3 -I scripts/research/intersection.py <outdir> [ch1]
"""

import csv
import json
import math
import random
import statistics
import sys

NEG_INF = float("-inf")


def binom_pmf(k, n, r):
    if k < 0 or k > n:
        return 0.0
    if r == 0.0:
        return 1.0 if k == 0 else 0.0
    if r == 1.0:
        return 1.0 if k == n else 0.0
    return math.comb(n, k) * (r ** k) * ((1.0 - r) ** (n - k))


def log_or_neg_inf(x):
    return math.log(x) if x > 0.0 else NEG_INF


def epoch_likelihoods(n, m, q, r):
    """(L_in, L_out): P(m | c in A_e) and P(m | c not in A_e), for |A_e| = n."""
    l_out = binom_pmf(m, n, r)
    if n == 0:
        return 0.0, l_out
    l_in = q * binom_pmf(m - 1, n - 1, r) + (1.0 - q) * binom_pmf(m, n - 1, r)
    return l_in, l_out


def normalise(logpost):
    top = max(logpost)
    if top == NEG_INF:
        raise ValueError("every candidate has zero likelihood")
    w = [math.exp(x - top) if x != NEG_INF else 0.0 for x in logpost]
    s = sum(w)
    return [x / s for x in w]


def entropy_bits(post):
    return -sum(x * math.log2(x) for x in post if x > 0.0)


class Run:
    """One adversary run over successive epochs, with exact posterior updates."""

    def __init__(self, n_principals, p, p_t, q, r, seed):
        self.n, self.p, self.p_t, self.q, self.r = n_principals, p, p_t, q, r
        self.rng = random.Random(seed)
        self.logpost = [0.0] * n_principals  # uniform prior
        self.epochs = 0
        self.t_epochs = 0

    def step(self):
        rng = self.rng
        present = [rng.random() < (self.p_t if c == 0 else self.p) for c in range(self.n)]
        size = sum(present)
        m = 0
        for c in range(self.n):
            if present[c]:
                m += rng.random() < (self.q if c == 0 else self.r)
        l_in, l_out = epoch_likelihoods(size, m, self.q, self.r)
        a, b = log_or_neg_inf(l_in), log_or_neg_inf(l_out)
        lp = self.logpost
        for c in range(self.n):
            lp[c] += a if present[c] else b
        self.epochs += 1
        self.t_epochs += present[0]
        return present

    def posterior(self):
        return normalise(self.logpost)


def time_to_identify(n, p, p_t, q, r, seed, threshold=0.95, cap=400):
    """(epochs, T-participating epochs) until posterior on T >= threshold; None if cap reached."""
    run = Run(n, p, p_t, q, r, seed)
    while run.epochs < cap:
        run.step()
        if run.posterior()[0] >= threshold:
            return run.epochs, run.t_epochs
    return None


def median_or_none(xs, trials):
    """Median over all trials, counting a run that hit the cap as infinite."""
    if len(xs) * 2 <= trials:
        return None
    full = sorted(xs) + [math.inf] * (trials - len(xs))
    return statistics.median(full)


# ──────────────────── dummy-letter cover (cover-cost-study.md CH1) ────────────────────
#
# Every principal applies every epoch, so participation is no longer observed. The adversary sees
# only n_e, the number of real registrations (the roster size), and m_e. Principal c is real with
# its own known rate rates[c]. The hypothesis "c is the B-principal" fixes c's behaviour rate at q
# and everyone else's at r.

def poisson_binomial(rates):
    """pmf of the number of successes among independent Bernoulli(rates[i])."""
    pmf = [1.0]
    for x in rates:
        nxt = [0.0] * (len(pmf) + 1)
        for k, v in enumerate(pmf):
            nxt[k] += v * (1.0 - x)
            nxt[k + 1] += v * x
        pmf = nxt
    return pmf


def cover_likelihoods(rates, n, m, q, r):
    """P(n, m | c is the B-principal) for every c, with exact sums over who is real."""
    out = []
    for c, pc in enumerate(rates):
        others = poisson_binomial(rates[:c] + rates[c + 1:])
        others_n = others[n] if n < len(others) else 0.0
        others_n1 = others[n - 1] if 1 <= n <= len(others) else 0.0
        l_real = others_n1 * (q * binom_pmf(m - 1, n - 1, r) + (1.0 - q) * binom_pmf(m, n - 1, r)) if n >= 1 else 0.0
        l_cover = others_n * binom_pmf(m, n, r)
        out.append(pc * l_real + (1.0 - pc) * l_cover)
    return out


class CoverRun:
    """Like Run, but under dummy-letter cover: the adversary sees (n_e, m_e) only."""

    def __init__(self, rates, q, r, seed):
        self.rates, self.q, self.r = rates, q, r
        self.rng = random.Random(seed)
        self.logpost = [0.0] * len(rates)
        self.epochs = 0
        # Likelihoods depend on c only through rates[c]: cache per (n, m).
        self.cache = {}

    def step(self):
        rng = self.rng
        real = [rng.random() < x for x in self.rates]
        n = sum(real)
        m = sum(rng.random() < (self.q if c == 0 else self.r) for c in range(len(real)) if real[c])
        key = (n, m)
        if key not in self.cache:
            self.cache[key] = [log_or_neg_inf(x) for x in cover_likelihoods(self.rates, n, m, self.q, self.r)]
        for c, l in enumerate(self.cache[key]):
            self.logpost[c] += l
        self.epochs += 1

    def posterior(self):
        return normalise(self.logpost)


def ch1(epochs=200, trials=50, seed0=8_000_000):
    """Equal rates: max deviation from uniform. Two rate groups: T's group mass, and T's share
    of it (1/|group| means nothing beyond the group is learnt)."""
    n = 40
    worst = 0.0
    for t in range(trials):
        run = CoverRun([0.5] * n, 1.0, 0.0, seed0 + t)
        for _ in range(epochs):
            run.step()
        worst = max(worst, max(abs(x - 1.0 / n) for x in run.posterior()))
    group_mass, t_share = [], []
    rates = [0.9] * 20 + [0.1] * 20  # T (index 0) is in the high-rate group
    for t in range(trials):
        run = CoverRun(rates, 1.0, 0.0, seed0 + 10_000 + t)
        for _ in range(epochs):
            run.step()
        post = run.posterior()
        g = sum(post[:20])
        group_mass.append(g)
        t_share.append(post[0] / g)
    return {"N": n, "epochs": epochs, "trials": trials,
            "equal_rates_max_dev": worst,
            "two_groups_rates": [0.9, 0.1], "two_groups_sizes": [20, 20],
            "t_group_mass_median": statistics.median(group_mass),
            "t_share_within_group_min": min(t_share), "t_share_within_group_max": max(t_share)}


# ───────────────────────────── experiments ─────────────────────────────

def ih1(trials=2000, n=100, p=0.5, k_max=10, seed0=1_000_000):
    """Mean number of OTHER candidates with non-zero posterior after k epochs, with p_t = 1 so
    every epoch is a T-participating epoch. Closed form: (N - 1) p^k."""
    sums = [0] * (k_max + 1)
    for t in range(trials):
        run = Run(n, p, 1.0, 1.0, 0.0, seed0 + t)
        for k in range(1, k_max + 1):
            run.step()
            post = run.posterior()
            sums[k] += sum(1 for c in range(1, n) if post[c] > 0.0)
    rows = []
    for k in range(1, k_max + 1):
        mean = sums[k] / trials
        expect = (n - 1) * p ** k
        var = (n - 1) * p ** k * (1 - p ** k)
        half = 2.576 * math.sqrt(var / trials)  # 99% interval for the mean
        rows.append({"k": k, "mean_survivors": mean, "closed_form": expect,
                     "ci99_low": expect - half, "ci99_high": expect + half,
                     "inside": expect - half <= mean <= expect + half})
    return rows


def max_uniform_deviation(n, p, p_t, q, r, epochs, trials, seed0):
    worst = 0.0
    for t in range(trials):
        run = Run(n, p, p_t, q, r, seed0 + t)
        for _ in range(epochs):
            run.step()
            post = run.posterior()
            worst = max(worst, max(abs(x - 1.0 / n) for x in post))
    return worst


def identification(n, p, p_t, q, r, trials, seed0, cap=400):
    eps, teps = [], []
    for t in range(trials):
        res = time_to_identify(n, p, p_t, q, r, seed0 + t, cap=cap)
        if res is not None:
            eps.append(res[0])
            teps.append(res[1])
    return {"N": n, "p": p, "p_t": p_t, "q": q, "r": r, "trials": trials, "cap": cap,
            "identified": len(eps),
            "median_epochs": median_or_none(eps, trials),
            "median_t_epochs": median_or_none(teps, trials)}


def main(outdir):
    if len(sys.argv) > 2 and sys.argv[2] == "ch1":
        res = ch1()
        with open(f"{outdir}/ch1.json", "w") as f:
            json.dump(res, f, indent=1)
        print(json.dumps(res, indent=1))
        return
    out = {}
    out["ih1"] = ih1()
    out["ih2_formula"] = math.log((100 - 1) / math.log(2)) / math.log(1 / 0.5)
    out["ih2_pt_equals_p"] = identification(100, 0.5, 0.5, 1.0, 0.0, 1000, 2_000_000)
    out["ih2_pt_one"] = identification(100, 0.5, 1.0, 1.0, 0.0, 1000, 3_000_000)
    out["ih3_max_dev"] = max_uniform_deviation(100, 1.0, 1.0, 0.9, 0.05, 50, 50, 4_000_000)
    out["ih4_max_dev"] = max_uniform_deviation(100, 0.5, 0.5, 0.2, 0.2, 50, 50, 5_000_000)
    out["ih5"] = identification(100, 0.5, 0.5, 0.5, 0.05, 300, 6_000_000)

    sweep = []
    for n in (10, 100, 1000):
        for p in (0.25, 0.5, 0.75, 0.9, 0.99):
            for q, r in ((1.0, 0.0), (0.5, 0.05)):
                trials = 100 if n == 1000 else 300
                sweep.append(identification(n, p, p, q, r, trials, 7_000_000 + n * 1000 + int(p * 100)))
    out["sweep"] = sweep

    with open(f"{outdir}/intersection.json", "w") as f:
        json.dump(out, f, indent=1)
    with open(f"{outdir}/sweep.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(sweep[0].keys()))
        w.writeheader()
        w.writerows(sweep)
    with open(f"{outdir}/ih1.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out["ih1"][0].keys()))
        w.writeheader()
        w.writerows(out["ih1"])
    print(json.dumps({k: v for k, v in out.items() if k != "sweep"}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
