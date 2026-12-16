#!/usr/bin/env python3
"""Unequal cover rates, exclusion and the status leak (docs/research/unequal-cover-rates-study.md).

Research only. Python standard library only.

Model: N principals under dummy-letter cover. Principal c is a real sender in an epoch with its own
rate rates[c], otherwise a cover sender. Under policy P1 each principal is excluded from an epoch's
installed roster with probability a, and its real-or-cover draw in the expired run is revealed (E2).
Principal 0 is the target T and the B-principal. The adversary sees the present set, n_e (real
senders present), m_e (pseudonyms showing B) and the E2 statuses.

Adversaries: K knows every rate; U sets every rate to the population mean; E classifies each
principal's group from its E2 samples and plugs in the group rate. U and E are plug-in adversaries.

Usage: python3 -I scripts/research/unequal.py <outdir>
"""

import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intersection as ix  # noqa: E402

CHECKPOINTS = (25, 50, 100, 200, 400)
THRESHOLD = 0.95


def binomial_pmf_list(count, rate):
    return [ix.binom_pmf(k, count, rate) for k in range(count + 1)]


def convolve(a, b):
    out = [0.0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x == 0.0:
            continue
        for j, y in enumerate(b):
            out[i + j] += x * y
    return out


def grouped_pmf(counts):
    """pmf of the number of real senders, for `counts` = ((rate, how many), ...)."""
    pmf = [1.0]
    for rate, k in counts:
        if k:
            pmf = convolve(pmf, binomial_pmf_list(k, rate))
    return pmf


def at(pmf, k):
    return pmf[k] if 0 <= k < len(pmf) else 0.0


def grouped_likelihoods(counts, n, m, q, r):
    """{rate: P(n, m | c present with that rate is B), None: P(n, m | c excluded is B)}."""
    out = {None: at(grouped_pmf(counts), n) * ix.binom_pmf(m, n, r)}
    for i, (v, k) in enumerate(counts):
        if k == 0:
            continue
        others = grouped_pmf(counts[:i] + ((v, k - 1),) + counts[i + 1:])
        l_real = at(others, n - 1) * (
            q * ix.binom_pmf(m - 1, n - 1, r) + (1.0 - q) * ix.binom_pmf(m, n - 1, r)) if n >= 1 else 0.0
        l_cover = at(others, n) * ix.binom_pmf(m, n, r)
        out[v] = v * l_real + (1.0 - v) * l_cover
    return out


class Epoch:
    __slots__ = ("present", "n", "m", "status")

    def __init__(self, present, n, m, status):
        self.present, self.n, self.m, self.status = present, n, m, status


def simulate(rates, q, r, a, seed, epochs):
    """A history of epochs. `status` maps each excluded principal to its revealed real draw."""
    rng = random.Random(seed)
    hist = []
    for _ in range(epochs):
        present, status = [], {}
        n = m = 0
        for c, rho in enumerate(rates):
            excluded = rng.random() < a
            real = rng.random() < rho
            present.append(not excluded)
            if excluded:
                status[c] = real
            elif real:
                n += 1
                m += rng.random() < (q if c == 0 else r)
        hist.append(Epoch(tuple(present), n, m, status))
    return hist


class Scorer:
    """Accumulates log-posteriors over a history under a fixed vector of assumed rates."""

    def __init__(self, assumed, q, r):
        self.assumed, self.q, self.r = assumed, q, r
        self.cache = {}
        self.logpost = [0.0] * len(assumed)

    def add(self, e):
        tally = {}
        for c, p in enumerate(e.present):
            if p:
                v = self.assumed[c]
                tally[v] = tally.get(v, 0) + 1
        counts = tuple(sorted(tally.items()))
        key = (counts, e.n, e.m)
        if key not in self.cache:
            self.cache[key] = {k: ix.log_or_neg_inf(v)
                               for k, v in grouped_likelihoods(counts, e.n, e.m, self.q, self.r).items()}
        ls = self.cache[key]
        lp = self.logpost
        for c, p in enumerate(e.present):
            lp[c] += ls[self.assumed[c]] if p else ls[None]

    def posterior(self):
        return ix.normalise(self.logpost)


def group_posterior_high(samples, lo, hi):
    """P(high group | E2 samples), prior one half: samples is (real draws, total draws)."""
    k, s = samples
    a = hi ** k * (1 - hi) ** (s - k)
    b = lo ** k * (1 - lo) ** (s - k)
    return a / (a + b)


def e2_samples(hist, upto, n_principals):
    s = [[0, 0] for _ in range(n_principals)]
    for e in hist[:upto]:
        for c, real in e.status.items():
            s[c][0] += real
            s[c][1] += 1
    return s


def e_rates(hist, upto, n_principals, lo, hi):
    out = []
    for k, s in e2_samples(hist, upto, n_principals):
        ph = group_posterior_high((k, s), lo, hi)
        out.append(hi if ph >= THRESHOLD else lo if ph <= 1 - THRESHOLD else (lo + hi) / 2)
    return out


def identified_at_checkpoints(hist, assumed_at, q, r, recompute):
    """For each checkpoint, whether the posterior on T reaches THRESHOLD. `assumed_at(t)` gives
    the assumed rates at checkpoint t. With `recompute`, the whole history is rescored at each
    checkpoint with the rates assumed then; otherwise the rates are fixed and scoring is online."""
    out = []
    if not recompute:
        sc = Scorer(assumed_at(0), q, r)
        done = 0
        for t in CHECKPOINTS:
            for e in hist[done:t]:
                sc.add(e)
            done = t
            out.append(sc.posterior()[0] >= THRESHOLD)
        return out
    cache = {}
    for t in CHECKPOINTS:
        sc = Scorer(assumed_at(t), q, r)
        sc.cache = cache
        for e in hist[:t]:
            sc.add(e)
        out.append(sc.posterior()[0] >= THRESHOLD)
    return out


def rates_for(lo, hi, t_high, n=40):
    half = n // 2
    if t_high:
        return [hi] * half + [lo] * half
    return [lo] * half + [hi] * half


def fractions(rows):
    return {str(t): sum(r[i] for r in rows) / len(rows) for i, t in enumerate(CHECKPOINTS)}


def case(rates, adversary, lo, hi, a=0.1, trials=100, seed0=0, q=1.0, r=0.0):
    rows = []
    n = len(rates)
    for t in range(trials):
        hist = simulate(rates, q, r, a, seed0 + t, CHECKPOINTS[-1])
        if adversary == "K":
            rows.append(identified_at_checkpoints(hist, lambda _t: rates, q, r, False))
        elif adversary == "U":
            mean = sum(rates) / n
            rows.append(identified_at_checkpoints(hist, lambda _t: [mean] * n, q, r, False))
        else:
            rows.append(identified_at_checkpoints(
                hist, lambda tt: e_rates(hist, tt, n, lo, hi), q, r, True))
    return fractions(rows)


# ───────────────────────────── experiments ─────────────────────────────

def uh2(trials=50, epochs=200, seed0=10_000_000):
    lo, hi = 0.1, 0.9
    shares, masses = [], []
    for t_high in (True, False):
        rates = rates_for(lo, hi, t_high)
        group = [c for c in range(len(rates)) if rates[c] == rates[0]]
        for t in range(trials):
            hist = simulate(rates, 1.0, 0.0, 0.0, seed0 + t + (0 if t_high else 1000), epochs)
            sc = Scorer(rates, 1.0, 0.0)
            for e in hist:
                sc.add(e)
            post = sc.posterior()
            g = sum(post[c] for c in group)
            masses.append(g)
            shares.append(post[0] / g)
    return {"trials_per_group": trials, "epochs": epochs,
            "t_group_mass_min": min(masses),
            "t_share_min": min(shares), "t_share_max": max(shares),
            "max_share_error": max(abs(s - 1 / 20) for s in shares)}


def uh3(lo=0.1, hi=0.9, seed0=11_000_000):
    return {"rates": [lo, hi],
            "K_T_high": case(rates_for(lo, hi, True), "K", lo, hi, seed0=seed0),
            "K_T_low": case(rates_for(lo, hi, False), "K", lo, hi, seed0=seed0 + 1000),
            "K_equal_0.5": case([0.5] * 40, "K", lo, hi, seed0=seed0 + 2000)}


def uh4(trials=100, seed0=12_000_000):
    lo, hi = 0.1, 0.9
    out = {}
    for a in (0.1, 0.0):
        res = {}
        for upto in (50, 200):
            classified = wrong = total = 0
            for t in range(trials):
                rates = rates_for(lo, hi, True)
                hist = simulate(rates, 1.0, 0.0, a, seed0 + t, upto)
                for c, (k, s) in enumerate(e2_samples(hist, upto, len(rates))):
                    ph = group_posterior_high((k, s), lo, hi)
                    total += 1
                    if ph >= THRESHOLD or ph <= 1 - THRESHOLD:
                        classified += 1
                        wrong += (ph >= THRESHOLD) != (rates[c] == hi)
            res[str(upto)] = {"classified": classified / total,
                              "wrong_among_classified": wrong / classified if classified else 0.0}
        out[f"a={a}"] = res
    return out


def uh5(lo=0.1, hi=0.9, seed0=13_000_000):
    rates = rates_for(lo, hi, True)
    # The same seeds for every adversary: each sees the same histories.
    return {"rates": [lo, hi], "T": "high",
            "K": case(rates, "K", lo, hi, seed0=seed0),
            "U": case(rates, "U", lo, hi, seed0=seed0),
            "E": case(rates, "E", lo, hi, seed0=seed0)}


def uh6():
    return {"uh3": uh3(0.3, 0.7, seed0=14_000_000), "uh5": uh5(0.3, 0.7, seed0=15_000_000)}


def main(outdir):
    out = {"checkpoints": CHECKPOINTS, "threshold": THRESHOLD,
           "uh2": uh2(), "uh3": uh3(), "uh4": uh4(), "uh5": uh5(), "uh6": uh6()}
    with open(f"{outdir}/uh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
