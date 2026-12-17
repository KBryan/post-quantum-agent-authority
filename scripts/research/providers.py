#!/usr/bin/env python3
"""Suspension under correlated outages (docs/research/suspension-correlated-outages-study.md).

Research only. Python standard library only.

M mixes, ids below c corrupt, a fixed random priority order, a cascade of 3. Honest mixes are
hosted on G providers; the adversary hosts its mixes on k_a provider identities of its own, which
never go down. Under suspension, an offline mix met in the walk costs one failed run and is
skipped for the rest of the epoch. Plain selection takes the first 3 online mixes; diverse
selection also skips a mix whose provider already has a mix in the cascade.

Usage: python3 -I scripts/research/providers.py <outdir>
"""

import json
import math
import random
import statistics
import sys
from multiprocessing import Pool

M = 100
C = 10
CASCADE = 3
RUNS = 50
EPOCHS = 52
G = 10
HOSTING = {
    "equal": [9] * 10,
    "concentrated": [27, 18, 14, 9, 7, 5, 4, 3, 2, 1],
}
ORDERS = 200_000
SIM_DEPLOYMENTS = 20_000
BUDGETS = (0, 1, 2, 3, 5, 10)
PIS = (0.02, 0.1)
RHOS = (0.0, 0.5, 0.9)
SEED = 100_000_000
INF = float("inf")


def hosting(kind, k_a, m=M, c=C):
    """Provider of each mix: honest providers 0..G-1, adversary providers G..G+k_a-1."""
    counts = HOSTING[kind]
    assert sum(counts) == m - c
    prov = [G + (j % k_a) for j in range(c)]
    for p, n in enumerate(counts):
        prov += [p] * n
    return prov


def rates(pi, rho):
    """Provider and individual down probabilities with per-mix offline share pi."""
    s = pi * rho
    i = 1 - (1 - pi) / (1 - s)
    return s, i


def ahead(order, prov, c=C):
    """Providers of the honest mixes ahead of the third corrupt mix, with counts; None if no third."""
    seen = 0
    n = {}
    for x in order:
        if x < c:
            seen += 1
            if seen == 3:
                return n
        else:
            n[prov[x]] = n.get(prov[x], 0) + 1
    return None


def passive_leak(n, s, i):
    """P(every honest mix ahead of the third corrupt is offline in an epoch), plain selection."""
    out = 1.0
    for cnt in n.values():
        out *= s + (1 - s) * i ** cnt
    return out


def k_needed(order, prov, diverse, c=C):
    """Fewest honest providers the capturer must take down for a fully corrupt cascade."""
    if not diverse:
        n = ahead(order, prov, c)
        return INF if n is None else len(n)
    adv, hon = set(), set()
    for x in order:
        if x < c:
            adv.add(prov[x])
            if len(adv) == CASCADE:
                return len(hon)
        else:
            hon.add(prov[x])
    return INF


def select(order, prov, offline, diverse):
    """Walk the order under suspension. Returns (cascade, failed runs); cascade None if short."""
    cascade, used, failed = [], set(), 0
    for x in order:
        if diverse and prov[x] in used:
            continue
        if x in offline:
            failed += 1  # blamed and suspended for the rest of the epoch
            continue
        cascade.append(x)
        used.add(prov[x])
        if len(cascade) == CASCADE:
            return cascade, failed
    return None, failed


def epoch_sim(rng, kind, k_a, pi, rho, diverse, deployments, epochs=EPOCHS, runs=RUNS, c=C):
    prov = hosting(kind, k_a)
    s, i = rates(pi, rho)
    honest_provs = sorted(set(prov[c:]))
    leak_shares, exact, failed_total, stalls, max_failed = [], [], 0, 0, 0
    for _ in range(deployments):
        order = list(range(M))
        rng.shuffle(order)
        n = ahead(order, prov, c)
        exact.append(passive_leak(n, s, i) if n is not None else 0.0)
        leaked = 0
        for _ in range(epochs):
            down = {p for p in honest_provs if rng.random() < s}
            offline = {x for x in range(c, M) if prov[x] in down or rng.random() < i}
            cascade, failed = select(order, prov, offline, diverse)
            failed_total += min(failed, runs)
            max_failed = max(max_failed, failed)
            if cascade is None or failed >= runs:
                stalls += 1
                continue
            if all(x < c for x in cascade):
                leaked += 1
        leak_shares.append(leaked / epochs)
    n_ep = deployments * epochs
    return {
        "kind": kind, "k_a": k_a, "pi": pi, "rho": rho, "diverse": diverse,
        "deployments": deployments, "epochs": epochs,
        "sim_leak_share": statistics.mean(leak_shares),
        "sim_leak_share_se": statistics.pstdev(leak_shares) / math.sqrt(deployments),
        "exact_leak_share_same_orders": statistics.mean(exact) if not diverse else None,
        "stalled_epochs": stalls,
        "mean_failed_runs_per_epoch": failed_total / n_ep,
        "max_failed_runs": max_failed,
    }


def order_stats(kind, orders=ORDERS, c=C):
    """Exact passive leak and the capturer's provider count, averaged over random orders."""
    rng = random.Random(f"{SEED}/orders/{kind}")
    prov1 = hosting(kind, 1)
    prov3 = hosting(kind, 3)
    combos = [(pi, rho) for pi in PIS for rho in RHOS]
    leak = {f"pi={pi},rho={rho}": 0.0 for pi, rho in combos}
    rate = {f"pi={pi},rho={rho}": rates(pi, rho) for pi, rho in combos}
    keys = ("plain", "diverse_ka1", "diverse_ka3")
    k_counts = {k: {} for k in keys}
    h3_zero = 0
    for _ in range(orders):
        order = list(range(M))
        rng.shuffle(order)
        n = ahead(order, prov1, c)
        if not n:
            h3_zero += 1
        for key, (s, i) in rate.items():
            leak[key] += passive_leak(n, s, i)
        for key, kk in (("plain", k_needed(order, prov1, False, c)),
                        ("diverse_ka1", k_needed(order, prov1, True, c)),
                        ("diverse_ka3", k_needed(order, prov3, True, c))):
            k_counts[key][kk] = k_counts[key].get(kk, 0) + 1
    shares = {key: {f"D_p<={d}": sum(v for kk, v in k_counts[key].items() if kk <= d) / orders
                    for d in BUDGETS} for key in keys}
    return {
        "kind": kind, "orders": orders, "h3_zero_share": h3_zero / orders,
        "mean_passive_leak_plain": {k: v / orders for k, v in leak.items()},
        "capturer_leak_share": shares,
        "K_distribution": {key: {str(k): v for k, v in sorted(k_counts[key].items())}
                           for key in keys},
    }


def _job(spec):
    tag, args = spec
    if tag == "orders":
        return f"orders/{args}", order_stats(args)
    kind, k_a, pi, rho, diverse = args
    rng = random.Random(f"{SEED}/sim/{kind}/{k_a}/{pi}/{rho}/{diverse}")
    name = f"sim/{kind}/k_a={k_a}/pi={pi}/rho={rho}/{'diverse' if diverse else 'plain'}"
    return name, epoch_sim(rng, kind, k_a, pi, rho, diverse, SIM_DEPLOYMENTS)


def specs():
    return [("orders", "equal"), ("orders", "concentrated"),
            ("sim", ("concentrated", 1, 0.1, 0.9, False)),   # CH1
            ("sim", ("concentrated", 3, 0.1, 0.9, True))]    # CH5


def main(outdir):
    with Pool() as pool:
        results = dict(pool.map(_job, specs()))
    out = {"M": M, "c": C, "G": G, "hosting": HOSTING, "runs_per_epoch": RUNS,
           "epochs": EPOCHS, "seed": SEED, "results": results}
    with open(f"{outdir}/providers.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
