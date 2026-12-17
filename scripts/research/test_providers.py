"""Unit tests for providers.py. Run: python3 -I -m unittest discover -s scripts/research"""

import itertools
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import providers as pv  # noqa: E402


def brute_k(order, prov, diverse, c=pv.C):
    """Smallest set of honest providers whose outage makes the selected cascade fully corrupt."""
    honest = sorted({prov[x] for x in order if x >= c})
    for size in range(len(honest) + 1):
        for down in itertools.combinations(honest, size):
            offline = {x for x in order if x >= c and prov[x] in down}
            cascade, _ = pv.select(order, prov, offline, diverse)
            if cascade is not None and all(x < c for x in cascade):
                return size
    return pv.INF


class Hosting(unittest.TestCase):
    def test_counts_and_adversary_providers(self):
        for kind in pv.HOSTING:
            for k_a in (1, 3):
                prov = pv.hosting(kind, k_a)
                self.assertEqual(len(prov), pv.M)
                self.assertEqual(sorted(set(prov[:pv.C])), list(range(pv.G, pv.G + k_a)))
                self.assertEqual(sum(1 for p in prov[pv.C:] if p == 0), pv.HOSTING[kind][0])

    def test_rates_keep_the_offline_share(self):
        for pi in pv.PIS:
            for rho in pv.RHOS:
                s, i = pv.rates(pi, rho)
                self.assertAlmostEqual(1 - (1 - s) * (1 - i), pi, places=12)


class Selection(unittest.TestCase):
    def test_plain_and_diverse_walks(self):
        # Mixes 0, 1, 2 corrupt on adversary providers 10, 10, 11; 3 and 4 honest on provider 0.
        prov = [10, 10, 11, 0, 0]
        order = [3, 0, 1, 4, 2]
        self.assertEqual(pv.select(order, prov, set(), False), ([3, 0, 1], 0))
        self.assertEqual(pv.select(order, prov, {3}, False), ([0, 1, 4], 1))
        self.assertEqual(pv.select(order, prov, {3, 4}, False), ([0, 1, 2], 2))
        # Diverse: 1 is skipped (provider 10 used), 4 is skipped (provider 0 used).
        self.assertEqual(pv.select(order, prov, set(), True), ([3, 0, 2], 0))
        self.assertEqual(pv.select(order, prov, {3}, True), ([0, 4, 2], 1))
        self.assertEqual(pv.select(order, prov, {3, 4}, True), (None, 2))

    def test_k_needed_matches_brute_force(self):
        rng = random.Random(1)
        for kind in pv.HOSTING:
            for k_a in (1, 3):
                prov = pv.hosting(kind, k_a)
                for _ in range(60):
                    order = list(range(pv.M))
                    rng.shuffle(order)
                    # Bias towards short prefixes, where brute force is cheap and K is small.
                    corrupt = [x for x in order if x < pv.C]
                    honest = [x for x in order if x >= pv.C]
                    cut = rng.randint(0, 8)
                    order = honest[:cut] + corrupt[:4] + honest[cut:] + corrupt[4:]
                    for diverse in (False, True):
                        self.assertEqual(pv.k_needed(order, prov, diverse),
                                         brute_k(order, prov, diverse), (kind, k_a, diverse))

    def test_one_adversary_provider_cannot_fill_a_diverse_cascade(self):
        prov = pv.hosting("equal", 1)
        order = list(range(pv.M))  # all corrupt first
        self.assertEqual(pv.k_needed(order, prov, False), 0)
        self.assertEqual(pv.k_needed(order, prov, True), pv.INF)


class Passive(unittest.TestCase):
    def test_formula_matches_enumeration(self):
        # Three honest mixes ahead: two on provider 0, one on provider 1.
        n = {0: 2, 1: 1}
        s, i = 0.3, 0.2
        total = 0.0
        for p0, p1, a, b, d in itertools.product((0, 1), repeat=5):
            w = 1.0
            for down, prob in ((p0, s), (p1, s), (a, i), (b, i), (d, i)):
                w *= prob if down else 1 - prob
            off = [p0 or a, p0 or b, p1 or d]
            total += w * all(off)
        self.assertAlmostEqual(pv.passive_leak(n, s, i), total, places=12)

    def test_initial_draw_leaks_with_certainty(self):
        self.assertEqual(pv.passive_leak({}, 0.1, 0.1), 1.0)

    def test_simulation_close_to_formula_on_a_small_case(self):
        rng = random.Random(2)
        r = pv.epoch_sim(rng, "concentrated", 1, 0.5, 0.9, False, deployments=300, epochs=40)
        self.assertLess(abs(r["sim_leak_share"] - r["exact_leak_share_same_orders"]),
                        4 * r["sim_leak_share_se"] + 1e-3)


if __name__ == "__main__":
    unittest.main()
