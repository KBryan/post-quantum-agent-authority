"""Unit tests for heavy.py. Run: python3 -I -m unittest discover -s scripts/research"""

import math
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import heavy as hv  # noqa: E402


class Processes(unittest.TestCase):
    def test_always_on_when_no_offline_share(self):
        p = hv.RecordedH(0.0, "lomax", random.Random(1))
        self.assertEqual(p.first_online(123.0), 123.0)

    def test_stationary_offline_share(self):
        rng = random.Random(2)
        off = sum(hv.RecordedH(0.1, "lomax", rng).first_online(0.0) > 0 for _ in range(50_000))
        self.assertAlmostEqual(off / 50_000, 0.1, delta=0.006)

    def test_out_of_order_queries_are_consistent(self):
        p = hv.RecordedH(0.3, "lomax", random.Random(3))
        late = p.first_online(500.0)
        p.first_online(2.0)
        self.assertEqual(p.first_online(500.0), late)

    def test_cases_set_the_distributions(self):
        ps = hv.population(20, 2, 0.9, "provider-heavy", random.Random(4))
        self.assertEqual(ps[0].provider.model.dist, "lomax")
        self.assertEqual(ps[0].own.model.dist, "exp")
        self.assertIs(ps[0].provider, ps[9].provider)
        ps = hv.population(20, 2, 0.9, "both-heavy", random.Random(4))
        self.assertEqual(ps[0].own.model.dist, "lomax")


class Formulas(unittest.TestCase):
    def test_events(self):
        # rho = 0: no provider term, N a(D) for the individual distribution.
        self.assertAlmostEqual(hv.events(1000, 10, 0.0, "both-heavy", 1000.0),
                               1000 * 0.1 / math.sqrt(2001))
        pi_i, pi_s = 1 - 0.9 / 0.91, 0.09
        want = 1000 * pi_i * math.exp(-100) + 10 * pi_s / math.sqrt(201)
        self.assertAlmostEqual(hv.events(1000, 10, 0.9, "provider-heavy", 100.0), want)

    def test_exponential_outages_do_not_persist(self):
        # With epochs far apart, the next epoch's exclusion is independent of this one's.
        r = hv.persistence("exp", 20_000, seed=5, pi_s=0.5, d=0.5)
        self.assertAlmostEqual(r["p_next_given_now"], r["exclusion_rate"], delta=0.03)
        self.assertAlmostEqual(r["exclusion_rate"], r["formula_rate"], delta=0.02)


class Identification(unittest.TestCase):
    def test_group_only_when_individuals_never_excluded_alone(self):
        a, b, _ = hv.identify("provider-heavy", 0.9, seed=6, cap=1500, n=8, groups=2)
        self.assertIsNone(a)


if __name__ == "__main__":
    unittest.main()
