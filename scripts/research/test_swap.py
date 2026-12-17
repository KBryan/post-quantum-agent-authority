"""Unit tests for swap.py. Run: python3 -I -m unittest discover -s scripts/research"""

import math
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import swap as sw  # noqa: E402


class Outcome(unittest.TestCase):
    def test_present_sender_detects(self):
        self.assertEqual(sw.outcome(math.inf, {1, 2}, 3), "detected")

    def test_absent_sender_within_the_bound_installs_the_sybil(self):
        self.assertEqual(sw.outcome(2, {1, 2}, 2), "success")

    def test_absent_sender_above_the_bound_expires(self):
        self.assertEqual(sw.outcome(1, {1, 2}, 2), "expired")

    def test_p1_never_installs_a_swap(self):
        self.assertEqual(sw.outcome(0, {7}, 7), "expired")
        self.assertEqual(sw.outcome(0, set(), 7), "detected")


class Pick(unittest.TestCase):
    def test_pick_returns_the_requested_kind_uniformly(self):
        rng = random.Random(1)
        bits = sum(1 << c for c in range(0, 10, 2))  # evens real, odds cover
        dummies = [sw.pick(rng, 10, bits, "dummy") for _ in range(5000)]
        self.assertTrue(all(c % 2 for c in dummies))
        for c in range(1, 10, 2):
            self.assertAlmostEqual(dummies.count(c) / 5000, 0.2, delta=0.03)
        self.assertTrue(all(sw.pick(rng, 10, bits, "real") % 2 == 0 for _ in range(100)))


class Configs(unittest.TestCase):
    def test_budgets_respect_the_bound(self):
        for p, m, _ in sw.configs():
            if p.startswith("H-"):
                self.assertLessEqual(m, sw.POLICIES[p])

    def test_small_run_fo_without_denial_matches_absence(self):
        res = sw.run_case("lomax", 3, epochs=3000, n=200)
        row = [r for r in res["rows"] if (r["policy"], r["m"], r["kind"]) == ("P1", 5, "dummy")][0]
        self.assertEqual(row["success"], 0)
        fo = [r for r in res["rows"] if (r["policy"], r["m"], r["kind"]) == ("FO", 0, "dummy")][0]
        self.assertAlmostEqual(fo["p_s"], res["a"], delta=0.006)


if __name__ == "__main__":
    unittest.main()
