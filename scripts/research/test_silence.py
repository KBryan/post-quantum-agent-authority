"""Unit tests for silence.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import silence as sl  # noqa: E402

# A pool of 10 with 3 corrupt (ids 0, 1, 2). In ORDER, two honest mixes precede the third corrupt.
ORDER = [5, 0, 1, 6, 2, 3, 4, 7, 8, 9]


class Analytic(unittest.TestCase):
    def test_h3_distribution_sums_to_one_with_the_order_statistic_mean(self):
        self.assertAlmostEqual(sum(sl.p_h3(h) for h in range(91)), 1.0, places=12)
        mean = sum(h * sl.p_h3(h) for h in range(91))
        self.assertAlmostEqual(mean, 3 * 101 / 11 - 3, places=9)

    def test_h3_counts_honest_mixes_ahead_of_the_third_corrupt(self):
        self.assertEqual(sl.h3(ORDER, c=3), 2)
        self.assertEqual(sl.h3([0, 1, 2, 5], c=3), 0)

    def test_h3_matches_simulated_orders(self):
        rng = random.Random(1)
        n, hits = 20_000, 0
        for _ in range(n):
            o = list(range(20))
            rng.shuffle(o)
            hits += sl.h3(o, c=4) <= 3
        self.assertAlmostEqual(hits / n, sl.cdf_h3(3, m=20, c=4), delta=0.012)


class Removal(unittest.TestCase):
    def run_(self, policy, adversary, **kw):
        return sl.removal_trial(random.Random(2), policy, adversary, m=10, c=3,
                                order=list(ORDER), **kw)

    def test_stall_ignores_the_capturer(self):
        r = self.run_("T-stall", "A1", epochs=5)
        self.assertEqual((r["leaked"], r["denied_runs"]), (0, 0))

    def test_remove_captures_after_the_honest_mixes_ahead_are_removed(self):
        r = self.run_("T-remove", "A1", epochs=3)
        # Cascade [5, 0, 1]; removing 5 brings in 6, removing 6 brings in 2: two removals.
        self.assertEqual((r["denied_runs"], r["capture_epoch"], r["leaked"]), (2, 1, 3))

    def test_cap_allows_k_removals_per_epoch(self):
        r = self.run_("Cap", "A1", k=1, epochs=4)
        self.assertEqual((r["denied_runs"], r["capture_epoch"], r["leaked"]), (2, 2, 3))

    def test_repeat_needs_r_blames_per_removal(self):
        r = self.run_("Repeat", "A1", r=3, epochs=2)
        self.assertEqual((r["denied_runs"], r["capture_epoch"]), (6, 1))

    def test_vetted_halts_instead_of_capturing(self):
        r = self.run_("Vetted", "A1", v=2, epochs=3)
        self.assertEqual((r["leaked"], r["halt_epoch"], r["stalled"]), (0, 1, 3))

    def test_staller_stalls_t_stall_and_not_t_remove(self):
        self.assertEqual(self.run_("T-stall", "A2", epochs=4)["stalled"], 4)
        r = self.run_("T-remove", "A2", epochs=4)
        self.assertEqual((r["stalled"], r["leaked"]), (0, 0))

    def test_cap_stalls_a_staller_with_two_corrupt_active(self):
        r = self.run_("Cap", "A2", k=1, epochs=4)
        # Each epoch removes one corrupt mix and the next stays silent: epochs 1 and 2 stall.
        self.assertEqual(r["stalled"], 2)

    def test_outages_remove_honest_mixes_under_t_remove(self):
        r = sl.removal_trial(random.Random(3), "T-remove", "A0", q=0.5, m=10, c=3,
                             order=list(ORDER), epochs=500, stop_at_leak=True)
        self.assertIsNotNone(r["capture_epoch"])


class Suspension(unittest.TestCase):
    def test_capturer_leaks_every_epoch_iff_its_budget_covers_h3(self):
        r = sl.suspend_trial(random.Random(4), "A1", d=2, m=10, c=3, order=list(ORDER), epochs=5)
        self.assertEqual((r["leaked"], r["stalled"]), (5, 0))
        r = sl.suspend_trial(random.Random(4), "A1", d=1, m=10, c=3, order=list(ORDER), epochs=5)
        self.assertEqual((r["leaked"], r["denied_runs"]), (0, 0))

    def test_staller_costs_runs_but_not_epochs(self):
        r = sl.suspend_trial(random.Random(5), "A2", m=10, c=3, order=list(ORDER), epochs=4)
        self.assertEqual((r["stalled"], r["leaked"]), (0, 0))
        self.assertEqual(r["failed_runs"], 4 * 3)  # 0, 1 and 2 are suspended in turn each epoch

    def test_redrawing_changes_the_order(self):
        rng = random.Random(6)
        r = sl.suspend_trial(rng, "A1", redraw=True, d=0, m=10, c=3, epochs=2_000)
        self.assertGreater(r["leaked"], 0)  # some draw puts the three corrupt mixes first


if __name__ == "__main__":
    unittest.main()
