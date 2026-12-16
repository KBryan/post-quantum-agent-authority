"""Unit tests for rerun.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rerun as rr  # noqa: E402


class World(unittest.TestCase):
    def test_outages_do_not_depend_on_query_order(self):
        a = rr.world(8, 2, 0.5, "both-heavy", seed=1)
        b = rr.world(8, 2, 0.5, "both-heavy", seed=1)
        late = [p.first_online(300.0) for p in a]
        for p in b:  # extra early queries first
            p.first_online(5.0)
        self.assertEqual([p.first_online(300.0) for p in b], late)


class Exclusions(unittest.TestCase):
    def test_first_run_is_a_subset_of_all_runs(self):
        ps = rr.world(40, 4, 0.0, "both-exp", seed=2)
        for e in range(200):
            first, every, runs = rr.epoch_exclusions(ps, e * 100.0, 1.0)
            if every is not None:
                self.assertTrue(all(e2 or not f for f, e2 in zip(first, every)))
                if runs == 1:
                    self.assertEqual(first, every)

    def test_no_miss_means_one_run(self):
        ps = rr.world(10, 2, 0.0, "both-exp", seed=3)
        first, every, runs = rr.epoch_exclusions(ps, 0.0, 1e9)
        self.assertEqual((runs, any(first), any(every)), (1, False, False))


class Scoring(unittest.TestCase):
    def test_capped_epoch_observes_nothing(self):
        sc = rr.Scorer(4, 2, 0.5, 1.0, 0.0)
        sc.add(1, None, [0.1] * 4, [0.1] * 4)
        self.assertEqual(sc.logpost, [0.0] * 4)
        self.assertEqual(sc.epochs, 1)

    def test_variants_agree_when_nobody_misses(self):
        res = rr.paired("both-exp", 0.0, 1e9, seed=4, cap=300, n=8, groups=2)
        self.assertEqual(res["first"], res["all"])


if __name__ == "__main__":
    unittest.main()
