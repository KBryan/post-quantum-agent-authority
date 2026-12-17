"""Unit tests for alternatives.py. Run: python3 -I -m unittest discover -s scripts/research"""

import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alternatives as al  # noqa: E402


def fixed(*runs):
    """misses_of_run from a list of per-run miss sets; later runs repeat the last."""
    return lambda r: set(runs[min(r, len(runs) - 1)])


class Install(unittest.TestCase):
    def test_within_the_bound_installs_with_no_exclusion(self):
        self.assertEqual(al.install(fixed({1, 2}), 2, set()), (set(), 1, 2))

    def test_above_the_bound_excludes_all_unchecked_and_reruns(self):
        excluded, runs, unchecked = al.install(fixed({1, 2, 3}, {3, 4}, set()), 2, set())
        self.assertEqual((excluded, runs, unchecked), ({1, 2, 3}, 2, 1))  # run 2: only 4 is new

    def test_p1_reruns_until_nobody_is_unchecked(self):
        self.assertEqual(al.install(fixed({1}, {2}, set()), 0, set()), ({1, 2}, 3, 0))

    def test_fail_open_never_excludes(self):
        self.assertEqual(al.install(fixed(set(range(1, 51))), math.inf, {0}), (set(), 1, 51))

    def test_forced_principals_count_and_are_excluded_on_fallback(self):
        excluded, runs, _ = al.install(fixed({5}), 1, {0})
        self.assertEqual((excluded, runs), ({0, 5}, 2))
        self.assertEqual(al.install(fixed(set()), 1, {0}), (set(), 1, 1))

    def test_cap(self):
        self.assertEqual(al.install(fixed({1}), 0, {0})[0], {0, 1})
        self.assertIsNone(al.install(lambda r: {r}, 0, set())[0])  # a fresh non-checker every run


class Trial(unittest.TestCase):
    def test_small_trial_runs_and_fo_never_excludes(self):
        res = al.trial(("lomax", 1, 200, 10, 200))
        self.assertEqual(res["passive/FO"]["fallback"], 0)
        self.assertEqual(res["single/FO"]["fallback"], 0)
        self.assertEqual(res["decoys/H-5"]["fallback"], res["decoys/H-5"]["epochs"])
        self.assertGreaterEqual(res["passive/P1"]["fallback"], res["passive/H-20"]["fallback"])


if __name__ == "__main__":
    unittest.main()
