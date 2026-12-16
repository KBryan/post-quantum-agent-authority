"""Unit tests for targeted.py. Run: python3 -I -m unittest discover -s scripts/research"""

import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import targeted as tg  # noqa: E402


class Trials(unittest.TestCase):
    def test_never_excluded_target_is_never_excluded(self):
        r = tg.trial(0.0, 0.0, math.inf, seed=1, cap=3000, n=60, s=0.1)
        self.assertEqual(r["target_excluded_epochs"], 0)

    def test_suppression_holds_until_w(self):
        r = tg.trial(0.99, 0.0, 400, seed=2, cap=400, n=60, s=0.1)
        self.assertEqual(r["target_excluded_epochs"], 0)

    def test_unsuppressed_target_is_excluded_at_about_s(self):
        r = tg.trial(0.0, 0.0, None, seed=3, cap=20_000, check_every=10 ** 9, n=4, s=0.1)
        self.assertAlmostEqual(r["target_excluded_epochs"] / 20_000, 0.1, delta=0.01)


if __name__ == "__main__":
    unittest.main()
