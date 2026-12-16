"""Unit tests for fresh.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fresh as fr  # noqa: E402


class Chain(unittest.TestCase):
    def check(self, p):
        ex = fr.MarkovExclusion(2000, 0.05, p, random.Random(int(p * 100)))
        prev = set(ex.excluded)
        total = stayed = fresh_total = 0
        for _ in range(400):
            cur, fresh = ex.step()
            stayed += len(cur & prev)
            total += len(cur)
            fresh_total += fresh
            prev = set(cur)
        share = total / (2000 * 400)
        self.assertAlmostEqual(share, 0.05, delta=0.004)
        self.assertAlmostEqual(stayed / total, p, delta=0.02)  # P(excluded before | excluded now) = p
        self.assertAlmostEqual(fresh_total / total, 1 - p, delta=0.02)

    def test_share_and_persistence_hold_for_every_p(self):
        for p in (0.0, 0.5, 0.9, 0.97):
            self.check(p)

    def test_trial_reports_identification(self):
        r = fr.trial(0.0, seed=1, cap=5000, n=60, s=0.1)
        self.assertIsNotNone(r["epochs"])
        self.assertGreaterEqual(r["ruled_out"], 0)


if __name__ == "__main__":
    unittest.main()
