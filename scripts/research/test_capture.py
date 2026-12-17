"""Unit tests for capture.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture as cp  # noqa: E402


class Trial(unittest.TestCase):
    def test_all_corrupt_pool_is_captured_at_once(self):
        self.assertEqual(cp.trial(random.Random(1), "T-remove", m=5, c=5), 0)

    def test_stall_never_captures_with_an_honest_mix_in_the_cascade(self):
        rng = random.Random(2)
        for _ in range(200):
            r = cp.trial(rng, "T-stall", m=10, c=2, run_cap=50)
            self.assertIn(r, (None, 0))  # 0 only if no honest mix was in the cascade at all

    def test_remove_captures_when_enough_corrupt_mixes_exist(self):
        rng = random.Random(3)
        for _ in range(200):
            r = cp.trial(rng, "T-remove", m=10, c=3)
            self.assertIsNotNone(r)
            self.assertLessEqual(r, 7)  # at most every honest mix is removed

    def test_too_few_corrupt_mixes_halt_instead(self):
        rng = random.Random(4)
        self.assertIsNone(cp.trial(rng, "T-remove", m=10, c=2))

    def test_mean_matches_order_statistic(self):
        rng = random.Random(5)
        res = [cp.trial(rng, "T-remove", m=30, c=5) for _ in range(20_000)]
        self.assertAlmostEqual(sum(res) / len(res), 3 * 31 / 6 - 3, delta=0.25)


if __name__ == "__main__":
    unittest.main()
