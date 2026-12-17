"""Unit tests for removal.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import removal as rm  # noqa: E402


class Simulate(unittest.TestCase):
    def test_no_corrupt_mix_installs_every_epoch(self):
        r = rm.simulate(0.5, 0.5, 0, True, 100, random.Random(1), stop_when_clean=False)
        self.assertEqual((r["sybils"], r["discards"], r["capped"]), (0, 0, 0))

    def test_removal_discards_at_most_once_per_corrupt_mix(self):
        for c in (1, 3, 10):
            r = rm.simulate(0.0, 1.0, c, True, 1000, random.Random(c))
            self.assertEqual(r["discards"], c)
            self.assertEqual(r["corrupt_left"], 0)

    def test_without_removal_every_run_is_discarded(self):
        r = rm.simulate(0.0, 1.0, 1, False, 20, random.Random(2), stop_when_clean=False)
        self.assertEqual((r["discards"], r["capped"]), (20 * rm.CAP_RUNS, 20))

    def test_empty_standby_halts(self):
        r = rm.simulate(0.0, 1.0, 4, True, 10, random.Random(3), pool=4, stop_when_clean=False)
        self.assertEqual(r["discards"], 2)  # two corrupt removed, then no standby is left
        self.assertGreater(r["halted_epochs"], 0)

    def test_sybil_share_without_removal(self):
        r = rm.simulate(0.05, 0.95, 1, False, 20_000, random.Random(4), stop_when_clean=False)
        self.assertAlmostEqual(r["sybils"] / 20_000, 1 - 0.95 ** 50, delta=0.01)


if __name__ == "__main__":
    unittest.main()
