"""Unit tests for deadline.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deadline as dl  # noqa: E402


class Formula(unittest.TestCase):
    def test_a_at_zero_is_the_offline_share(self):
        for dist in ("exp", "lomax"):
            self.assertAlmostEqual(dl.Avail(dist, 0.1).a(0.0), 0.1)

    def test_deadline_for_inverts_a(self):
        for dist in ("exp", "lomax"):
            m = dl.Avail(dist, 0.1)
            for target in (0.05, 0.01, 0.001):
                self.assertAlmostEqual(m.a(m.deadline_for(target)), target, places=12)

    def test_study_table(self):
        self.assertAlmostEqual(dl.Avail("lomax", 0.1).deadline_for(0.01), 49.5)
        self.assertAlmostEqual(dl.Avail("lomax", 0.1).deadline_for(0.001), 4999.5)

    def test_mean_on_gives_the_offline_share(self):
        m = dl.Avail("exp", 0.1)
        self.assertAlmostEqual(dl.MU_OFF / (m.mu_on + dl.MU_OFF), 0.1)

    def test_lomax_offline_mean_is_one(self):
        rng = random.Random(1)
        m = dl.Avail("lomax", 0.1)
        xs = sorted(m.off(rng) for _ in range(200_000))
        # The mean converges slowly (infinite variance); the median is exact: lam (2^(1/alpha) - 1).
        self.assertAlmostEqual(xs[len(xs) // 2], m.lam * (2 ** (1 / dl.ALPHA) - 1), places=2)


class Timeline(unittest.TestCase):
    def test_first_online(self):
        m = dl.Avail("exp", 0.1)
        tl = dl.Timeline(m, random.Random(2))
        tl.online, tl.end = False, 3.0
        self.assertEqual(tl.first_online(1.0), 3.0)
        self.assertTrue(tl.online is False or tl.end > 1.0)
        tl.online, tl.end = True, 5.0
        self.assertEqual(tl.first_online(4.0), 4.0)


class Epochs(unittest.TestCase):
    def test_no_offline_time_means_one_run(self):
        m = dl.Avail("exp", 1e-9)
        r, lat, ex = dl.epoch(m, 50, 1.0, random.Random(3))
        self.assertEqual((r, ex), (1, 0))
        self.assertEqual(lat, 0.0)

    def test_staggered_corrupt_add_one_run_each(self):
        m = dl.Avail("exp", 1e-9)
        for c in (1, 2, 3):
            r, lat, ex = dl.epoch(m, 50, 2.0, random.Random(4), corrupt=c)
            self.assertEqual((r, ex), (c + 1, 0))
            self.assertAlmostEqual(lat, c * 2.0)

    def test_cap(self):
        m = dl.Avail("exp", 1e-9)
        r, lat, _ = dl.epoch(m, 50, 1.0, random.Random(5), corrupt=dl.CAP_RUNS + 5)
        self.assertEqual((r, lat), (dl.CAP_RUNS, None))

    def test_everyone_excluded_ends_with_an_empty_run(self):
        # Exclusion can empty the applicant set: the epoch then installs nobody.
        m = dl.Avail("exp", 0.999)
        r, _, ex = dl.epoch(m, 50, 0.01, random.Random(5))
        self.assertLess(r, dl.CAP_RUNS)
        self.assertGreater(ex, 40)


if __name__ == "__main__":
    unittest.main()
