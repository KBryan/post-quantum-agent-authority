"""Unit tests for outages.py. Run: python3 -I -m unittest discover -s scripts/research"""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import outages as ou  # noqa: E402


class Shares(unittest.TestCase):
    def test_total_offline_share_is_kept(self):
        for rho in (0.0, 0.5, 0.9):
            pi_i, pi_s = ou.shares(rho)
            self.assertAlmostEqual(1 - (1 - pi_i) * (1 - pi_s), ou.PI_OFF)
            self.assertAlmostEqual(pi_s, ou.PI_OFF * rho)

    def test_group_rates_keep_the_total_exclusion_rate(self):
        for rho in (0.0, 0.5, 0.9):
            a_g, a_i = ou.group_rates(rho)
            self.assertAlmostEqual(1 - (1 - a_g) * (1 - a_i), 0.1)


class Processes(unittest.TestCase):
    def test_no_provider_outage_when_rho_is_zero(self):
        p = ou.Recorded(0.0, random.Random(1))
        for t in (0.0, 5.0, 1e6):
            self.assertEqual(p.first_online(t), t)

    def test_recorded_answers_out_of_order(self):
        p = ou.Recorded(0.3, random.Random(2))
        late = p.first_online(50.0)
        early = p.first_online(1.0)
        self.assertGreaterEqual(early, 1.0)
        self.assertEqual(p.first_online(50.0), late)

    def test_principal_needs_both_online(self):
        own, prov = ou.Recorded(0.0, random.Random(3)), ou.Recorded(0.0, random.Random(4))
        # own offline on [0, 2), provider offline on [1, 3): online first at 3.
        own.starts, own.online, own.ends = [0.0, 2.0], [False, True], [2.0, float("inf")]
        prov.starts, prov.online, prov.ends = [0.0, 1.0, 3.0], [True, False, True], [1.0, 3.0, float("inf")]
        self.assertEqual(ou.Principal(own, prov).first_online(0.0), 3.0)
        self.assertEqual(ou.Principal(own, prov).first_online(4.0), 4.0)

    def test_shared_provider(self):
        ps = ou.population(20, 2, 0.9, random.Random(5))
        self.assertIs(ps[0].provider, ps[9].provider)
        self.assertIsNot(ps[0].provider, ps[10].provider)


class Identification(unittest.TestCase):
    def test_identify_finishes_with_a_strong_signal(self):
        a, b = ou.identify(12, 3, 0.5, seed=6, cap=4000)
        self.assertIsNotNone(a)
        self.assertIsNotNone(b)
        self.assertLessEqual(b, a)


if __name__ == "__main__":
    unittest.main()
