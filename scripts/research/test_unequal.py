"""Unit tests for unequal.py (UH1). Run: python3 -I -m unittest discover -s scripts/research"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intersection as ix  # noqa: E402
import unequal as uq  # noqa: E402


class Likelihoods(unittest.TestCase):
    def test_equal_rates_match_the_exclusion_model(self):
        for size, n, m, q, r in ((6, 3, 1, 1.0, 0.0), (7, 2, 1, 0.5, 0.1), (5, 0, 0, 0.7, 0.2)):
            got = uq.grouped_likelihoods(((0.5, size),), n, m, q, r)
            want_in, want_out = ix.exclusion_likelihoods(size, 0.5, n, m, q, r)
            self.assertAlmostEqual(got[0.5], want_in, places=12)
            self.assertAlmostEqual(got[None], want_out, places=12)

    def test_unequal_rates_all_present_match_the_cover_model(self):
        rates = [0.9, 0.9, 0.9, 0.1, 0.1, 0.3]
        counts = ((0.1, 2), (0.3, 1), (0.9, 3))
        for n, m, q, r in ((3, 1, 1.0, 0.0), (2, 1, 0.6, 0.1), (4, 2, 0.5, 0.2)):
            want = ix.cover_likelihoods(rates, n, m, q, r)
            got = uq.grouped_likelihoods(counts, n, m, q, r)
            for c, v in enumerate(rates):
                self.assertAlmostEqual(got[v], want[c], places=12)

    def test_likelihoods_sum_to_one(self):
        counts = ((0.1, 3), (0.9, 2))
        for q, r in ((1.0, 0.0), (0.4, 0.15)):
            tot = {}
            for n in range(6):
                for m in range(n + 1):
                    for k, v in uq.grouped_likelihoods(counts, n, m, q, r).items():
                        tot[k] = tot.get(k, 0.0) + v
            for v in tot.values():
                self.assertAlmostEqual(v, 1.0, places=12)


class Scoring(unittest.TestCase):
    def test_scorer_with_equal_rates_matches_the_exclusion_likelihoods(self):
        hist = uq.simulate([0.5] * 8, 1.0, 0.0, 0.2, seed=1, epochs=60)
        sc = uq.Scorer([0.5] * 8, 1.0, 0.0)
        want = [0.0] * 8
        for e in hist:
            sc.add(e)
            l_in, l_out = ix.exclusion_likelihoods(sum(e.present), 0.5, e.n, e.m, 1.0, 0.0)
            for c, p in enumerate(e.present):
                want[c] += ix.log_or_neg_inf(l_in if p else l_out)
        for a, b in zip(sc.posterior(), ix.normalise(want)):
            self.assertAlmostEqual(a, b, places=12)

    def test_no_exclusion_reveals_no_status(self):
        hist = uq.simulate([0.9, 0.1, 0.5], 1.0, 0.0, 0.0, seed=2, epochs=50)
        self.assertTrue(all(not e.status and all(e.present) for e in hist))
        self.assertEqual(uq.e2_samples(hist, 50, 3), [[0, 0]] * 3)

    def test_group_posterior(self):
        self.assertAlmostEqual(uq.group_posterior_high((0, 0), 0.1, 0.9), 0.5)
        self.assertAlmostEqual(uq.group_posterior_high((1, 1), 0.1, 0.9), 0.9)
        self.assertAlmostEqual(uq.group_posterior_high((2, 2), 0.1, 0.9), 81 / 82)
        self.assertAlmostEqual(uq.group_posterior_high((1, 2), 0.1, 0.9), 0.5)

    def test_e_rates_plug_in_three_values(self):
        hist = [uq.Epoch((False, False, True), 0, 0, {0: True, 1: False}),
                uq.Epoch((False, False, True), 0, 0, {0: True, 1: False})]
        self.assertEqual(uq.e_rates(hist, 2, 3, 0.1, 0.9), [0.9, 0.1, 0.5])


if __name__ == "__main__":
    unittest.main()
