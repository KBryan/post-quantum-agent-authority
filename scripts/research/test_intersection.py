#!/usr/bin/env python3
"""Unit tests for intersection.py. Run: python3 -I -m unittest discover -s scripts/research"""

import math
import unittest

import intersection as ix


class Likelihoods(unittest.TestCase):
    def test_binomial_sums_to_one(self):
        for n in (0, 1, 7, 30):
            for r in (0.0, 0.05, 0.5, 1.0):
                self.assertAlmostEqual(sum(ix.binom_pmf(k, n, r) for k in range(n + 1)), 1.0, places=12)

    def test_in_likelihood_sums_to_one(self):
        for n in (1, 5, 20):
            for q, r in ((1.0, 0.0), (0.5, 0.05), (0.2, 0.2)):
                self.assertAlmostEqual(sum(ix.epoch_likelihoods(n, m, q, r)[0] for m in range(n + 1)), 1.0, places=12)

    def test_no_behavioural_signal_means_equal_likelihoods(self):
        # Bernoulli(r) + Binomial(n - 1, r) = Binomial(n, r)  (IH4)
        for n in (1, 4, 25):
            for m in range(n + 1):
                l_in, l_out = ix.epoch_likelihoods(n, m, 0.3, 0.3)
                self.assertAlmostEqual(l_in, l_out, places=14)


class Posterior(unittest.TestCase):
    def test_perfect_intersection_eliminates_absentees(self):
        run = ix.Run(20, 0.5, 1.0, 1.0, 0.0, seed=7)
        present = run.step()
        post = run.posterior()
        for c in range(20):
            if not present[c]:
                self.assertEqual(post[c], 0.0)
        self.assertGreater(post[0], 0.0)  # T is always present when p_t = 1

    def test_uniform_participation_keeps_uniform_posterior(self):
        run = ix.Run(30, 1.0, 1.0, 0.9, 0.05, seed=11)
        for _ in range(40):
            run.step()
        for x in run.posterior():
            self.assertAlmostEqual(x, 1 / 30, places=12)

    def test_identification_happens_with_a_strong_signal(self):
        res = ix.time_to_identify(50, 0.5, 0.5, 1.0, 0.0, seed=3)
        self.assertIsNotNone(res)

    def test_target_never_eliminated(self):
        # The true target always keeps non-zero posterior (the model is consistent).
        for seed in range(20):
            run = ix.Run(40, 0.5, 0.5, 0.7, 0.1, seed=seed)
            for _ in range(60):
                run.step()
            self.assertGreater(run.posterior()[0], 0.0)

    def test_median_counts_capped_runs_as_infinite(self):
        self.assertIsNone(ix.median_or_none([1, 2], trials=5))
        self.assertEqual(ix.median_or_none([1, 2, 3], trials=4), 2.5)
        self.assertEqual(ix.median_or_none([1, 2, 3], trials=5), 3)  # [1, 2, 3, inf, inf]


class Cover(unittest.TestCase):
    def test_poisson_binomial_matches_binomial(self):
        pb = ix.poisson_binomial([0.3] * 6)
        for k in range(7):
            self.assertAlmostEqual(pb[k], ix.binom_pmf(k, 6, 0.3), places=14)

    def test_cover_likelihoods_sum_to_one(self):
        rates = [0.9, 0.2, 0.5, 0.7]
        for c in range(4):
            tot = sum(ix.cover_likelihoods(rates, n, m, 0.6, 0.1)[c] for n in range(5) for m in range(n + 1))
            self.assertAlmostEqual(tot, 1.0, places=12)

    def test_equal_rates_keep_uniform_posterior(self):
        run = ix.CoverRun([0.5] * 12, 1.0, 0.0, seed=5)
        for _ in range(100):
            run.step()
        for x in run.posterior():
            self.assertAlmostEqual(x, 1 / 12, places=12)

    def test_equal_rates_within_a_group_stay_equal(self):
        run = ix.CoverRun([0.9] * 4 + [0.1] * 4, 1.0, 0.0, seed=9)
        for _ in range(100):
            run.step()
        post = run.posterior()
        for x in post[1:4]:
            self.assertAlmostEqual(x, post[0], places=12)
        self.assertNotAlmostEqual(post[0], post[4], places=3)


if __name__ == "__main__":
    unittest.main()
