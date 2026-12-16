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


class Exclusion(unittest.TestCase):
    """non-checker-exclusion-study.md XH6-XH9."""

    def test_present_likelihood_matches_the_cover_model(self):
        for size, n, m, q, r in ((6, 3, 1, 1.0, 0.0), (6, 2, 1, 0.5, 0.1), (5, 0, 0, 0.7, 0.2)):
            want = ix.cover_likelihoods([0.5] * size, n, m, q, r)[0]
            got, _ = ix.exclusion_likelihoods(size, 0.5, n, m, q, r)
            self.assertAlmostEqual(got, want, places=12)

    def test_excluded_likelihood_matches_a_present_set_without_the_candidate(self):
        # An excluded candidate contributes nothing: P(n, m) over the present set alone.
        _, got = ix.exclusion_likelihoods(5, 0.5, 2, 1, 0.6, 0.2)
        want = ix.binom_pmf(2, 5, 0.5) * ix.binom_pmf(1, 2, 0.2)
        self.assertAlmostEqual(got, want, places=12)

    def test_likelihoods_sum_to_one(self):
        for size in (1, 4, 7):
            for q, r in ((1.0, 0.0), (0.4, 0.15)):
                tot_in = tot_out = 0.0
                for n in range(size + 1):
                    for m in range(n + 1):
                        a, b = ix.exclusion_likelihoods(size, 0.5, n, m, q, r)
                        tot_in += a
                        tot_out += b
                self.assertAlmostEqual(tot_in, 1.0, places=12)
                self.assertAlmostEqual(tot_out, 1.0, places=12)

    def test_no_exclusions_keep_the_posterior_uniform(self):
        run = ix.ExclusionRun(10, 0.5, 1.0, 0.0, 0.0, 0, seed=3)
        for _ in range(50):
            run.step()
        for x in run.posterior():
            self.assertAlmostEqual(x, 0.1, places=12)

    def test_excluded_while_b_is_observed_rules_a_candidate_out(self):
        run = ix.ExclusionRun(10, 0.5, 1.0, 0.0, 0.0, 0, seed=4, b=1, force_t=True)
        while run.last_m == 0:
            run.step()
        self.assertEqual(run.posterior()[0], 0.0)

    def test_p2_keeps_a_principal_out_for_k_more_epochs(self):
        run = ix.ExclusionRun(3, 0.5, 1.0, 0.0, 1.0, 2, seed=5)
        run.step()
        self.assertEqual(run.remaining, [2, 2, 2])
        run.step()
        run.step()
        self.assertEqual(run.remaining, [0, 0, 0])


if __name__ == "__main__":
    unittest.main()
