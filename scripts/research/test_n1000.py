"""Unit tests for n1000.py. Run: python3 -I -m unittest discover -s scripts/research"""

import math
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deadline as dl  # noqa: E402
import n1000 as nk  # noqa: E402


class Formulas(unittest.TestCase):
    def test_a_matches_the_deadline_study(self):
        for dist in ("exp", "lomax"):
            for d in (1.0, 4.0, 10.0, 100.0):
                self.assertAlmostEqual(nk.a_formula(dist, d), dl.Avail(dist, 0.1).a(d), places=12)

    def test_conditional_lengths_are_at_least_d(self):
        rng = random.Random(1)
        for dist in ("exp", "lomax"):
            xs = [nk.long_length(dist, 10.0, rng) for _ in range(20_000)]
            self.assertGreaterEqual(min(xs), 10.0)
            # The median excess: ln 2 for exp; (lam + d)(2^(1/alpha) - 1) for Lomax.
            med = sorted(xs)[len(xs) // 2] - 10.0
            want = math.log(2) if dist == "exp" else (nk.LAM + 10.0) * (2 ** (1 / nk.ALPHA) - 1)
            self.assertAlmostEqual(med, want, delta=0.05 * want)

    def test_simulated_miss_rate(self):
        # One principal, many independent probe times: the share of misses matches a(D).
        for dist, d in (("exp", 1.0), ("lomax", 10.0)):
            out = nk.Outages(200, dist, d, random.Random(2), warmup=100_000.0)
            hits = probes = 0
            for k in range(2000):
                t = k * 50.0
                out.advance_to(t, t)
                hits += len(out.misses(t, d))
                probes += 200
            self.assertAlmostEqual(hits / probes, nk.a_formula(dist, d), delta=0.15 * nk.a_formula(dist, d))


class Epochs(unittest.TestCase):
    def test_first_is_a_subset_of_all(self):
        out = nk.Outages(100, "exp", 1.0, random.Random(3), warmup=100.0)
        for e in range(300):
            first, every, runs = nk.epoch(out, e * 100.0, 1.0)
            if every is not None:
                self.assertTrue(first <= every)
                if runs == 1:
                    self.assertEqual(first, every)

    def test_early_runs_see_outages_that_end_before_the_last_run(self):
        out = nk.Outages(1, "exp", 1.0, random.Random(4), warmup=0.0)
        out.active, out._next = [(0, -5.0, 3.0)], math.inf
        first, every, runs = nk.epoch(out, 0.0, 1.0)
        self.assertEqual((first, every, runs), ({0}, {0}, 2))


class Scoring(unittest.TestCase):
    def test_uniform_without_exclusions(self):
        sc = nk.Scorer(10)
        rng = random.Random(5)
        for _ in range(100):
            sc.add(set(), rng.getrandbits(10))
        self.assertAlmostEqual(sc.posterior_t(), 0.1)

    def test_matches_the_direct_posterior(self):
        import intersection as ix
        rng = random.Random(6)
        sc = nk.Scorer(6)
        logpost = [0.0] * 6
        for _ in range(40):
            excl = {p for p in range(6) if rng.random() < 0.2}
            bits = rng.getrandbits(6)
            sc.add(excl, bits)
            present_bits = bits & ~sum(1 << p for p in excl)
            n_real = bin(present_bits).count("1")
            m = present_bits & 1
            l_in, l_out = ix.exclusion_likelihoods(6 - len(excl), 0.5, n_real, m, 1.0, 0.0)
            for c in range(6):
                logpost[c] += ix.log_or_neg_inf(l_out if c in excl else l_in)
        self.assertAlmostEqual(sc.posterior_t(), ix.normalise(logpost)[0], places=10)


if __name__ == "__main__":
    unittest.main()
