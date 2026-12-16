"""Diagnostic run after the main run (exclusion-alternatives-study.md §3.2, AH4). Under P1 with the
target denied in every check window, how many rivals were excluded in every epoch so far, alongside
the target? Such a rival ties with the target. Same seeds as the main run. Not a replacement for
the recorded results."""
import random
import statistics
import sys

sys.path.insert(0, "scripts/research")
import alternatives as al  # noqa: E402
import n1000 as nk  # noqa: E402

print("case, epoch, mean rivals excluded in every epoch so far, share of trials with at least one")
for i, dist in enumerate(al.CASES):
    d = al.CASES[dist]
    ties = {10: [], 20: [], 50: [], 100: []}
    for t in range(100):
        seed = 90_000_000 + 1000 * i + t
        out = nk.Outages(al.N, dist, d, random.Random(f"{seed}/outages"), nk.WARMUP[dist])
        always = None
        for e in range(1, 101):
            s = (e - 1) * nk.T_EPOCH
            out.advance_to(s + nk.CAP_RUNS * d, s)
            ex, _, _ = al.install(lambda r: out.misses(s + r * d, d), 0, {0})
            if ex is not None:
                rivals = ex - {0}
                always = rivals if always is None else always & rivals
            if e in ties:
                ties[e].append(len(always or ()))
    for e, v in ties.items():
        print(dist, e, round(statistics.mean(v), 2), sum(1 for x in v if x) / len(v))
