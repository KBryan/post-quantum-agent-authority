"""Diagnostic run after the main run (fresh-exclusions-study.md §3.2). For each p, the same seeds as
the main run: the epoch at which T is first excluded (1 if at the start), and whether T was
identified only after that. Not a replacement for the recorded results."""
import math
import random
import statistics
import sys

sys.path.insert(0, "scripts/research")
import fresh as fr  # noqa: E402
import n1000 as nk  # noqa: E402

print("p, median first T exclusion epoch, 1/(s(1-p)) * ln 2, median identification epoch,"
      " share of identified trials identified after T's first exclusion")
for i, p in enumerate(fr.PS):
    firsts, idents, after = [], [], 0
    for t in range(100):
        seed = 70_000_000 + 1000 * i + t
        ex = fr.MarkovExclusion(fr.N, fr.S, p, random.Random(f"{seed}/exclusion"))
        draws = random.Random(f"{seed}/cover")
        sc = nk.Scorer(fr.N)
        first = None
        for e in range(1, 20_001):
            excluded, _ = ex.step()
            if first is None and 0 in excluded:
                first = e
            sc.add(excluded, draws.getrandbits(fr.N))
            if e % 10 == 0 and sc.posterior_t() >= 0.95:
                idents.append(e)
                after += first is not None and first <= e
                break
        firsts.append(first if first is not None else math.inf)
    wait = math.log(2) / (fr.S * (1 - p)) if p < 1 else math.inf
    print(p, statistics.median(firsts), round(wait, 1), statistics.median(idents) if idents else None,
          "%d/%d" % (after, len(idents)))
