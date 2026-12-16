import random, sys
sys.path.insert(0, 'scripts/research')
import n1000 as nk
print("Repeat-exclusion diagnostic: share of excluded principal-epochs (all runs) whose principal")
print("was also excluded in the previous epoch; N = 1,000, 2,000 epochs, one seed per case")
for dist, d in (("lomax", 100.0), ("exp", 4.0)):
    out = nk.Outages(1000, dist, d, random.Random(f"diag/{dist}"), nk.WARMUP[dist])
    prev, total, repeat = set(), 0, 0
    for e in range(2000):
        _, xall, _ = nk.epoch(out, e * nk.T_EPOCH, d)
        if xall is None:
            prev = set()
            continue
        total += len(xall)
        repeat += len(xall & prev)
        prev = xall
    print(dist, d, "excluded principal-epochs:", total, "repeats:", repeat, "share: %.3f" % (repeat / total))
