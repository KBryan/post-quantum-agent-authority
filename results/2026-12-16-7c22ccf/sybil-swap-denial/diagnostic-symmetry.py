"""Diagnostic run after the main run (sybil-swap-denial-study.md §3, SH6). For each configuration
with both a dummy and a real-key swap, the success counts and the Poisson z-score of their
difference, (x_real - x_dummy) / sqrt(x_real + x_dummy). Reads sh.json; runs nothing new."""
import json
import math
import sys

res = json.load(open(sys.argv[1]))
print("case, policy, m, successes dummy, successes real, ratio real/dummy, z")
for dist, c in res["cases"].items():
    rows = {(r["policy"], r["m"], r["kind"]): r["success"] for r in c["rows"]}
    for (p, m, kind), x in rows.items():
        if kind != "real" or (p, m, "dummy") not in rows:
            continue
        y = rows[(p, m, "dummy")]
        ratio = round(x / y, 3) if y else None
        z = round((x - y) / math.sqrt(x + y), 2) if x + y else None
        print(dist, p, m, y, x, ratio, z)
