#!/usr/bin/env python3
"""Removing a mix proven by a receipt: liveness and damage (docs/research/mix-removal-study.md).

Research only. Python standard library only.

A pool of mixes, `c` of them corrupt and first in line: they fill the initial cascade and the front
of the standby queue. Each epoch has up to CAP_RUNS runs. In a run with a corrupt mix in the
cascade, one of them, chosen uniformly, attempts a swap: success (p_s) installs a Sybil and ends
the epoch; detection (p_d) discards and re-runs, and under R1 removes that mix and puts the next
standby in its place; otherwise the run expires and re-runs. A run with no corrupt mix installs.

The per-attempt probabilities come from sybil-swap-denial-study.md (`sh.json`).

Usage: python3 -I scripts/research/removal.py <outdir> <path to sh.json>
"""

import json
import random
import sys

CASCADE = 3
POOL = 30
CAP_RUNS = 50


def simulate(p_s, p_d, c, removal, epochs, rng, pool=POOL, cascade=CASCADE, stop_when_clean=True):
    order = list(range(pool))  # 0..c-1 corrupt, first in line
    active = order[:cascade]
    standby = order[cascade:]
    sybils = discards = capped = halted_epochs = epochs_run = 0
    halted = False
    for _ in range(epochs):
        epochs_run += 1
        if halted:
            halted_epochs += 1
            continue
        corrupt = [m for m in active if m < c]
        if not corrupt:
            if stop_when_clean and not any(m < c for m in standby):
                break
            continue
        for _ in range(CAP_RUNS):
            corrupt = [m for m in active if m < c]
            if not corrupt:
                break  # installs honestly
            attacker = rng.choice(corrupt)
            u = rng.random()
            if u < p_s:
                sybils += 1
                break
            if u < p_s + p_d:
                discards += 1
                if removal:
                    i = active.index(attacker)
                    if standby:
                        active[i] = standby.pop(0)
                    else:
                        halted = True
                        break
        else:
            capped += 1
    return {"sybils": sybils, "discards": discards, "capped": capped,
            "halted_epochs": halted_epochs, "epochs_run": epochs_run,
            "corrupt_left": sum(1 for m in active + standby if m < c)}


def probabilities(sh, case, policy, m):
    for r in sh["cases"][case]["rows"]:
        if (r["policy"], r["m"], r["kind"]) == (policy, m, "dummy"):
            return r["p_s"], r["p_d"]
    raise KeyError((case, policy, m))


SETTINGS = {"lomax H-20 m=10": ("lomax", "H-20", 10), "exp H-20 m=15": ("exp", "H-20", 15),
            "lomax H-10 m=0": ("lomax", "H-10", 0)}


def run(sh, r0_epochs=10_000, r1_trials=20_000, r1_epochs=10_000, seed=97_000_000):
    out = {}
    for name, (case, policy, m) in SETTINGS.items():
        p_s, p_d = probabilities(sh, case, policy, m)
        r0 = simulate(p_s, p_d, 1, False, r0_epochs, random.Random(f"{seed}/{name}/r0"),
                      stop_when_clean=False)
        row = {"p_s": p_s, "p_d": p_d,
               "r0": {**r0, "sybil_share": r0["sybils"] / r0_epochs,
                      "capped_share": r0["capped"] / r0_epochs,
                      "predicted_sybil_share": 1 - (1 - p_s) ** CAP_RUNS},
               "r1": {}}
        for c in (1, 3, 10):
            rng = random.Random(f"{seed}/{name}/r1/{c}")
            res = [simulate(p_s, p_d, c, True, r1_epochs, rng) for _ in range(r1_trials)]
            row["r1"][c] = {
                "mean_sybils": sum(x["sybils"] for x in res) / r1_trials,
                "predicted_sybils": c * p_s / p_d,
                "max_discards": max(x["discards"] for x in res),
                "mean_discards": sum(x["discards"] for x in res) / r1_trials,
                "trials_with_corrupt_left": sum(1 for x in res if x["corrupt_left"]),
                "capped_epochs": sum(x["capped"] for x in res),
                "mean_epochs_until_clean": sum(x["epochs_run"] for x in res) / r1_trials}
        out[name] = row
    return out


def main(outdir, sh_path):
    with open(sh_path) as f:
        sh = json.load(f)
    out = run(sh)
    with open(f"{outdir}/mh.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
