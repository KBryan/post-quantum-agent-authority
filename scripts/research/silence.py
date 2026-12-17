#!/usr/bin/env python3
"""Policies for a mix blamed for silence (docs/research/silent-mix-policy-study.md).

Research only. Python standard library only.

A pool of M mixes, ids below c corrupt, a cascade of 3. An epoch has up to RUNS runs and ends at
the first run in which every active hop posts in time. In a failed run the board blames the first
silent hop only, and the policy acts on that one blame. An installed roster from a cascade of only
corrupt mixes leaks the epoch.

Policies: T-stall, T-remove, Cap(k), Repeat(r), Vetted(V), Suspend, Suspend-redrawn.
Adversaries: A0 (honest outages with probability q per active honest mix per run), A1 (capturer),
A2 (staller: corrupt mixes are silent whenever active).

Usage: python3 -I scripts/research/silence.py <outdir>
"""

import json
import math
import random
import statistics
import sys
from multiprocessing import Pool

M = 100
C = 10
CASCADE = 3
RUNS = 50
EPOCHS = 52
TRIALS = 10_000
LONG_TRIALS = 1_000
LONG_EPOCHS = 10_000
SEED = 99_000_000


# ---------------------------------------------------------------- analytic

def p_h3(h, m=M, c=C):
    """P(exactly h honest mixes precede the third corrupt one in a random order)."""
    if h < 0 or h > m - c:
        return 0.0
    return math.comb(h + 2, 2) * math.comb(m - h - 3, c - 3) / math.comb(m, c)


def cdf_h3(d, m=M, c=C):
    return sum(p_h3(h, m, c) for h in range(0, d + 1))


def mean_cap_epoch(k, m=M, c=C):
    return sum(max(1, math.ceil(h / k)) * p_h3(h, m, c) for h in range(0, m - c + 1))


def h3(order, c=C):
    """Honest mixes ahead of the third corrupt mix in `order`."""
    seen = 0
    for i, x in enumerate(order):
        if x < c:
            seen += 1
            if seen == 3:
                return i - 2
    return None


# ---------------------------------------------------------------- policies with removal

def _failures(active, adversary, rng, q, c):
    if adversary == "A0":
        return [x for x in active if x >= c and rng.random() < q]
    if adversary == "A2":
        return [x for x in active if x < c]
    return []


def removal_trial(rng, policy, adversary, *, k=1, r=3, v=20, q=0.02, m=M, c=C,
                  epochs=EPOCHS, runs=RUNS, stop_at_leak=False, order=None):
    """One trial of T-stall, T-remove, Cap, Repeat or Vetted.

    Returns leaked and stalled epoch counts, the first leaking epoch, whether the cascade halted
    and in which epoch, and the number of runs with a denial.
    """
    if order is None:
        order = list(range(m))
        rng.shuffle(order)
    active = list(order[:CASCADE])
    queue = list(range(m, m + v)) if policy == "Vetted" else list(order[CASCADE:])
    blames = {}
    out = {"leaked": 0, "stalled": 0, "capture_epoch": None, "halt_epoch": None, "denied_runs": 0}
    halted = False
    for epoch in range(1, epochs + 1):
        if halted:
            out["stalled"] += 1
            continue
        removed_this_epoch = 0
        installed = False
        for _ in range(runs):
            honest = [x for x in active if x >= c]
            failed = _failures(active, adversary, rng, q, c)
            if adversary == "A1" and honest:
                if policy in ("T-remove", "Vetted"):
                    can_remove = True
                elif policy == "Cap":
                    can_remove = removed_this_epoch < k
                elif policy == "Repeat":
                    can_remove = True
                else:
                    can_remove = False
                if can_remove:
                    if policy == "Repeat":
                        victim = max(honest, key=lambda x: (blames.get(x, 0), -active.index(x)))
                    else:
                        victim = rng.choice(honest)
                    failed = [victim]
                    out["denied_runs"] += 1
            if not failed:
                installed = True
                if not honest:
                    out["leaked"] += 1
                    if out["capture_epoch"] is None:
                        out["capture_epoch"] = epoch
                break
            blamed = min(failed, key=active.index)  # the first silent hop
            remove = False
            if policy in ("T-remove", "Vetted"):
                remove = True
            elif policy == "Cap" and removed_this_epoch < k:
                remove = True
            elif policy == "Repeat":
                blames[blamed] = blames.get(blamed, 0) + 1
                remove = blames[blamed] >= r
            if remove:
                removed_this_epoch += 1
                if not queue:
                    halted = True
                    out["halt_epoch"] = epoch
                    break
                active[active.index(blamed)] = queue.pop(0)
        if not installed:
            out["stalled"] += 1
        if stop_at_leak and out["capture_epoch"] is not None:
            break
    return out


# ---------------------------------------------------------------- suspension

def suspend_trial(rng, adversary, *, redraw=False, d=3, q=0.02, m=M, c=C, epochs=EPOCHS,
                  runs=RUNS, order=None):
    """One trial of Suspend (fixed priority order) or Suspend-redrawn.

    A blamed mix is suspended for the rest of the epoch. Suspensions end at each epoch.
    """
    if order is None:
        order = list(range(m))
        rng.shuffle(order)
    out = {"leaked": 0, "stalled": 0, "capture_epoch": None, "halt_epoch": None,
           "denied_runs": 0, "failed_runs": 0}
    for epoch in range(1, epochs + 1):
        if redraw and epoch > 1:
            rng.shuffle(order)
        denied = set()
        if adversary == "A1":
            h = h3(order, c)
            if h is not None and h <= d:
                denied = {x for x in order[: h + 3] if x >= c}
        suspended = set()
        installed = False
        for _ in range(runs):
            active = [x for x in order if x not in suspended][:CASCADE]
            if len(active) < CASCADE:
                break
            if adversary == "A1":
                failed = [x for x in active if x in denied]
                if failed:
                    out["denied_runs"] += 1
            else:
                failed = _failures(active, adversary, rng, q, c)
            if not failed:
                installed = True
                if all(x < c for x in active):
                    out["leaked"] += 1
                    if out["capture_epoch"] is None:
                        out["capture_epoch"] = epoch
                break
            out["failed_runs"] += 1
            suspended.add(min(failed, key=active.index))
        if not installed:
            out["stalled"] += 1
    return out


# ---------------------------------------------------------------- experiments

def _job(spec):
    name, policy, adversary, kw, trials, long = spec
    rng = random.Random(f"{SEED}/{name}")
    res = []
    for _ in range(trials):
        if policy.startswith("Suspend"):
            res.append(suspend_trial(rng, adversary, redraw=(policy == "Suspend-redrawn"), **kw))
        else:
            res.append(removal_trial(rng, policy, adversary, **kw))
    return name, summarise(res, kw.get("epochs", EPOCHS))


def summarise(res, epochs):
    n = len(res)
    caps = [x["capture_epoch"] for x in res if x["capture_epoch"] is not None]
    leak_share = [x["leaked"] / epochs for x in res]
    out = {
        "trials": n,
        "leaked_epoch_share": statistics.mean(leak_share),
        "leaked_epoch_share_se": statistics.pstdev(leak_share) / math.sqrt(n),
        "stalled_epoch_share": statistics.mean(x["stalled"] / epochs for x in res),
        "trials_with_a_leak": sum(1 for x in res if x["leaked"]),
        "trials_leaking_every_epoch": sum(1 for x in res if x["leaked"] == epochs),
        "trials_with_a_stall": sum(1 for x in res if x["stalled"]),
        "trials_halted": sum(1 for x in res if x["halt_epoch"] is not None),
        "trials_halted_in_epoch_1": sum(1 for x in res if x["halt_epoch"] == 1),
        "captured": len(caps),
        "mean_capture_epoch": statistics.mean(caps) if caps else None,
        "median_capture_epoch": statistics.median(caps) if caps else None,
        "mean_denied_runs": statistics.mean(x["denied_runs"] for x in res),
    }
    if "failed_runs" in res[0]:
        out["mean_failed_runs_per_epoch"] = statistics.mean(x["failed_runs"] / epochs for x in res)
    return out


def specs():
    s = []
    long = {"epochs": LONG_EPOCHS, "stop_at_leak": True}
    # PH1: capture time under caps.
    for k in (1, 3):
        s.append((f"PH1/Cap({k})/A1", "Cap", "A1", dict(long, k=k), LONG_TRIALS, True))
    # PH2: repeated blames.
    s.append(("PH2/Repeat(3)/A1", "Repeat", "A1", {"r": 3}, TRIALS, False))
    # PH3: vetted replacements.
    s.append(("PH3/Vetted(20)/A1", "Vetted", "A1", {"v": 20}, TRIALS, False))
    # PH4: suspension against a concurrent budget D.
    for d in (1, 3, 10, 25):
        s.append((f"PH4/Suspend/A1/D={d}", "Suspend", "A1", {"d": d}, TRIALS, False))
    # PH5: redrawn priority order.
    s.append(("PH5/Suspend-redrawn/A1/D=3", "Suspend-redrawn", "A1", {"d": 3}, TRIALS, False))
    # PH6: honest outages alone.
    s.append(("PH6/T-remove/A0/long", "T-remove", "A0", dict(long, q=0.02), LONG_TRIALS, True))
    s.append(("PH6/Suspend/A0", "Suspend", "A0", {"q": 0.02}, TRIALS, False))
    # PH7 and the comparison table: every policy against every adversary over 52 epochs.
    pols = [("T-stall", {}), ("T-remove", {}), ("Cap", {"k": 1}), ("Repeat", {"r": 3}),
            ("Vetted", {"v": 20}), ("Suspend", {}), ("Suspend-redrawn", {})]
    for adv in ("A0", "A1", "A2"):
        for pol, kw in pols:
            kw = dict(kw)
            if adv == "A0":
                kw["q"] = 0.02
            if adv == "A1" and pol.startswith("Suspend"):
                kw["d"] = 3
            label = pol if not kw.get("k") and not kw.get("r") and not kw.get("v") else \
                f"{pol}({kw.get('k') or kw.get('r') or kw.get('v')})"
            s.append((f"table/{adv}/{label}", pol, adv, kw, TRIALS, False))
    return s


def predictions():
    return {
        "P(H3=0)": p_h3(0), "P(H3<=1)": cdf_h3(1), "P(H3<=3)": cdf_h3(3),
        "P(H3<=10)": cdf_h3(10), "P(H3<=25)": cdf_h3(25),
        "mean_H3": sum(h * p_h3(h) for h in range(M - C + 1)),
        "cap_epoch_k1": mean_cap_epoch(1), "cap_epoch_k3": mean_cap_epoch(3),
        "repeat3_denied_runs": 3 * sum(h * p_h3(h) for h in range(M - C + 1)),
        "redrawn_any_leak_D3": 1 - (1 - cdf_h3(3)) ** EPOCHS,
        "initial_has_corrupt": 1 - math.comb(M - C, 3) / math.comb(M, 3),
    }


def main(outdir):
    with Pool() as pool:
        results = dict(pool.map(_job, specs()))
    out = {"M": M, "c": C, "cascade": CASCADE, "runs_per_epoch": RUNS, "epochs": EPOCHS,
           "seed": SEED, "predictions": predictions(), "results": results}
    with open(f"{outdir}/silence.json", "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
