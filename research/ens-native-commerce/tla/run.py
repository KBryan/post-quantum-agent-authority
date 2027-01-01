#!/usr/bin/env python3
"""Writes the TLC configurations, runs them, and compares each outcome with the expected one.

usage: run.py [--out FILE] [name ...]     needs $JAVA (default java) and $TLA2TOOLS

"holds" configurations must pass every property. The others must violate the property named here: a control that passes would mean
that the check is empty. Bounded model checking, not a proof.
"""
import concurrent.futures as cf, json, os, pathlib, re, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
JAVA = os.environ.get("JAVA", "java")
JAR = os.environ.get("TLA2TOOLS", str(HERE / "../../../tla/tla2tools.jar"))
RULES = ["NoBudgetCheck", "NoTrustCheck", "NoFreezeAllowance", "NoRollback", "EarlyRelease", "DoubleSettle"]
# Units of 20: the budget of 500 is 25, a payment of 150 is at most 7, an order of 300 is 15, and 100, 140 and 220 are 5, 7 and 11.
BASE = dict(Orders="{o1}", Budget=25, MaxPay=7, MaxOrder=15, Prices="{5, 7, 11}", MaxTime=2, Deadline=2, MaxRev=2, MaxTrust=2, MaxFail=1,
            **{r: "FALSE" for r in RULES})
INV = ["TypeOK", "BudgetConservation", "MoneyConservation", "NoDuplicateAccounting", "SettledIsPaid", "ParticipantCompleteness",
       "UniqueSettlement", "AuthorityRequirements", "TerminalConsistency", "OrderNeedsAgreement"]
STEP = ["MonotonicRevision", "ImmutableIdentity", "AtomicFunding"]
TWO = dict(Orders="{o1, o2}", MaxTime=1, Deadline=1, MaxRev=1, MaxTrust=1)
CONFIGS = {}


def add(name, note, expect="holds", inv=(), prop=(), spec="Spec", **consts):
    CONFIGS[name] = dict(note=note, expect=expect, inv=list(inv), prop=list(prop), spec=spec, consts={**BASE, **consts})


add("Safe_One", "one order, two amendments, a failure and a retry", inv=INV, prop=STEP)
add("Safe_Two", "two orders compete for a budget of 18", inv=INV, prop=STEP, **{**TWO, "MaxTime": 2, "Deadline": 2, "MaxRev": 2, "Budget": 18})
for rule, prop, more in [("NoBudgetCheck", "BudgetConservation", dict(TWO, Budget=11, MaxOrder=11)),
                         ("NoTrustCheck", "AuthorityRequirements", {}), ("NoFreezeAllowance", "AuthorityRequirements", {}),
                         ("NoRollback", "MoneyConservation", {}), ("EarlyRelease", "NoDuplicateAccounting", {}),
                         ("DoubleSettle", "UniqueSettlement", {})]:
    add("Bug_" + rule, "without this rule", prop, inv=[prop], **{**more, rule: "TRUE"})
add("Snapshot_Trust", "is the provider trusted when an amendment is applied?", "AppliedWhileTrusted", prop=["AppliedWhileTrusted"])
add("Snapshot_Mandate", "is the mandate active when an amendment is applied?", "AppliedWhileActive", prop=["AppliedWhileActive"])
add("Can_Settle_Amended", "can an amended order be settled?", "NeverAmendedAndSettled", inv=["NeverAmendedAndSettled"])
add("Can_Retry", "can an amendment succeed after a failure?", "NeverRetried", inv=["NeverRetried"])
add("Live_Ends", "fair clock, and somebody closes what expired", spec="LiveSpec", prop=["EveryOrderEnds", "BudgetComesBack"], MaxRev=1, MaxTrust=1)
add("Live_NoClock", "time may stop", "EveryOrderEnds", spec="LiveNoClock", prop=["EveryOrderEnds"], MaxRev=1, MaxTrust=1)


def run(name):
    c = CONFIGS[name]
    text = f"SPECIFICATION {c['spec']}\nCONSTANTS\n" + "".join(f"    {k} = {v}\n" for k, v in c["consts"].items())
    text += "".join(f"INVARIANT {i}\n" for i in c["inv"]) + "".join(f"PROPERTY {p}\n" for p in c["prop"])
    (HERE / "cfg").mkdir(exist_ok=True)
    (HERE / "cfg" / (name + ".cfg")).write_text(text)
    start = time.time()
    with tempfile.TemporaryDirectory() as t:
        p = subprocess.run([JAVA, "-XX:+UseSerialGC", "-Xmx3g", "-cp", JAR, "tlc2.TLC", "-deadlock", "-noGenerateSpecTE", "-workers", "1", "-fp", "0", "-metadir", t,
                            "-config", str(HERE / "cfg" / (name + ".cfg")), str(HERE / "Commerce.tla")], capture_output=True, text=True, cwd=t)
    out = p.stdout
    m = re.search(r"(?:Invariant|Action property|Temporal propert(?:y|ies)) ?(\w+)? ?(?:is|were|was) violated", out)
    # TLC names a violated temporal property only when it is the one that is checked
    got = "holds" if "No error has been found" in out else (m.group(1) or c["prop"][0]) if m else "ERROR " + out[-1500:]
    n = re.findall(r"([\d,]+) states generated, ([\d,]+) distinct", out)
    d = re.search(r"depth of the complete state graph search is (\d+)", out)
    num = lambda s: int(s.replace(",", ""))
    return dict(name=name, note=c["note"], expected=c["expect"], got=got, ok=got == c["expect"], generated=num(n[-1][0]) if n else None,
                distinct=num(n[-1][1]) if n else None, depth=int(d.group(1)) if d else None, seconds=round(time.time() - start, 1),
                properties=c["inv"] + c["prop"], constants=c["consts"])


def main():
    args = sys.argv[1:]
    out = args.pop(args.index("--out") + 1) if "--out" in args else None
    names = [a for a in args if a != "--out"] or list(CONFIGS)
    with cf.ThreadPoolExecutor(max(2, (os.cpu_count() or 4) // 2)) as pool:
        rows = list(pool.map(run, names))
    for r in rows:
        print(f"{'ok  ' if r['ok'] else 'FAIL'} {r['name']:20} {r['got'][:400]:24} {r['generated'] or 0:>10,} generated {r['distinct'] or 0:>9,} distinct "
              f"depth {r['depth'] or '-':>3}  {r['seconds']} s")
    if out:
        pathlib.Path(out).write_text(json.dumps(rows, indent=1) + "\n")
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    main()
