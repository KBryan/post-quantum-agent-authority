#!/usr/bin/env python3
"""Writes the TLC configurations, runs them, and compares each outcome with the expected one.

usage: run.py [--out FILE] [name ...]     needs $JAVA (default java) and $TLA2TOOLS

"holds" configurations must pass every property. The others must violate exactly the property named
here: a control that passes would mean that the check is empty.
"""
import concurrent.futures as cf, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAVA = os.environ.get("JAVA", "java")
JAR = os.environ.get("TLA2TOOLS", str(HERE / "../../../tla/tla2tools.jar"))

BASE = dict(P="{p1, p2}", Proposer="p1", Intents="{i1}", MaxTime=2, Expiry=2, AccExpiries="{1, 2}", MaxChanges=2,
            TrustValues='{"Unknown"}', Model='"Snapshot"', TrustPolicy='"None"', EpochComplete="TRUE",
            EndpointOnly="FALSE", MissingAs='"Unknown"', EvidenceGaps="TRUE", CancelExpired="FALSE",
            AllowCancel="TRUE", PromptClock="FALSE")
INV = ["TypeOK", "P2_Completeness", "P3_SingleExecution", "P5_Expiry", "P6_AuthoritySemantics", "P7_TrustPolicy",
       "P8_EvidenceCompleteness"]
STEP = ["P1_ValidLifecycle", "P4_TerminalStability", "P4w_TerminalNeverExecutes", "P7_TrustSeparation"]
MODELS = ["Snapshot", "Live", "Continuous", "Epoch"]
TRUST = '{"Trusted", "Untrusted", "Unknown"}'
CONFIGS = {}


def add(name, note, expect="holds", inv=(), prop=(), spec="Spec", **consts):
    CONFIGS[name] = dict(note=note, expect=expect, inv=list(inv), prop=list(prop), spec=spec, consts={**BASE, **consts})


def q(s):
    return '"%s"' % s


# Every safety property, under each authority model.
for m in MODELS:
    add("Safe_" + m, "all safety properties, model " + m, inv=INV, prop=STEP, Model=q(m))
# The trust policy is independent of the authority model.
for m in MODELS:
    for t in ["None", "Acceptance", "Execution"]:
        add("Trust_%s_%s" % (m, t), "authority %s with trust policy %s" % (m, t), inv=INV, prop=STEP, Model=q(m),
            TrustPolicy=q(t), TrustValues=TRUST, MaxChanges=1, EvidenceGaps="FALSE", AccExpiries="{2}")
        # Without this, a policy that never lets anything execute would pass all of the above.
        add("Can_%s_%s" % (m, t), "can anything execute?", "NeverExecutes", inv=["NeverExecutes"], Model=q(m),
            TrustPolicy=q(t), TrustValues=TRUST, MaxChanges=1, EvidenceGaps="FALSE", AccExpiries="{2}")
for m in MODELS:
    add("Three_Participants_" + m, "three participants, one change each", inv=INV, prop=STEP, Model=q(m), P="{p1, p2, p3}",
        MaxChanges=1, MaxTime=1, Expiry=1, AccExpiries="{1}")
add("Two_Intents", "two intents that share the participants' authority", inv=INV, prop=STEP, Intents="{i1, i2}",
    Model=q("Continuous"), MaxTime=1, Expiry=1, AccExpiries="{1}", MaxChanges=2, EvidenceGaps="FALSE")

# Does an execution admitted by one model satisfy another? 4 x 4, without the diagonal.
IMPLIES = {("Snapshot", x): False for x in MODELS}
IMPLIES.update({("Live", "Continuous"): False, ("Live", "Epoch"): False,
                ("Continuous", "Live"): True, ("Continuous", "Epoch"): False,
                ("Epoch", "Live"): True, ("Epoch", "Continuous"): True})
for a in MODELS:
    for b in MODELS:
        if a != b:
            ok = b == "Snapshot" or IMPLIES[(a, b)]
            add("Implies_%s_%s" % (a, b), "does %s imply %s?" % (a, b), "holds" if ok else "Holds" + b,
                inv=["Holds" + b], Model=q(a))
add("Epoch_Incomplete", "an epoch that misses some changes of authority", "HoldsContinuous", inv=["HoldsContinuous"],
    Model=q("Epoch"), EpochComplete="FALSE")
add("Continuous_Endpoints", "continuity inferred from two valid endpoints", "P6_AuthoritySemantics",
    inv=["P6_AuthoritySemantics"], Model=q("Continuous"), EndpointOnly="TRUE", EvidenceGaps="FALSE")
add("Missing_As_Valid", "missing evidence read as valid", "P8_EvidenceCompleteness", inv=["P8_EvidenceCompleteness"],
    MissingAs=q("Valid"))
add("Missing_As_Invalid", "missing evidence read as invalid", "P8_EvidenceCompleteness", inv=["P8_EvidenceCompleteness"],
    MissingAs=q("Invalid"))
add("Missing_Valid_Executes", "missing evidence read as valid, model Live", "P6_AuthoritySemantics",
    inv=["P6_AuthoritySemantics"], Model=q("Live"), MissingAs=q("Valid"))
add("Auth_Implies_Trust", "is an authenticated participant trusted?", "AuthImpliesTrust", inv=["AuthImpliesTrust"],
    TrustValues=TRUST)
# The lifecycle in the text of ERC-8001: after expiry anyone may cancel, and the status becomes Cancelled.
add("Text_Terminal", "ERC-8001 text: is Expired terminal?", "P4_TerminalStability", prop=["P4_TerminalStability"],
    CancelExpired="TRUE")
add("Text_Safe", "ERC-8001 text: everything else", inv=INV, CancelExpired="TRUE",
    prop=["P1_ValidLifecycle", "P4w_TerminalNeverExecutes", "P7_TrustSeparation"])

# Liveness.
for m in MODELS:
    add("Live_Resolve_" + m, "fair clock and expiry only", spec="SpecResolve", prop=["P9_Resolution"], Model=q(m))
add("Live_NoClock", "time may stop", "P9_Resolution", spec="SpecNoClock", prop=["P9_Resolution"])
CALM = dict(AllowCancel="FALSE", PromptClock="TRUE", AccExpiries="{2}")
for m in MODELS:
    add("Live_Responsive_" + m, "all act, no change of authority, no gap in evidence", spec="SpecResponsive",
        prop=["P9_Executes"], Model=q(m), MaxChanges=0, EvidenceGaps="FALSE", **CALM)
add("Live_Absent", "one participant never accepts", "P9_Executes", spec="SpecAbsent", prop=["P9_Executes"],
    MaxChanges=0, EvidenceGaps="FALSE", **CALM)
add("Live_Hasty", "everyone acts, but the clock does not wait", "P9_Executes", spec="SpecResponsive", prop=["P9_Executes"],
    MaxChanges=0, EvidenceGaps="FALSE", AllowCancel="FALSE", AccExpiries="{2}")
for m in MODELS:
    add("Live_Ready_" + m, "Ready intent, authority may change", "holds" if m == "Snapshot" else "P9_ReadyExecutes",
        spec="SpecExecutor", prop=["P9_ReadyExecutes"], Model=q(m), **CALM)
for m in MODELS:
    add("Live_Resume_" + m, "authority is lost and restored inside the window",
        "holds" if m in ("Snapshot", "Live") else "P9_ResumesAfterRestoration", spec="SpecExecutor",
        prop=["P9_ResumesAfterRestoration"], Model=q(m), EvidenceGaps="FALSE", AllowCancel="FALSE", AccExpiries="{2}",
        MaxTime=0, Expiry=2)


def cfg(c):
    out = ["\\* generated by run.py: " + c["note"], "SPECIFICATION " + c["spec"], "CONSTANTS"]
    out += ["    %s = %s" % kv for kv in c["consts"].items()]
    # Participants and intents are model values.
    out += ["    %s = %s" % (x, x) for x in ("p1", "p2", "p3", "i1", "i2") if any(x in str(v) for v in c["consts"].values())]
    if c["inv"]:
        out.append("INVARIANTS " + " ".join(c["inv"]))
    if c["prop"]:
        out.append("PROPERTIES " + " ".join(c["prop"]))
    return "\n".join(out) + "\n"


def run(name):
    c = CONFIGS[name]
    with tempfile.TemporaryDirectory() as meta:
        t = time.time()
        # One worker: the counts and the traces are then the same in every run.
        p = subprocess.run([JAVA, "-Xmx1g", "-XX:+UseSerialGC", "-cp", JAR, "tlc2.TLC", "-workers", "1", "-fp", "0", "-seed", "0",
                            "-deadlock", "-noGenerateSpecTE", "-metadir", meta, "-config", "cfg/%s.cfg" % name,
                            "TemporalAuthority.tla"], cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        secs = time.time() - t
    o = p.stdout
    m = re.search(r"Error: (?:Invariant|Action property|Temporal property) (\w+) (?:is|was) violated", o)
    if m:
        got = m.group(1)
    elif "Temporal properties were violated" in o:
        got = c["prop"][0] if len(c["prop"]) == 1 else "temporal"
    elif p.returncode == 0 and "No error has been found" in o:
        got = "holds"
    else:
        got = "ERROR"
    n = re.findall(r"([\d,]+) states generated.*?([\d,]+) distinct states found", o)
    d = re.search(r"depth of the complete state graph search is (\d+)", o)
    v = re.search(r"TLC2 Version (.*)", o)
    num = lambda s: int(s.replace(",", ""))
    return dict(config=name, checks=c["note"], spec=c["spec"], properties=c["inv"] + c["prop"], expected=c["expect"], result=got,
                ok=got == c["expect"], generated=num(n[-1][0]) if n else None, distinct=num(n[-1][1]) if n else None,
                depth=int(d.group(1)) if d else None, trace=len(re.findall(r"^State \d+:", o, re.M)) or None,
                seconds=round(secs, 1), tlc=v.group(1) if v else None), o


def main():
    args = sys.argv[1:]
    out = None
    if args[:1] == ["--out"]:
        out, args = Path(args[1]), args[2:]
    (HERE / "cfg").mkdir(exist_ok=True)
    for name, c in CONFIGS.items():
        (HERE / "cfg" / (name + ".cfg")).write_text(cfg(c))
    # The base configuration under the usual name, so that TLC finds it without -config.
    (HERE / "TemporalAuthority.cfg").write_text(cfg(CONFIGS["Safe_Snapshot"]))
    names = args or list(CONFIGS)
    rows = []
    with cf.ThreadPoolExecutor(max_workers=int(os.environ.get("JOBS", "6"))) as pool:
        for row, text in pool.map(run, names):
            rows.append(row)
            print("%-5s %-28s %-28s %9s %9s %5s %5s %6.1fs" % ("ok" if row["ok"] else "FAIL", row["config"], row["result"],
                  row["generated"], row["distinct"], row["depth"], row["trace"], row["seconds"]), flush=True)
            if not row["ok"]:
                print(text[-3000:])
    if out:
        out.write_text(json.dumps(rows, indent=1) + "\n")
    bad = [r["config"] for r in rows if not r["ok"]]
    print("%d of %d configurations as expected" % (len(rows) - len(bad), len(rows)))
    sys.exit(1 if bad else 0)


main()
