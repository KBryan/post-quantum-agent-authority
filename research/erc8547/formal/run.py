#!/usr/bin/env python3
"""Run every TLC configuration (JDK 17, tla2tools.jar) and compare with the expected outcome.
  python formal/run.py [--jar PATH]      writes evidence/tlc.json"""
import json, os, pathlib, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
jar = pathlib.Path(sys.argv[sys.argv.index("--jar") + 1] if "--jar" in sys.argv else os.environ.get("TLA2TOOLS", ROOT / "tla/tla2tools.jar")).resolve()
java = os.environ.get("JAVA", "/opt/homebrew/opt/openjdk@17/bin/java")
java = java if pathlib.Path(java).exists() else "java"
INV, PROP = ["Sound", "NoFalseDenial", "SigningTrue", "DirectNever"], ["NoRewrite", "SigningStable"]
BASE = dict(MaxLen=8, BlockSize=2, Precise=True, AtExecution=True, Gated=False, MissingIsFalse=False)
# name: (constants, invariants, properties, expected violation or None)
CFG = {
    "Base": ({}, INV, PROP, None), "Gated": ({"Gated": True}, INV, PROP, None), "Block3": ({"BlockSize": 3}, INV, PROP, None),
    "Bug_BlockPrecision": ({"Precise": False}, ["Sound"], [], "Sound"),
    "Bug_BlockPrecision_Denial": ({"Precise": False}, ["NoFalseDenial"], [], "NoFalseDenial"),
    "Bug_CurrentState": ({"AtExecution": False}, [], ["NoRewrite"], "NoRewrite"),
    "Bug_CurrentKey": ({"AtExecution": False}, [], ["SigningStable"], "SigningStable"),
    "Bug_MissingIsFalse": ({"MissingIsFalse": True}, ["NoFalseDenial"], [], "NoFalseDenial"),
    "Gate_NoUntrusted": ({"Gated": True}, ["NeverExecutedUntrusted"], [], None),
    "Can_Authorise": ({}, ["NeverAuthorised"], [], "NeverAuthorised"),
    "Can_ExecuteUntrusted": ({}, ["NeverExecutedUntrusted"], [], "NeverExecutedUntrusted"),
    "Can_RetiredLogKey": ({}, ["NeverAuthorisedWithRetiredKey"], [], "NeverAuthorisedWithRetiredKey"),
    "Can_AfterRecovery": ({}, ["NeverAuthorisedAfterRecovery"], [], "NeverAuthorisedAfterRecovery"),
}


def one(name):
    consts, inv, prop, want = CFG[name]
    text = "SPECIFICATION Spec\nCONSTANTS\n" + "".join(f"  {k} = {str(v).upper()}\n" for k, v in {**BASE, **consts}.items())
    text += "".join(f"INVARIANT {i}\n" for i in inv) + "".join(f"PROPERTY {p}\n" for p in prop) + "CHECK_DEADLOCK FALSE\n"
    (HERE / f"HA_{name}.cfg").write_text(text)
    with tempfile.TemporaryDirectory() as t:
        r = subprocess.run([java, "-Xmx2g", "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC", "-noGenerateSpecTE", "-workers", "1", "-metadir", t,
                            "-config", f"HA_{name}.cfg", "HistoricalAuthority.tla"], cwd=HERE, capture_output=True, text=True)
    out = r.stdout
    v = re.search(r"Invariant (\w+) is violated", out) or re.search(r"Action property (\w+) is violated", out)
    got = v[1] if v else None if "No error has been found" in out else "ERROR: " + out[-400:]
    st = re.findall(r"([\d,]+) states generated, ([\d,]+) distinct", out)
    trace = re.findall(r"chain = (<<.*?>>)", out, re.S)
    return {"config": name, "constants": {**BASE, **consts}, "checked": inv + prop, "expected": want, "observed": got, "ok": got == want,
            "distinctStates": int(st[-1][1].replace(",", "")) if st and not v else None, "trace": " ".join(trace[-1].split()) if v and trace else None}


with ThreadPoolExecutor(4) as ex:
    rows = list(ex.map(one, CFG))
(HERE.parent / "evidence/tlc.json").write_text(json.dumps(rows, indent=1) + "\n")
for r in rows:
    print("ok  " if r["ok"] else "FAIL", r["config"], "->", r["observed"], r["distinctStates"] or "", r["trace"] or "")
print(f"{sum(r['ok'] for r in rows)} of {len(rows)} configurations as expected")
sys.exit(any(not r["ok"] for r in rows))
