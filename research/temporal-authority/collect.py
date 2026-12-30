#!/usr/bin/env python3
"""Turns the logs of run.sh into results/summary.json, results/observations.json and results/tables.md."""
import json, os, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
log, geth = Path(sys.argv[1]), sys.argv[2]
OUT = HERE / "results"
PARTS = ["geth", "forge", "tlc", "erc8547-py", "erc8547-js"]
BASELINE = ["Coordination", "Offchain", "Window", "Expires", "TxHash", "OtherAccount", "SpendKey"]


def sh(*cmd, cwd=HERE):
    try:
        p = subprocess.run(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        return p.stdout.strip() if p.returncode == 0 else None
    except OSError:
        return None


def first(s):
    return s.splitlines()[0] if s else None


def read(name):
    p = log / name
    return p.read_text() if p.exists() else ""


def rows(name):
    return [json.loads(x) for x in read(name).splitlines() if x.strip()]


# What each group of observations rests on: action, requirement, and what is assumed.
E = "ERC-8001, Semantics, "
GROUPS = {
    "lifecycle": ("executeCoordination", E + "executeCoordination: MUST revert if not Ready", "EE, CC, EC: plain (E) and ERC-1271 (C) participants"),
    "cancel": ("cancelCoordination", E + "cancelCoordination: before expiry only the proposer", "one plain and one ERC-1271 participant"),
    "expiry": ("executeCoordination, cancelCoordination", E + "executeCoordination and getCoordinationStatus",
               "block time is set by the test; where the published reference differs from the text it is a known erratum (docs/erc-8001-errata.md)"),
    "authority": ("executeCoordination after a change of authority", "none in ERC-8001: UNSPECIFIED. Live and Epoch are test policies in the reference's execution hook",
                  "the account is a test wallet; its counter counts every change"),
    "before-acceptance": ("acceptCoordination", E + "acceptCoordination: MUST revert if the signature does not validate", "test wallet with one signer"),
    "trust": ("executeCoordination", "ERC-8107, Re-evaluation at Execution: SHOULD, and only for a coordinator that relies on the gate",
              "local stand-ins for the ENS registry and resolver; ERC-8107's reference registry, unmodified"),
    "evidence": ("read the coordinator's logs", E + "events", "same chain state before each of the three runs"),
}
GETH = ("proposeCoordination, acceptCoordination, executeCoordination, isValidSignature", E + "acceptCoordination and executeCoordination; ERC-8580, Root freshness and policy rotation",
        "ERC-1271 prototype of PR #245 (DirectTagged); policy checks in the clear, no zero-knowledge proof; one client, blocks only")

rc = {p: (read(p + ".rc").strip() or "FAIL") for p in PARTS}
obs = []
for r in rows("forge.jsonl"):
    a, q, s = GROUPS[r["test"]]
    obs.append(dict(r, action=a, requirement=q, assumptions=s, evidence="interop/test/Temporal.t.sol"))
for r in rows("geth.jsonl"):
    obs.append(dict(r, action=GETH[0], requirement=GETH[1], assumptions=GETH[2], evidence="interop/geth/temporal_test.go"))
order = {t: i for i, t in enumerate(GROUPS)}
geth_rows = [o for o in obs if o["test"] not in order]
obs = sorted((o for o in obs if o["test"] in order), key=lambda o: (order[o["test"]], o["case"])) + geth_rows
bad = [o for o in obs if o["expected"] != o["observed"]]

results = dict(re.findall(r"^--- (PASS|FAIL): (\w+)", read("geth.log"), re.M) and
               [(n, v) for v, n in re.findall(r"^--- (PASS|FAIL): (\w+)", read("geth.log"), re.M)])
base = {n: results.get("TestERC1271" + n, "NOT RUN") for n in BASELINE}
mine = {n: v for n, v in results.items() if n.startswith("TestTemporal")}
forge = dict(re.findall(r"^\[(?:PASS|FAIL)[^\]]*\] (test_\w+)\(\)(.*)", read("forge.log"), re.M))
forge = {n: "PASS" if re.search(r"^\[PASS\] %s\(" % n, read("forge.log"), re.M) else "FAIL" for n in forge}
tlc = json.loads(read("tlc.json") or "[]")
profile = {k: first((re.findall(r"^\d+/\d+ pass.*", read(k + ".log"), re.M) or [None])[-1]) for k in ("erc8547-py", "erc8547-js")}

# A part that ran but left nothing behind has not passed.
if rc["geth"] == "PASS" and not (all(v == "PASS" for v in base.values()) and len(mine) == 7 and geth_rows):
    rc["geth"] = "FAIL"
if rc["forge"] == "PASS" and not (len(forge) == 7 and len(obs) - len(geth_rows) == 92):
    rc["forge"] = "FAIL"
if rc["tlc"] == "PASS" and not (tlc and all(t["ok"] for t in tlc)):
    rc["tlc"] = "FAIL"

java = os.environ.get("JAVA", "java")
summary = {
    "study": "temporal-authority",
    "commit": sh("git", "rev-parse", "HEAD"),
    "uncommitted_changes": bool(sh("git", "status", "--porcelain", "--", ".", ":!results")),
    "specification_revisions": json.loads((HERE / "revisions.json").read_text()),
    "toolchain": {"python": sys.version.split()[0], "node": sh("node", "--version"), "forge": first(sh("forge", "--version")),
                  "solc": "0.8.30 (interop), 0.8.28 (artifacts of PR #245)", "go": sh("go", "version"), "java": first(sh(java, "-version")),
                  "tlc": tlc[0]["tlc"] if tlc else None, "go-ethereum": sh("git", "rev-parse", "HEAD", cwd=geth) if Path(geth).is_dir() else None},
    "parts": rc,
    "authority_models": [
        {"id": "A", "name": "Snapshot", "requires": "A(p, t_a(p)) = Valid", "enforced_by": "ERC-8001 as it is"},
        {"id": "B", "name": "Live", "requires": "A(p, t_e) = Valid", "enforced_by": "application policy, with new evidence at execution"},
        {"id": "C", "name": "Continuous", "requires": "A(p, t) = Valid for all t in [t_a(p), t_e]", "enforced_by": "nothing here; needs a complete history"},
        {"id": "D", "name": "Epoch", "requires": "epoch(p, t_e) = epoch(p, t_a(p)) and A(p, t_a(p)) = Valid", "enforced_by": "application policy, if the account shows a counter"},
    ],
    "functional_conformance": {"baseline_pr_245": base, "temporal_geth": mine, "temporal_foundry": forge, "erc8547_profile_vectors": profile,
                               "observations": len(obs), "observations_not_as_expected": len(bad)},
    "model_checking": {"method": "bounded model checking with TLC; not a proof", "configurations": len(tlc), "as_expected": sum(t["ok"] for t in tlc),
                       "holds": sum(t["result"] == "holds" for t in tlc), "expected_violations": sum(t["ok"] and t["result"] != "holds" for t in tlc),
                       "distinct_states_largest": max([t["distinct"] or 0 for t in tlc], default=0), "runs": "results/tlc.json"},
    "assumptions": ["signature checks are an abstract predicate in the model", "one administrative change is one step", "final blocks: no reorganisations",
                    "an epoch covers only the changes that its account counts"],
    "limitations": ["policy checks run in the clear: no zero-knowledge proof", "one execution client, a development branch with a local patch",
                    "blocks and calls only: no public mempool", "ENS is a local stand-in", "bounded constants in the model", "see limitations.md"],
}
OUT.mkdir(exist_ok=True)
(OUT / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
(OUT / "observations.json").write_text(json.dumps(obs, indent=1) + "\n")
if tlc:
    (OUT / "tlc.json").write_text(json.dumps(tlc, indent=1) + "\n")

n = lambda x: "–" if x is None else "{:,}".format(x)
md = ["# Results", "", "Written by `collect.py`. Do not edit.", "", "## Model checking", "",
      "| Configuration | Question | Expected | Result | States | Distinct | Depth | Trace | Seconds |", "|---|---|---|---|---|---|---|---|---|"]
for t in tlc:
    md.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |" % (t["config"], t["checks"], t["expected"], t["result"], n(t["generated"]), n(t["distinct"]), n(t["depth"]), n(t["trace"]), t["seconds"]))
last = None
for o in obs:
    key = o["test"]
    if key != last:
        md += ["", "## " + key, "", "- Action: " + o["action"], "- Requirement: " + o["requirement"], "- Assumptions: " + o["assumptions"], "- Evidence: `%s`" % o["evidence"], "",
               "| Case | Initial | Expected | Observed | Final |", "|---|---|---|---|---|"]
        last = key
    md.append("| %s | %s | %s | %s | %s |" % (o["case"], o["initial"], o["expected"], o["observed"], o["final"]))
(OUT / "tables.md").write_text("\n".join(md) + "\n")

for p in PARTS:
    print("%-11s %s" % (p, rc[p]))
print("baseline of PR #245: %d of 7 pass; observations: %d, %d not as expected; model: %d of %d configurations as expected" % (
    sum(v == "PASS" for v in base.values()), len(obs), len(bad), sum(t["ok"] for t in tlc), len(tlc)))
if any(v == "FAIL" for v in rc.values()) or bad:
    print("FAILED: see", log)
    sys.exit(1)
if any(v.startswith("SKIPPED") for v in rc.values()):
    print("INCOMPLETE: a part was skipped")
    sys.exit(2)
