#!/usr/bin/env python3
"""Collects what the parts of run.sh left in results/logs into results/result.json and results/tables.md.

usage: report.py      A part that did not run is reported as "not run", never as passed.
"""
import json
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
ROOT, LOGS = HERE.parents[1], HERE / "results/logs"
VERUM = ROOT / "contracts/verum/agent-commerce/generated/CommercePolicy.main.verify.json"
# Assumptions, not measurements and not forecasts (economics.md)
ETH_USD, L1_GWEI, L2_GWEI, BLOB_GWEI = 3000, 5, 0.01, 1
RECURRING = ("order", "amendment", "settlement")


def load(name):
    f = LOGS / name
    return json.loads(f.read_text()) if f.exists() else None


def phases(demo):
    out = {}
    for s in demo["steps"]:
        p = out.setdefault(s["phase"], dict(gas=0, transactions=0, calldataBytes=0))
        p["gas"] += s["gasUsed"]; p["transactions"] += 1; p["calldataBytes"] += s["calldataBytes"]
    return out


def usd(gas, size):
    """(L1, L2): an L2 pays its own small gas price and, for every byte, one blob gas on L1. No compression is assumed."""
    return gas * L1_GWEI * 1e-9 * ETH_USD, (gas * L2_GWEI + size * BLOB_GWEI) * 1e-9 * ETH_USD


def table(head, rows):
    line = lambda r: "| " + " | ".join(str(c) for c in r) + " |"
    return "\n".join([line(head), "|" + "---|" * len(head), *map(line, rows)]) + "\n"


def main():
    runs = {k: load(f"demo-{k}.json") for k in ("conventional", "reference", "pqaa", "amsterdam", "pqaa-amsterdam")}
    runs = {k: v for k, v in runs.items() if v}
    parts = {k: load(k + ".json") for k in ("baseline", "verify", "controls-verum", "test", "native", "controls-solidity", "tlc", "evidence")}
    git = lambda *a: subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True).stdout.strip()
    v, main_run = json.loads(VERUM.read_text()), runs.get("conventional")
    result = dict(
        experiment="ENS-native autonomous agent commerce", repositoryCommit=git("rev-parse", "HEAD"), uncommittedChanges=bool(git("status", "--porcelain", "--", "contracts", "research/ens-native-commerce/*.py")),
        revisions=json.loads((HERE / "revisions.json").read_text()),
        verum=dict(compiler=v["vr_compiler"], solver=v["vr_solver"], theorems=v["vr_theoremCount"], failed=v["vr_failed"], assumptions=v["vr_assumptions"],
                   vacuous=v["vr_vacuous"], sources=v["vr_inputs"]),
        parts={k: p if p is not None else "not run" for k, p in parts.items()},
        demo={k: dict(mode=r["mode"], policy=r["policy"], hardfork=r["hardfork"], checksPassed=sum(c["ok"] for c in r["checks"]), checks=len(r["checks"]), gasByPhase=phases(r)) for k, r in runs.items()})
    if main_run:
        keep = ("discovery", "order", "amendment", "refusals", "settlement", "trustEvaluation", "coordination", "registrationAgain")
        result["scenario"] = {k: main_run[k] for k in keep}
        result["evidence"] = {k: main_run["evidence"][k] for k in ("entries", "fromChainOnly", "withPreimages")}
    result["limitations"] = "limitations.md"
    (HERE / "results/result.json").write_text(json.dumps(result, indent=1) + "\n")

    md = ["# Measured results\n", "Written by `report.py` from the last run. Gas is `gasUsed` of receipts on a local anvil chain.\n"]
    if runs:
        names = list(runs)
        label = dict(conventional="plain accounts, Verum policy", reference="plain accounts, Solidity policy", pqaa="PQAuthorityAccounts, Verum policy",
                     amsterdam="plain accounts, Verum, Amsterdam", **{"pqaa-amsterdam": "PQAuthorityAccounts, Verum, Amsterdam"})
        ph = {k: phases(r) for k, r in runs.items()}
        rows = [[p, *(f"{ph[k].get(p, {}).get('gas', 0):,}" for k in names)] for p in ("deployment", "identity", "trust", "authority", *RECURRING)]
        total = {k: [sum(ph[k][p][x] for p in RECURRING) for x in ("gas", "calldataBytes", "transactions")] for k in names}
        rows.append(["**one amended order**", *(f"**{total[k][0]:,}**" for k in names)])
        rows.append(["its transactions", *(total[k][2] for k in names)])
        rows.append(["its calldata, bytes", *(f"{total[k][1]:,}" for k in names)])
        md += ["## Gas by phase\n", table(["Phase", *(label[k] for k in names)], rows)]
        md += ["Asking ERC-8107 whether A is trusted, alone (`eth_estimateGas`, intrinsic gas included): "
               + ", ".join(f"{r['trustEvaluation']['gas']:,} ({label[k]})" for k, r in runs.items() if k in ("conventional", "amsterdam")) + ".\n"]
        md += [f"## Illustrative fees for one amended order\n\nAssumed, not measured: ETH at ${ETH_USD:,}, {L1_GWEI} gwei on L1, {L2_GWEI} gwei on an L2, {BLOB_GWEI} gwei for a blob's gas, no compression.\n",
               table(["", "L1", "L2"], [[label[k], *(f"${x:,.2f}" for x in usd(total[k][0], total[k][1]))] for k in names])]
        by_step = {k: [s for s in r["steps"] if s["phase"] in (*RECURRING, "trust", "authority")] for k, r in runs.items()}
        for k in [n for n in names if n in ("conventional", "reference", "pqaa")]:
            md += [f"## Steps: {label[k]}\n", table(["Phase", "Step", "Gas", "Calldata"], [[s["phase"], s["step"], f"{s['gasUsed']:,}", s["calldataBytes"]] for s in by_step[k]])]
    if parts["tlc"]:
        md += ["## TLC\n", table(["Configuration", "Expected", "Got", "Generated", "Distinct", "Depth", "Seconds"],
                                 [[r["name"], r["expected"], r["got"], f"{r['generated']:,}", f"{r['distinct']:,}", r["depth"], r["seconds"]] for r in parts["tlc"]]),
               "A run that finds its violation stops there, so its counts are not those of the whole state space.\n"]
    for k, t in (("controls-verum", "Rules removed from the Verum policy"), ("controls-solidity", "Rules removed from the Solidity")):
        if parts[k]:
            md += [f"## {t}\n", table(["Rule", "Noticed by"], [[r["rule"], r["noticedBy"]] for r in parts[k]])]
    (HERE / "results/tables.md").write_text("\n".join(md))
    missing = [k for k, p in parts.items() if p is None]
    print("wrote results/result.json and results/tables.md" + (f"; NOT RUN: {', '.join(missing)}" if missing else ""))


if __name__ == "__main__":
    main()
