#!/usr/bin/env python3
"""Evaluate the recorded evidence offline and compare with vectors/expected.json. Writes evidence/results.json.
Exit code 0 only if every asserted value matches."""
import gzip
import json
import pathlib
import sys

from verifier.authority import six_results
from verifier.evidence import Evidence
from verifier.predicates import evaluate

HERE = pathlib.Path(__file__).resolve().parent


def load(fid, where=HERE / "evidence/chain"):
    return json.loads(gzip.decompress((where / f"{fid}.json.gz").read_bytes()))


def run(doc):
    ev, claim = Evidence(doc["evidence"]), doc["claim"]
    six, why, comp, ident, binds, att_ok = six_results(ev, claim, set(claim["tokens"]))
    preds, trace = evaluate(ev, claim, ident, binds, att_ok)
    return {**preds, **six}, {**{k: v for k, v in why.items() if v}, **trace, "completeness": comp}


def main(where):
    rows, bad, n = [], 0, 0
    for x in json.loads((HERE / "vectors/expected.json").read_text()):
        if x["expected"] is None:
            continue
        got, trace = run(load(x["id"], where))
        checks = {k: v for k, v in x["expected"].items() if v is not None and v != "ambiguous"}
        open_ = {k: got[k] for k, v in x["expected"].items() if v == "ambiguous"}
        diff = {k: [v, got[k]] for k, v in checks.items() if got[k] != v}
        n += len(checks)
        bad += len(diff)
        rows.append({"id": x["id"], "title": x["title"], "observed": got, "asserted": len(checks), "ambiguous": open_, "mismatches": diff, "trace": trace})
        if diff:
            print(f"{x['id']:5} MISMATCH {diff}\n      {trace.get('consent')!r} {trace.get('trust')!r} {trace.get('response')}")
    print(f"{len(rows)} fixtures, {n} asserted values, {bad} mismatches")
    return rows, bad


if __name__ == "__main__":
    rows, bad = main(pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "evidence/chain")
    (HERE / "evidence/results.json").write_text(json.dumps(rows, indent=1) + "\n")
    sys.exit(bool(bad))
