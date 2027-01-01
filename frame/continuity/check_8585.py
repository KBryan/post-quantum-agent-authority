#!/usr/bin/env python3
"""Read every probe of the EIP-8585 runs from the filled fixtures and compare it with the manifest.

    python3 frame/continuity/check_8585.py OUT [RESULTS.csv]

Independent of `fill`'s own post-state check: PROBE stores 1 (refused) or 2 (accepted), so a probe that did not run
reads 0 and is an error here.
"""
import csv
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
posts = {}
for f in (out / "fixtures").rglob("*.json"):
    if ".meta" in f.parts or "blockchain_tests" not in f.parts:
        continue
    for name, fx in json.loads(f.read_text()).items():
        posts[name.split("::")[-1].split("@")[0]] = fx["postState"]
rows, bad = [], 0
for m in sorted((out / "manifest").glob("*.json")):
    d = json.loads(m.read_text())
    probe = d["addresses"]["probe"].lower()
    storage = {int(k, 16): int(v, 16) for k, v in posts[d["test"]][probe]["storage"].items()}
    case = d["test"].replace("fork_Bogota-blockchain_test-", "")
    for slot, e in d["slots"].items():
        got = {1: "refused", 2: "accepted"}.get(storage.get(int(slot), 0), "NOT RUN")
        want = "accepted" if e["ok"] else "refused"
        bad += got != want
        rows.append([case, e["name"], want, got])
if len(sys.argv) > 2:
    with open(sys.argv[2], "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["test", "probe", "expected", "observed"])
        w.writerows(rows)
print(f"{len(rows) - bad}/{len(rows)} probes as expected, {len(posts)} fixtures")
sys.exit(bool(bad))
