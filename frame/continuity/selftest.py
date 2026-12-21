#!/usr/bin/env python3
"""Harness self-test: invert each recorded expectation in turn; every inverted run must fail.

    python3 frame/continuity/selftest.py EELS OUT [--jobs 8]

EELS is the devnets/hegota/0 checkout that frame/continuity/run.sh filled, OUT the directory that run wrote (its
manifest/ names every probe slot). For each test and each distinct slot name, the test is filled again with
PQAA_FLIP set to that name, which makes the harness expect the opposite outcome. A run that still passes, or
fails for any reason but a storage mismatch (KeyValueMismatchError), counts as undetected. Writes OUT/selftest.json.
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent


def run(eels: pathlib.Path, node: str, name: str) -> dict:
    with tempfile.TemporaryDirectory() as out:
        env = dict(os.environ, PQAA_CONTINUITY_DIR=str(HERE), PQAA_FLIP=name)
        env.pop("PQAA_CONTINUITY_MANIFEST", None)
        proc = subprocess.run(
            ["uv", "run", "fill", f"tests/bogota/pqaa_continuity/test_authority_continuity.py::{node}",
             "--fork", "Bogota", "--output", out, "--clean", "-n", "0", "-p", "no:cacheprovider"],
            cwd=eels, env=env, capture_output=True, text=True)
        tail = [line for line in proc.stdout.splitlines() if "passed" in line or "failed" in line][-1:]
        # The failure must be the post-state check of the probe's storage, not an unrelated error.
        mismatch = "KeyValueMismatchError" in proc.stdout or "KeyValueMismatchError" in proc.stderr
        return {"test": node, "flipped": name, "fill_exit": proc.returncode,
                "detected": proc.returncode != 0 and mismatch, "failed_otherwise": proc.returncode != 0 and not mismatch,
                "summary": tail[0].strip("= ") if tail else ""}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("eels", type=pathlib.Path)
    ap.add_argument("out", type=pathlib.Path)
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args()
    jobs = []
    for f in sorted((args.out / "manifest").glob("*.json")):
        m = json.loads(f.read_text())
        node = m["test"]
        for name in sorted({e["name"] for e in m["slots"].values()}):
            jobs.append((node, name))
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda j: run(args.eels.resolve(), *j), jobs))
    undetected = [r for r in results if not r["detected"]]
    (args.out / "selftest.json").write_text(json.dumps(
        {"runs": len(results), "detected": len(results) - len(undetected), "undetected": undetected,
         "results": results}, indent=1))
    print(f"{len(results) - len(undetected)}/{len(results)} inverted expectations detected")
    for r in undetected:
        print("UNDETECTED", r["test"], r["flipped"], r["summary"])


if __name__ == "__main__":
    main()
