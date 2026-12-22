#!/usr/bin/env python3
"""Fetch the pinned comparison repositories into .cache/ (network). Nothing in them is imported by the verifier."""
import json, pathlib, subprocess
from concurrent.futures import ThreadPoolExecutor
HERE = pathlib.Path(__file__).resolve().parent
WANT = ["alextitonis/flyai-sdk", "Echo-Merlini/independent-runs", "nirium-protocol/erc-profiles"]
pins = json.loads((HERE / "vectors/pins.json").read_text())["repositories"]


def get(name):
    d = HERE / ".cache" / name.split("/")[1]
    git = lambda *a: subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True, text=True).stdout.strip()
    if not (d / ".git").exists():
        d.mkdir(parents=True, exist_ok=True)
        git("init", "-q")
    if subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() != pins[name]:
        git("fetch", "-q", "--depth", "1", f"https://github.com/{name}", pins[name])
        git("checkout", "-q", "FETCH_HEAD")
    assert git("rev-parse", "HEAD") == pins[name]
    if name.endswith("flyai-sdk") and not (d / "node_modules").exists():
        subprocess.run(["npm", "ci", "--silent", "--ignore-scripts"], cwd=d, check=True)
    return f"{name} @ {pins[name][:8]}"


if __name__ == "__main__":
    with ThreadPoolExecutor(3) as ex:
        for line in ex.map(get, WANT):
            print(line)
