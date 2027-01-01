#!/usr/bin/env bash
# Runs the upstream test suites as they are, outside this repository's code. usage: baseline.sh <result directory>
# ERCs are fetched at the pinned commit into $ERCS_DIR (default ~/.cache/ens-native-commerce/ERCs) the first time.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd); out=$(mkdir -p "$1" && cd "$1" && pwd)
pin=$(python3 -c "import json;print(json.load(open('$here/revisions.json'))['ERCs_master'])")
ercs=${ERCS_DIR:-$HOME/.cache/ens-native-commerce/ERCs}
if ! git -C "$ercs" cat-file -e "$pin" 2>/dev/null; then
  mkdir -p "$ercs"; git -C "$ercs" init -q
  git -C "$ercs" fetch -q --depth 1 --filter=blob:none https://github.com/ethereum/ERCs "$pin"
fi
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git -C "$ercs" archive "$pin" assets/erc-8001 assets/erc-8107 assets/erc-8448 | tar -x -C "$work"

project() { # directory, src, test
  mkdir -p "$1/lib"; ln -s "$root/contracts/lib/forge-std" "$root/contracts/lib/openzeppelin-contracts" "$1/lib/"
  [ -f "$1/foundry.toml" ] || cat >"$1/foundry.toml" <<TOML
[profile.default]
src = "$2"
test = "$3"
solc_version = "0.8.30"
evm_version = "prague"
optimizer = true
optimizer_runs = 200
remappings = ["forge-std/=lib/forge-std/src/", "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/"]
TOML
}
a=$work/assets
# ERC-8001's tests import ../src; its contracts are published in contracts/. Only the folder's name changes.
mkdir "$work/8001"; cp -R "$a/erc-8001/contracts" "$work/8001/src"; cp -R "$a/erc-8001/test" "$work/8001/test" 2>/dev/null || cp -R "$a/erc-8001/tests" "$work/8001/test"
project "$work/8001" src test
# ERC-8107's continuity/ tests fork mainnet through a public node. They are left out, and so NOT RUN.
mkdir "$work/8107"; cp -R "$a/erc-8107/contracts" "$a/erc-8107/tests" "$work/8107/"; rm -rf "$work/8107/tests/continuity"
project "$work/8107" contracts tests
mv "$a/erc-8448/implementation" "$work/8448"; project "$work/8448" src test
for s in 8001 8107 8448; do (cd "$work/$s" && forge test --json >"$out/erc$s.json" 2>"$out/erc$s.err" || true) & done; wait

# The copies in contracts/external are the published files
v=$root/contracts/external/agent-commerce
for f in erc8107/ITrustRegistry.sol erc8107/TrustRegistry.sol; do cmp "$v/$f" "$a/erc-8107/contracts/${f#*/}"; done
for f in AgentOrderAmendments.sol lib/SignatureValidation.sol interfaces/IERC8001.sol interfaces/IOrderAmendments.sol; do cmp "$v/erc8448/$f" "$work/8448/src/$f"; done
python3 - "$out" "$pin" <<'PY'
import json, pathlib, sys
out, pin = pathlib.Path(sys.argv[1]), sys.argv[2]
r = {"ERCs": pin, "suites": {}, "notRun": ["ERC-8107 tests/continuity: they fork mainnet"]}
for n in ("8001", "8107", "8448"):
    t = (out / f"erc{n}.json").read_text()
    tests = [x for s in json.loads(t[t.index("{"):]).values() for x in s["test_results"].values()]
    ok = sum(x["status"] == "Success" for x in tests)
    r["suites"]["ERC-" + n] = dict(passed=ok, total=len(tests))
    print(f"ERC-{n}: {ok}/{len(tests)}")
(out / "baseline.json").write_text(json.dumps(r, indent=1) + "\n")
sys.exit(any(s["passed"] != s["total"] or not s["total"] for s in r["suites"].values()))
PY
