#!/usr/bin/env bash
# Reproduces the study. Local only: no public network, no real keys. The network is used once, to fetch go-ethereum and its modules.
#
#   ./run.sh            about half a minute when go-ethereum has been built before, a few minutes the first time
#
# Needs python3, git and node, Foundry, Go, and Java with tla2tools.jar. Set JAVA, TLA2TOOLS (default ../../tla/tla2tools.jar) or
# GETH_DIR (default ~/.cache/temporal-authority/go-ethereum) if they are elsewhere.
# A part whose tool is missing is SKIPPED and never counted as a pass. Exit code: 0 all passed, 1 a failure, 2 a part was skipped.
set -uo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)
export PATH="$PATH:$HOME/.foundry/bin"
export JAVA=${JAVA:-java} TLA2TOOLS=${TLA2TOOLS:-$root/tla/tla2tools.jar}
geth=${GETH_DIR:-$HOME/.cache/temporal-authority/go-ethereum}
log=$PWD/results/logs
rm -rf "$log"; mkdir -p "$log"

part() { # name, command...: runs it and records the result
  local n=$1; shift
  if "$@" >"$log/$n.log" 2>&1; then echo PASS; else echo FAIL; fi >"$log/$n.rc"
}
skip() { echo "SKIPPED: $2" | tee "$log/$1.rc" >/dev/null; }

command -v python3 >/dev/null || { echo "python3 is missing" >&2; exit 2; }
command -v git >/dev/null || { echo "git is missing" >&2; exit 2; }

run_geth() {
  local src=$root/frame/geth pin; pin=$(sed -n 's/^commit=\([0-9a-f]*\).*/\1/p' "$src/erc8580-erc1271/run.sh")
  if [ ! -d "$geth" ]; then
    mkdir -p "$(dirname "$geth")"
    "$src/erc8580-erc1271/run.sh" "$geth" || return 1      # fetches, patches, and runs the tests of PR #245 as they are
  else
    [ "$(git -C "$geth" rev-parse HEAD)" = "$pin" ] || { echo "$geth is not at $pin"; return 1; }
    git -C "$geth" apply --check -R "$src/erc8580-upgrade/geth-137e737c.patch" || return 1
    cp "$src/erc8580-upgrade/artifacts.json" "$geth/core/testdata/erc8580/artifacts.json"
    cp "$src/erc8580-erc1271/artifacts.json" "$geth/core/testdata/erc8580/artifacts1271.json"
    cp "$src/erc8580-upgrade/erc8580_test.go" "$src/erc8580-erc1271/erc1271_test.go" "$geth/core/"
    (cd "$geth" && go test ./core -count=1 -v -run '^TestERC1271') || return 1
  fi
  cp interop/geth/temporal_test.go "$geth/core/"
  (cd "$geth" && TA_OUT="$log/geth.jsonl" go test ./core -count=1 -v -run '^TestTemporal')
}
run_forge() {
  git -C "$root" submodule update --init --depth 1 contracts/lib/forge-std contracts/lib/openzeppelin-contracts || return 1
  rm -f results/forge.jsonl
  (cd interop && forge test -vv) && mv results/forge.jsonl "$log/"
}

if command -v go >/dev/null; then part geth run_geth & else skip geth "go is not installed"; fi
if command -v forge >/dev/null; then part forge run_forge & else skip forge "forge is not installed"; fi
if ! "$JAVA" -version >/dev/null 2>&1; then skip tlc "no Java (set JAVA)"
elif [ ! -f "$TLA2TOOLS" ]; then skip tlc "no tla2tools.jar (set TLA2TOOLS)"
else part tlc python3 tla/run.py --out "$log/tlc.json" & fi
part erc8547-py python3 -B ../erc8547/coordinations/check.py &
if command -v node >/dev/null; then part erc8547-js node ../erc8547/coordinations/check.mjs & else skip erc8547-js "node is not installed"; fi
wait
python3 collect.py "$log" "$geth"
