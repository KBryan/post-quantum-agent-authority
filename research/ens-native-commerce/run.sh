#!/usr/bin/env bash
# The experiment, on this machine only: no public network, no real keys or money.
#
#   ./run.sh demo        the story, told by two agents with plain accounts
#   ./run.sh baseline    the upstream suites of ERC-8001, 8107 and 8448, unchanged (fetches ethereum/ERCs the first time)
#   ./run.sh verify      prove the Verum policy again, compare the output with generated/, and remove each rule in turn
#   ./run.sh test        Foundry on Osaka and Amsterdam, native Verum tests, the ERC-8547 profile's vectors, and Solidity controls
#   ./run.sh model       TLC
#   ./run.sh benchmark   the story in five variants, for the gas figures
#   ./run.sh report      collect results/logs into results/result.json and results/tables.md
#   ./run.sh all         everything above, about three minutes on 15 cores
#
# Needs Foundry, python3, node 24; for `verify` and the native tests verumc 0.1.22 with z3 and solc (VERUMC); for `model` Java and
# tla2tools.jar (JAVA, TLA2TOOLS); for the post-quantum variants the signer: cargo build --release in rust/ (PQAA_BIN).
# Exit code: 0 passed, 1 a failure, 2 a part was skipped because a tool is missing.
set -uo pipefail
cd "$(dirname "$0")"
root=$(cd ../.. && pwd); contracts=$root/contracts; log=$PWD/results/logs; mkdir -p "$log"
export PATH="$PATH:$HOME/.foundry/bin" VERUMC=${VERUMC:-verumc} JAVA=${JAVA:-java} TLA2TOOLS=${TLA2TOOLS:-$root/tla/tla2tools.jar}
# One proof uses one core. Without this each z3 asks for all of them, and several proofs side by side slow each other down.
export GHCRTS=${GHCRTS:--N1}
export PQAA_BIN=${PQAA_BIN:-$root/rust/target/release/pqaa}
pids=(); names=(); failed=0; skipped=0
part() { local n=$1; shift; "$@" >"$log/$n.log" 2>&1 & pids+=($!); names+=("$n"); }
join() {
  local i
  for i in "${!pids[@]}"; do
    if wait "${pids[$i]}"; then echo "PASS ${names[$i]}: $(grep -v '^ *$' "$log/${names[$i]}.log" | tail -1 | cut -c1-160)"
    else failed=1; echo "FAIL ${names[$i]} (results/logs/${names[$i]}.log)"; tail -5 "$log/${names[$i]}.log"; fi
  done
  pids=(); names=()
}
skip() { skipped=1; echo "SKIPPED $1: $2"; }
have() { command -v "$1" >/dev/null; }

build() { (cd "$contracts" && git submodule update --init --depth 1 lib/forge-std lib/openzeppelin-contracts && forge build --quiet src test/agent-commerce) >"$log/build.log" 2>&1 || { cat "$log/build.log"; exit 1; }; }
demo() { build; python3 demo.py --out "$log/demo-conventional.json" && python3 story.py "$log/demo-conventional.json" || failed=1; }
baseline() { build; part baseline ./baseline.sh "$log"; join; }

reprove() {
  local t; t=$(mktemp -d); cp "$contracts/verum/agent-commerce/CommercePolicy.verum" "$t/"
  (cd "$t" && "$VERUMC" --sol --no-smt-cache --verum-only -o out CommercePolicy.verum) || return 1
  local f same=true
  for f in sol abi.json errors.json; do cmp "$t/out/CommercePolicy.main.$f" "$contracts/verum/agent-commerce/generated/CommercePolicy.main.$f" || same=false; done
  python3 - "$t/out/CommercePolicy.main.verify.json" "$log/verify.json" $same <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
r = dict(theorems=v["vr_theoremCount"], failed=v["vr_failed"], timedOut=v["vr_timedOut"], assumptions=v["vr_assumptions"], vacuous=v["vr_vacuous"], generatedIsIdentical=sys.argv[3] == "true")
json.dump(r, open(sys.argv[2], "w")); print(r)
sys.exit(not (v["vr_verified"] and r["generatedIsIdentical"] and not r["assumptions"] and not r["vacuous"]))
PY
}
verify() {
  have "$VERUMC" || { skip verify "no verumc (set VERUMC)"; return; }
  part verify reprove
  part controls-verum python3 controls.py --only verum --jobs 8 --out "$log/controls-verum.json"
  join
}

foundry() { # evm version: a separate output directory, so that the two can run together
  (cd "$contracts" && FOUNDRY_OUT=$([ "$1" = osaka ] && echo out || echo "out-$1") FOUNDRY_CACHE_PATH=$([ "$1" = osaka ] && echo cache || echo "cache-$1") \
    forge test --evm-version "$1" --gas-limit 9223372036854775807 --match-path 'test/agent-commerce/*') && grep -h 'tests passed' "$log/foundry-$1.log" | tail -1
}
native() {
  (cd "$contracts/verum/agent-commerce" && "$VERUMC" --test CommercePolicy.test.verum) || return 1
  python3 -c "import re,json;t=open('$log/native.log').read();n=len(re.findall(r'^(?:PASS|ok) ',t,re.M));json.dump(dict(passed=n),open('$log/native.json','w'));print(n,'native tests passed')"
}
tests() {
  build
  part foundry-osaka foundry osaka
  part foundry-amsterdam foundry amsterdam
  part controls-solidity python3 controls.py --only solidity --jobs 6 --out "$log/controls-solidity.json"
  part evidence python3 -B ../erc8547/coordinations/check.py
  if have node; then part evidence-js node ../erc8547/coordinations/check.mjs; else skip evidence-js "no node"; fi
  if have "$VERUMC"; then part native native; else skip native "no verumc (set VERUMC)"; fi
  join
  python3 - "$log" <<'PY'
import json, pathlib, re, sys
log = pathlib.Path(sys.argv[1]); r = {}
for v in ("osaka", "amsterdam"):
    m = re.findall(r"(\d+) tests passed, (\d+) failed", (log / f"foundry-{v}.log").read_text())
    r[v] = dict(passed=int(m[-1][0]), failed=int(m[-1][1])) if m else "no result"
(log / "test.json").write_text(json.dumps(r))
m = re.search(r"(\d+)/(\d+) pass(?:, (\d+) skipped)?", (log / "evidence.log").read_text())
if m: (log / "evidence.json").write_text(json.dumps(dict(passed=int(m[1]), total=int(m[2]), skipped=int(m[3] or 0))))
PY
}
model() {
  "$JAVA" -version >/dev/null 2>&1 || { skip model "no Java (set JAVA)"; return; }
  [ -f "$TLA2TOOLS" ] || { skip model "no tla2tools.jar (set TLA2TOOLS)"; return; }
  python3 tla/run.py --out "$log/tlc.json" || failed=1
}
benchmark() {
  build
  part demo-conventional python3 demo.py --port 18551 --out "$log/demo-conventional.json"
  part demo-reference python3 demo.py --port 18552 --policy reference --out "$log/demo-reference.json"
  part demo-amsterdam python3 demo.py --port 18553 --hardfork amsterdam --out "$log/demo-amsterdam.json"
  if [ -x "$PQAA_BIN" ]; then
    part demo-pqaa python3 demo.py --port 18554 --mode pqaa --out "$log/demo-pqaa.json"
    part demo-pqaa-amsterdam python3 demo.py --port 18555 --mode pqaa --hardfork amsterdam --out "$log/demo-pqaa-amsterdam.json"
  else skip demo-pqaa "no signer (cargo build --release in rust/)"; fi
  join
}
report() { python3 report.py; }

case ${1:-} in
  demo|baseline|verify|model|benchmark|report) "$1" ;;
  test) tests ;;
  all) rm -rf "$log"; mkdir -p "$log"; baseline; verify; tests; model; benchmark; report ;;
  *) sed -n '2,18s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
[ $failed = 0 ] || exit 1
[ $skipped = 0 ] || exit 2
