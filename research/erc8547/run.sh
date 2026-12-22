#!/usr/bin/env bash
# Reproduce the study: local chain only, synthetic keys. Needs uv (or python3.13), git, node, Foundry, and for the model JDK 17 with
# tla2tools.jar (TLA2TOOLS=...). About two minutes after the first download. Results go to evidence/*.json.
# A part whose tool is missing is reported as SKIPPED, is not counted as a pass, and makes the exit code 2.
set -uo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.foundry/bin:$PATH"
V=.cache/venv; P=$PWD/$V/bin/python; L=.cache/log; rm -rf "$L"; mkdir -p $L evidence/chain
if [ ! -x "$P" ]; then
  if command -v uv >/dev/null; then uv venv -q --python 3.13 $V && uv pip install -q --python "$P" -r requirements.txt
  else python3 -m venv $V && "$P" -m pip install -q -r requirements.txt; fi || exit 1
fi
fail=0; skip=0
say() { printf '%-9s %s\n' "$1" "$2"; }
part() { local n=$1; shift; if "$@" >"$L/$n.log" 2>&1; then echo PASS >"$L/$n.rc"; else echo FAIL >"$L/$n.rc"; fi; }
show() { local r; r=$(cat "$L/$1.rc"); say "$r" "$1: $(tail -1 "$L/$1.log")"; [ "$r" = PASS ] || { fail=1; tail -15 "$L/$1.log"; }; }

part fetch "$P" fetch.py; show fetch
command -v anvil >/dev/null || { say SKIPPED "everything on chain evidence: anvil is not installed"; exit 2; }
# The expected results must be the committed ones: they were written before the verifier.
part coordination-vectors bash -c "PYTHONPATH=. '$P' vectors/gen_coordination.py >/dev/null && git diff --exit-code --stat -- coordinations/coordination-vectors.json && echo unchanged"; show coordination-vectors
part public-run bash -c "PYTHONPATH=. '$P' vectors/gen_run.py && git diff --exit-code --stat -- coordinations/runs/base-sepolia.json && echo unchanged"; show public-run
part expected bash -c "'$P' vectors/gen_expected.py >/dev/null && git diff --exit-code --stat -- vectors/expected.json && echo unchanged"; show expected
part fixtures "$P" chain/scenarios.py evidence/chain; show fixtures
part verdicts "$P" run_verifier.py; show verdicts
part tests "$P" -m pytest -q -p no:cacheprovider tests & part ablation "$P" ablate.py & part sdk node compare_sdk.mjs &
part coordination-py "$P" -B coordinations/check.py & part coordination-js node coordinations/check.mjs &
part refusals-js bash -c "cd .cache/erc-profiles/erc-8547/refusals && node check.mjs" &
part refusals-py bash -c "cd .cache/erc-profiles/erc-8547/refusals && '$P' -B check.py" &
wait
for n in tests ablation sdk refusals-js refusals-py coordination-py coordination-js; do show $n; done
"$P" report.py
JAR=${TLA2TOOLS:-../../tla/tla2tools.jar}
part mutants "$P" mutate.py & part coordination-mutants "$P" mutate_coordination.py &
if [ -f "$JAR" ]; then part model "$P" formal/run.py --jar "$JAR" & fi
wait; show mutants; show coordination-mutants
if [ -f "$JAR" ]; then show model; else say SKIPPED "model: no tla2tools.jar (set TLA2TOOLS)"; skip=1; fi
say NOTE "D04 and D05 run in EELS with frame/continuity/run.sh; evidence/eels.json records the last run"
[ $fail = 0 ] || exit 1; [ $skip = 0 ] || exit 2
