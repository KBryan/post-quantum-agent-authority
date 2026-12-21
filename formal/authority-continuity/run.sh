#!/bin/bash
# usage: ./run.sh [Config ...]   (default: every ACL_*.cfg). Writes results/<Config>.out.
# Needs Java 17 and tla2tools.jar ($TLA2TOOLS, default ../../tla/tla2tools.jar).
set -u
cd "$(dirname "$0")"
jar=${TLA2TOOLS:-../../tla/tla2tools.jar}
mkdir -p results
cfgs=("$@"); [ ${#cfgs[@]} -eq 0 ] && cfgs=($(ls ACL_*.cfg | sed 's/\.cfg$//'))
for c in "${cfgs[@]}"; do
  meta=${TMPDIR:-/tmp}/tlc-states/$c
  mkdir -p "$meta"
  start=$(date +%s)
  java -Xmx4g -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 4 -deadlock -cleanup -noGenerateSpecTE \
    -metadir "$meta" -config "$c.cfg" AuthorityLifecycle.tla > "results/$c.out" 2>&1
  echo "exit=$? wall=$(( $(date +%s)-start ))s" >> "results/$c.out"
  printf '%-28s %s\n' "$c" "$(grep -E 'is violated|No error has been found|Temporal properties were violated' "results/$c.out" | head -1)  $(tail -1 "results/$c.out")"
done
