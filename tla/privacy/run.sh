#!/bin/bash
# usage: ./run.sh Module Config   (from tla/privacy/)
# Same TLC options as tla/run.sh (2 workers, -Xmx3g, deadlock check off). Writes
# results/<Config>.out here, never under tla/results/.
set -u
m=$1; c=$2; shift 2
cd "$(dirname "$0")"
jar=${TLA2TOOLS:-../tla2tools.jar}
java=${JAVA:-java}
meta=${TMPDIR:-/tmp}/tlc-states/privacy-$c
mkdir -p "$meta" results
start=$(date +%s)
"$java" -Xmx3g -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 2 -deadlock -cleanup -noGenerateSpecTE \
  -metadir "$meta" -config "$c.cfg" "$@" "$m.tla" > "results/$c.out" 2>&1
echo "exit=$? wall=$(( $(date +%s)-start ))s" >> "results/$c.out"
tail -3 "results/$c.out"
