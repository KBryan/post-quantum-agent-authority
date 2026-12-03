#!/bin/bash
# usage: ./run.sh Module Config [extra TLC args]   (from tla/)
# Writes results/Config.out.  Needs Java 17 and tla2tools.jar ($TLA2TOOLS, default ./tla2tools.jar).
set -u
m=$1; c=$2; shift 2
cd "$(dirname "$0")"
jar=${TLA2TOOLS:-./tla2tools.jar}
meta=${TMPDIR:-/tmp}/tlc-states/$c
mkdir -p "$meta" results
start=$(date +%s)
java -Xmx3g -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 2 -deadlock -cleanup -noGenerateSpecTE \
  -metadir "$meta" -config "$c.cfg" "$@" "$m.tla" > "results/$c.out" 2>&1
echo "exit=$? wall=$(( $(date +%s)-start ))s" >> "results/$c.out"
tail -3 "results/$c.out"
