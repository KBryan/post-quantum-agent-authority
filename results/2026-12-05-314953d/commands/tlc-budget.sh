#!/bin/bash
# usage: tlc-budget.sh <tla-dir> <Module> <Config> <budget-seconds>
# Runs the documented run.sh unchanged; on budget, TERMs the TLC java process (run.sh then records exit=143).
d=$1; m=$2; c=$3; b=$4
export PATH=/opt/homebrew/opt/openjdk@17/bin:$PATH
( cd "$d" && ./run.sh "$m" "$c" ) & rp=$!
s=0; while kill -0 $rp 2>/dev/null; do
  if [ $s -ge $b ]; then pkill -TERM -f -- "-config $c.cfg" ; echo "BUDGET HIT $c at ${b}s"; fi
  sleep 5; s=$((s+5)); done
wait $rp; echo "done $c"
