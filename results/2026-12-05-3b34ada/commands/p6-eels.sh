#!/bin/bash
# Phase 6 EELS: gas reruns against the reference CSVs, and the rotation sequence.
# 60-min budget (mandate §2.5, EELS). EELS eips/bogota/eip-8141 @ 52ca4927 (the Phase 1 checkout).
# $1 = scratch dir. Writes only under results/2026-12-05-3b34ada/eels.
S=$1; W=$S/p6; R=$W/results/2026-12-05-3b34ada/eels; P=$S/eels/.venv/bin/python; cd $W
DEAD=$(( $(date +%s) + 3600 ))
step() { local name=$1; shift; local left=$(( DEAD - $(date +%s) )); if [ $left -le 0 ]; then echo "$name: NOT RUN (budget)" >> $R/steps.log; return; fi
  local s=$(date +%s); { echo "\$ $*"; perl -e 'alarm shift; exec @ARGV' $left "$@"; echo "exit=$? wall=$(( $(date +%s)-s ))s"; } > $R/$name.log 2>&1
  echo "$name: $(tail -1 $R/$name.log)" >> $R/steps.log; }
: > $R/steps.log
echo "eels head: $(git -C $S/eels rev-parse HEAD)" >> $R/steps.log
step eels_run $P frame/eels_run.py --results $R/rerun
step eels_rotation $P frame/eels_rotation.py --results $R/rerun
step eels_measure $P frame/eels_measure.py --results $R --rotations 8
for f in eels-frames.csv eels-negative.csv eels-rotation-gas.csv eels-rotation.csv $(cd frame/results && ls eels-txs/*); do
  if cmp -s frame/results/$f $R/rerun/$f; then echo "$f: identical to the reference" >> $R/steps.log
  else echo "$f: DIFFERS from the reference" >> $R/steps.log; fi
done
echo "done $(date)" >> $R/steps.log
