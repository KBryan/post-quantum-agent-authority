#!/bin/bash
# Phase 1 EELS harness, as documented in frame/README.md "Reproduce", at 314953d. 60-min budget incl. checkout.
S=$1; W=$S/p1; R=$S/p1-results/eels; cd $W; DEAD=$(( $(date +%s) + 3600 ))
step() { local name=$1; shift; local left=$(( DEAD - $(date +%s) )); if [ $left -le 0 ]; then echo "$name: NOT RUN (budget)" >> $R/steps.log; return; fi
  local s=$(date +%s); { echo "\$ $*"; perl -e 'alarm shift; exec @ARGV' $left "$@"; echo "exit=$? wall=$(( $(date +%s)-s ))s"; } > $R/$name.log 2>&1
  echo "$name: $(tail -1 $R/$name.log)" >> $R/steps.log; }
step build python3 frame/build.py
step clone git clone -q -b eips/bogota/eip-8141 https://github.com/ethereum/execution-specs eels
echo "eels head: $(git -C eels rev-parse HEAD 2>&1)" >> $R/steps.log
step sync bash -c 'cd eels && uvx uv@latest sync'
P=eels/.venv/bin/python
step eels_run $P frame/eels_run.py
step eels_negative $P frame/eels_run.py --negative-only
step sighash_vectors $P frame/sighash_vectors.py
step eels_strategy_b $P frame/eels_strategy_b.py
step strategy_b_vectors $P frame/strategy_b_vectors.py
step eels_rotation $P frame/eels_rotation.py
step rust_signer_e2e $P frame/rust_signer_e2e.py
echo "done $(date)" >> $R/steps.log
