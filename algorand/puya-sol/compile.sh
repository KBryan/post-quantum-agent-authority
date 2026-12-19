#!/bin/bash
# one.sh name profile mode
n=$1; p=$2; m=$3; o=/w/out/$n.$p.$m; mkdir -p $o; a=()
if [ $m = allow ]; then for d in low-level-call-outcome try-catch address-balance-units msg-value-units staticcall call-gas gasleft block-chainid; do a+=(--allow-divergence $d); done; fi
t0=$(date +%s)
timeout 420 /puya-sol/build/puya-sol --source /w/in/$n.sol --output-dir $o --contract-abi $p "${a[@]}" --puya-path /puya-sol/puya/.venv/bin/puya > $o/run.txt 2>&1; rc=$?
sz=$(stat -c '%n=%s' $o/ReachContract.approval.bin 2>/dev/null | xargs -r basename)
echo "$n $p $m exit=$rc $(( $(date +%s)-t0 ))s ${sz:-none} | $(grep -iE 'error|critical' $o/run.txt | head -1 | cut -c1-260)"
