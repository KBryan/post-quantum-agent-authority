#!/bin/bash
# Phase 6 Rust measurements. 60-min budget (mandate §2.5, Rust), builds included.
# $1 = scratch dir holding p6 (head H + measurement harness) and p6-pre4 (189c733, before Phase 4).
S=$1; H=$S/p6/rust; P=$S/p6-pre4/rust; R=$S/p6/results/2026-12-05-3b34ada/rust
export TMPDIR=$S; DEAD=$(( $(date +%s) + 3600 ))
step() { local name=$1; shift; local left=$(( DEAD - $(date +%s) )); if [ $left -le 0 ]; then echo "$name: NOT RUN (budget)" >> $R/steps.log; return; fi
  local s=$(date +%s); { echo "\$ $*"; perl -e 'alarm shift; exec @ARGV' $left "$@"; echo "exit=$? wall=$(( $(date +%s)-s ))s"; } > $R/$name.log 2>&1
  echo "$name: $(tail -1 $R/$name.log)" >> $R/steps.log; }
: > $R/steps.log
{ sysctl -n machdep.cpu.brand_string hw.ncpu hw.memsize; sw_vers -productVersion; rustc --version; git -C $H rev-parse HEAD; git -C $P rev-parse HEAD; } > $R/env.txt
step build-H bash -c "cd $H && cargo build --release --bin pqaa --example bench --example measure"
step build-pre4 bash -c "cd $P && cargo build --release --bin pqaa --example bench"
# 1. Per-signature cost, before Phase 4 against H, interleaved, two rounds.
for round in 1 2; do
  for p in "H10 W1" "H10 W2" "H10 W4" "H10 W8" "H15 W4" "H20 W4"; do
    tag=$(echo $p | tr -d ' ')
    if [ $round = 1 ]; then order="pre4 H"; else order="H pre4"; fi
    for c in $order; do
      if [ $c = H ]; then d=$H; else d=$P; fi
      step bench-$tag-$c-r$round $d/target/release/examples/bench $p 200 $S
    done
  done
done
# 2. Cost against history (synthetic bound leaves), H20/W4 frame key, one witness.
step history-H20W4 $H/target/release/examples/measure history H20 W4 20 0 1000 10000 100000 1048000
step history-H10W4 $H/target/release/examples/measure history H10 W4 20 0 100 1000
# 3. Replica count.
step replicas-H10W4 $H/target/release/examples/measure replicas H10 W4 100 3
# 4. Primary restored one signature behind the witness.
step rollback-H20W4 $H/target/release/examples/measure rollback H20 W4 5 1000 100000 1048000
# 5. Out-of-order nonces.
step order-H10K1 $H/target/release/examples/measure order H10 1 16 200
step order-H10K4 $H/target/release/examples/measure order H10 4 16 200
step order-H10K1-n4 $H/target/release/examples/measure order H10 1 4 200
echo "done $(date)" >> $R/steps.log
