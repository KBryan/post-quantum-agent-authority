#!/bin/bash
# usage: run.sh Module Config [extra tlc args]  -> results/Config.out
m=$1; c=$2; shift 2
cd /code/post-quantum-agent-authority/tla
mkdir -p /tmp/tla/states/$c
start=$(date +%s)
java -Xmx3g -XX:+UseParallelGC -cp /tmp/tla/tla2tools.jar tlc2.TLC -workers 2 -deadlock -cleanup -noGenerateSpecTE \
  -metadir /tmp/tla/states/$c -config $c.cfg "$@" $m.tla > results/$c.out 2>&1
echo "exit=$? wall=$(( $(date +%s)-start ))s" >> results/$c.out
tail -3 results/$c.out
