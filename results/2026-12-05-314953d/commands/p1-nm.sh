#!/bin/bash
# Phase 1 Nethermind harness (frame/README.md "Reproduce"), at 314953d, own node on 127.0.0.1:8546 (--rpc, documented).
S=$1; W=$S/p1; R=$S/p1-results/nethermind; cd $W; DEAD=$(( $(cat $R/start) + 5400 )); P=eels/.venv/bin/python; RPC=http://127.0.0.1:8546
step() { local name=$1; shift; local left=$(( DEAD - $(date +%s) )); if [ $left -le 0 ]; then echo "$name: NOT RUN (budget)" >> $R/steps.log; return; fi
  local s=$(date +%s); { echo "\$ $*"; perl -e 'alarm shift; exec @ARGV' $left "$@"; echo "exit=$? wall=$(( $(date +%s)-s ))s"; } > $R/$name.log 2>&1
  echo "$name: $(tail -1 $R/$name.log)" >> $R/steps.log; }
for c in send compare negatives rotation sponsor-state sponsor-sig; do step $c $P frame/nethermind_run.py $c --rpc $RPC; done
docker stop pqaa-nethermind-p1 >/dev/null 2>&1; sleep 3
docker run --rm -d --name pqaa-nethermind-p1 -p 127.0.0.1:8546:8545 -v $W/frame/results/nethermind:/pqaa nethermindeth/nethermind:master-71667a0 --config spaceneth --Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace --Mining.Enabled false > $R/node2.log 2>&1
for i in $(seq 1 60); do curl -s -m 2 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' $RPC | grep -q result && break; sleep 2; done
step sponsor-cap $P frame/nethermind_run.py sponsor-cap --rpc $RPC
docker stop pqaa-nethermind-p1 >/dev/null 2>&1
echo "done $(date)" >> $R/steps.log
