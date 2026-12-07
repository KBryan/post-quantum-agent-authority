#!/bin/bash
# G5 option 3 implementation: every check at the commit under test, in a detached worktree.
# Usage: run_g5.sh <detached worktree> <outdir>
# Each step has a wall-clock budget (mandate §2.5); a step that reaches it is killed (whole
# process group) and logged INCOMPLETE. Nethermind nodes use 127.0.0.1:8546 (and 8552 for the
# Engine API) only; the container on 8545 is never touched.
set -u
WT=$1; OUT=$2; SP=$(dirname "$0")
mkdir -p "$OUT/nethermind" "$OUT/nethermind-engine" "$OUT/eels"
export PATH="$HOME/.foundry/bin:$HOME/.cargo/bin:$PATH"
P=$SP/eels/.venv/bin/python
RPC=http://127.0.0.1:8546
IMAGE=nethermindeth/nethermind:master-71667a0
budget() {  # budget <name> <seconds> <dir> <cmd...>
  local name=$1 secs=$2 dir=$3; shift 3
  echo "\$ (cd ${dir#$WT/} && $*)   # budget ${secs}s, log $name.log" >> "$OUT/commands.txt"
  python3 - "$secs" "$dir" "$OUT/$name.log" "$@" <<'PY'
import os, signal, subprocess, sys
secs, cwd, log, cmd = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4:]
with open(log, "w") as f:
    p = subprocess.Popen(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        rc = p.wait(timeout=secs)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL); p.wait(); rc = "INCOMPLETE(budget)"
print(rc)
PY
}
run() {
  local name=$1 secs=$2 dir=$3; shift 3
  local start=$(date +%s) rc
  rc=$(budget "$name" "$secs" "$dir" "$@")
  printf '%-34s exit=%-20s %5ss\n' "$name" "$rc" "$(( $(date +%s) - start ))" | tee -a "$OUT/summary.txt"
}
wait_rpc() {
  for i in $(seq 1 90); do
    curl -s -m 2 -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' $RPC | grep -q result && return 0
    sleep 2
  done
  echo "node did not answer on $RPC" | tee -a "$OUT/summary.txt"; return 1
}
node_stop() { docker stop "$1" >/dev/null 2>&1; for i in $(seq 1 30); do docker ps -q -f name="^$1\$" | grep -q . || return 0; sleep 1; done; }
echo "commit $(git -C "$WT" rev-parse HEAD)  start $(date -u +%FT%TZ)" > "$OUT/summary.txt"
R=$WT/rust; C=$WT/contracts; F=$WT/frame

# 1. Build: the Yul accounts must rebuild byte-identical to frame/out.
run frame-build            300 "$WT" python3 frame/build.py
run frame-out-unchanged     60 "$WT" git diff --exit-code --stat frame/out contracts/test/vectors

# 2. CI steps.
run rust-fmt               900 "$R" cargo fmt --check
run rust-clippy            900 "$R" cargo clippy --locked --all-targets -- -D warnings
run rust-test-release     3600 "$R" cargo test --locked --release --no-fail-fast
run rust-kill-boundaries  1800 "$R" cargo test --locked --release --features crash-points --target-dir target/crash-points --test kill_boundaries
run rust-build-release     900 "$R" cargo build --locked --release
run forge-fmt              300 "$C" forge fmt --check
run forge-test            1800 "$C" forge test --no-match-contract GasBench
run forge-gasbench        1800 "$C" forge test --match-contract GasBench --gas-limit 9223372036854775807
run forge-ffi              900 "$C" env PQAA_FFI=true forge test --profile ffi --match-test Ffi

# 3. Vectors: regenerated, must equal the committed files.
run vectors-sighash        600 "$F" $P sighash_vectors.py
run vectors-strategy-b     300 "$F" $P strategy_b_vectors.py
run vectors-recovery       300 "$F" $P recovery_digest_vectors.py
run vectors-unchanged       60 "$WT" git diff --exit-code --stat rust/tests/data

# 4. EELS (writes frame/results/eels-*.csv and rust-signer-e2e.json in this worktree).
run eels-run              1800 "$F" $P eels_run.py
run eels-strategy-b       1800 "$F" $P eels_strategy_b.py
run eels-rotation         1800 "$F" $P eels_rotation.py
run eels-rotation-b       1800 "$F" $P eels_rotation_b.py
run eels-window           1800 "$F" $P eels_window.py
run eels-phase5-review     900 "$F" $P eels_phase5_review.py
run eels-phase8-s1         900 "$F" $P eels_phase8_s1.py
run eels-phase8-g5         900 "$F" $P eels_phase8_g5.py
run eels-measure          1800 "$F" $P eels_measure.py --results "$OUT/eels"
run eels-phase8-g5-replay  900 "$F" $P eels_phase8_g5_replay.py
run rust-signer-e2e       1800 "$F" $P rust_signer_e2e.py

# 5. Nethermind JSON-RPC (nethermind_run.py), own node on 8546.
run nm-chainspec           300 "$F" $P nethermind_run.py chainspec --spaceneth "$SP/nm-src/spaceneth.json"
NMDIR=$OUT/nethermind/node; mkdir -p "$NMDIR"; cp "$F/results/nethermind/chainspec.json" "$NMDIR/"
NODE="docker run --rm -d --name pqaa-g5i-nm -p 127.0.0.1:8546:8545 -v $NMDIR:/pqaa $IMAGE --config spaceneth --Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace"
echo "\$ $NODE" >> "$OUT/commands.txt"
$NODE > "$OUT/nethermind/node1.log" 2>&1 && wait_rpc && {
  run nm-send 1800 "$F" $P nethermind_run.py send --rpc $RPC
  run nm-compare 1800 "$F" $P nethermind_run.py compare   # offline: replays send.json through EELS
  for c in negatives rotation sponsor-state sponsor-sig; do
    run nm-$c 1800 "$F" $P nethermind_run.py $c --rpc $RPC
  done
  run nm-rotation-b 1800 "$F" $P nethermind_run.py rotation --strategy b --rpc $RPC
}
node_stop pqaa-g5i-nm
echo "\$ $NODE --Mining.Enabled false" >> "$OUT/commands.txt"
$NODE --Mining.Enabled false > "$OUT/nethermind/node2.log" 2>&1 && wait_rpc && run nm-sponsor-cap 1800 "$F" $P nethermind_run.py sponsor-cap --rpc $RPC
node_stop pqaa-g5i-nm

# 6. Nethermind Engine API (nethermind_engine.py), a fresh node per scenario.
RUN=$OUT/nethermind-engine/run
run ne-chainspec           300 "$F" $P nethermind_engine.py chainspec --run-dir "$RUN"
ENODE=$(cd "$F" && $P -c "import pathlib, nethermind_engine as ne; print(ne.node_command(pathlib.Path('$RUN'), name='pqaa-g5i-engine'))")
for s in selftest negatives rotation mempool-refused verify-effects same-block reorg exhaustion replacement rust-signer; do
  echo "\$ $ENODE" >> "$OUT/commands.txt"
  $ENODE > "$OUT/nethermind-engine/node-$s.log" 2>&1 && wait_rpc && sleep 3 && run ne-$s 1800 "$F" $P nethermind_engine.py $s --run-dir "$RUN"
  node_stop pqaa-g5i-engine
done

# 7. G5 on Nethermind (nethermind_g5.py), outputs under $OUT only.
G=$OUT/nethermind-g5
run g5-chainspec           300 "$F" $P nethermind_g5.py chainspec --spaceneth "$SP/nm-src/spaceneth.json" --out "$G"
GNODE="docker run --rm -d --name pqaa-g5 -p 127.0.0.1:8546:8545 -v $G:/pqaa $IMAGE --config spaceneth --Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace"
echo "\$ $GNODE" >> "$OUT/commands.txt"
$GNODE > "$G/node-cases.log" 2>&1 && wait_rpc && run g5-cases 1800 "$F" $P nethermind_g5.py cases --out "$G"
node_stop pqaa-g5
echo "\$ $GNODE --Mining.Enabled false" >> "$OUT/commands.txt"
$GNODE --Mining.Enabled false > "$G/node-race.log" 2>&1 && wait_rpc && run g5-race 900 "$F" $P nethermind_g5.py race --out "$G"
node_stop pqaa-g5

# 7b. Negative controls: the accounts before the fix, and mutants of this commit's Yul.
M=$OUT/controls; mkdir -p "$M"
# "before the fix" = R and RB at #57's head (S1 fixed, recovery over the canonical hash, 32-byte frame)
echo "\$ git show origin/fix/s1-unauthenticated-entries:frame/out/PqaaFrameAccount{R,RB}.hex" >> "$OUT/commands.txt"
git -C "$WT" show origin/fix/s1-unauthenticated-entries:frame/out/PqaaFrameAccountR.hex > "$M/R-before.hex"
git -C "$WT" show origin/fix/s1-unauthenticated-entries:frame/out/PqaaFrameAccountRB.hex > "$M/RB-before.hex"
mut() { echo "\$ python3 mutant.py $*" >> "$OUT/commands.txt"; python3 "$SP/mutant.py" "$WT" "$@" >> "$M/build.log" 2>&1; }
mut PqaaFrameAccountR  'if recovery { msg := recovery_digest(scr) }' 'if recovery { msg := txparam(0x08) }' "$M/R-M1-canonical.hex"
mut PqaaFrameAccountRB 'case 0 { msg := recovery_digest(scr) }' 'case 0 { msg := txparam(0x08) }' "$M/RB-M1-canonical.hex"
mut PqaaFrameAccountR  'mstore(add(p, 0x60), sload(0))' 'mstore(add(p, 0x60), 0)' "$M/R-M2-no-retiring.hex"
mut PqaaFrameAccountRB 'mstore(add(p, 0x60), sload(0))' 'mstore(add(p, 0x60), 0)' "$M/RB-M2-no-retiring.hex"
mut PqaaFrameAccountR  'if gt(txparam(0x04), calldataload(32)) { revert(0, 0) } // max_fee <= the signed cap' '' "$M/R-M3-no-cap.hex"
mut PqaaFrameAccountR  "refuse_arbitrary_entries() // S1b: Drec does not commit an ARBITRARY entry's bytes" 'refuse_unbound_entries()' "$M/R-M4-s1-only.hex"
run ctrl-before-fix        900 "$F" $P eels_phase8_g5.py --code-r "$M/R-before.hex" --code-rb "$M/RB-before.hex"
run ctrl-M1-canonical      900 "$F" $P eels_phase8_g5.py --code-r "$M/R-M1-canonical.hex" --code-rb "$M/RB-M1-canonical.hex"
run ctrl-M2-no-retiring    900 "$F" $P eels_phase8_g5.py --code-r "$M/R-M2-no-retiring.hex" --code-rb "$M/RB-M2-no-retiring.hex" --retiring-zero
run ctrl-M3-no-cap         900 "$F" $P eels_phase8_g5.py --code-r "$M/R-M3-no-cap.hex"
run ctrl-M4-s1-only        900 "$F" $P eels_phase8_s1.py --code-r "$M/R-M4-s1-only.hex"

# 8. What changed under the reference directories.
git -C "$WT" status --porcelain frame/results tla/results bench > "$OUT/reference-changes.txt"
echo "done $(date -u +%FT%TZ)" >> "$OUT/summary.txt"
