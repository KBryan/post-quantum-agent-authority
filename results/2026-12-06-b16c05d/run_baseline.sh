#!/bin/bash
# Phase 8 stage 2, Step 0: regression baseline at B = b16c05d, run in a disposable worktree.
# Usage: run_baseline.sh <worktree> <outdir>
# Each step runs with a wall-clock budget (mandate §2.5); a step that reaches it is killed
# (whole process group) and logged as INCOMPLETE.
set -u
WT=$1; OUT=$2
mkdir -p "$OUT"
export PATH="$HOME/.foundry/bin:$PATH"
budget() {  # budget <name> <seconds> <dir> <cmd...>
  local name=$1 secs=$2 dir=$3; shift 3
  echo "\$ (cd ${dir#$WT/} && $*)   # budget ${secs}s" >> "$OUT/commands.txt"
  local start=$(date +%s)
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
sys.exit(0)
PY
}
run() {
  local name=$1 secs=$2 dir=$3; shift 3
  local start=$(date +%s)
  local rc
  rc=$(budget "$name" "$secs" "$dir" "$@")
  local end=$(date +%s)
  printf '%-28s exit=%-20s %5ss\n' "$name" "$rc" "$((end-start))" | tee -a "$OUT/summary.txt"
}
R=$WT/rust; C=$WT/contracts
run rust-fmt            900  "$R" cargo fmt --check
run rust-clippy         900  "$R" cargo clippy --locked --all-targets -- -D warnings
run rust-test-release  3600  "$R" cargo test --locked --release --no-fail-fast
run rust-kill-boundaries 1800 "$R" cargo test --locked --release --features crash-points --target-dir target/crash-points --test kill_boundaries
run forge-fmt           300  "$C" forge fmt --check
run forge-test         1800  "$C" forge test --no-match-contract GasBench
run forge-gasbench     1800  "$C" forge test --match-contract GasBench --gas-limit 9223372036854775807
run rust-build-release  900  "$R" cargo build --locked --release
run forge-ffi 900 "$C" env PQAA_FFI=true forge test --profile ffi --match-test Ffi
echo done >> "$OUT/summary.txt"
