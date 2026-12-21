#!/usr/bin/env bash
# Readiness check for the EIPs#12845 devnet-1 (SSZ tree hashes). Changes nothing but the local
# Docker image cache and the Kurtosis engine, which it starts if it is down.
#
#   devnet/treehash/ready.sh            # environment, vectors, images, then what has moved upstream
#   devnet/treehash/ready.sh --upstream # only what has moved upstream (needs gh and curl)
#   PQAA_PROBE_REPO=nimbus-eth2 devnet/treehash/ready.sh --upstream   # self-test: must list a build
#
# Exits non-zero if the local environment is not ready. Upstream news never fails the check.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# a33d1465 = 1d62dd5e + master fe87cdec: prose only (SELFDESTRUCT, EIP-8298), vectors unchanged (README)
PINNED_HEAD=a33d1465d750826232c1c7ce5d434b8419559f47
COMMENT_ID=7893564092
IMAGES=(
  ethpandaops/nimbus-eth2:8141-treehash-minimal
  ghcr.io/etan-status/spamoor:8141-treehash
  ethpandaops/ethereum-genesis-generator:6.2.15
)
ELS=(besu erigon ethrex geth nethermind nimbus-eth1 reth ${PQAA_PROBE_REPO:-})
fail=0
ok()  { printf '  ok    %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; fail=1; }
note(){ printf '  ..    %s\n' "$*"; }

python_with_keccak() {
  for p in /opt/homebrew/bin/python3 python3.15 python3.14 python3.13 python3; do
    command -v "$p" >/dev/null 2>&1 && "$p" -c "import hashlib; hashlib.new('keccak-256')" 2>/dev/null && { echo "$p"; return; }
  done
}

local_checks() {
  echo "Local environment"
  if docker info >/dev/null 2>&1; then
    ok "docker $(docker version --format '{{.Server.Version}}') ($(docker info --format '{{.Architecture}}, {{.NCPU}} CPU, {{.MemTotal}}' ) bytes)"
  else
    bad "docker daemon not reachable: start Docker Desktop"
  fi
  if command -v kurtosis >/dev/null 2>&1; then
    ok "kurtosis $(kurtosis version 2>/dev/null | awk '/CLI Version/{print $3}')"
    if kurtosis engine status 2>/dev/null | grep -q 'is running'; then ok "kurtosis engine running"
    elif kurtosis engine start >/dev/null 2>&1; then ok "kurtosis engine started"
    else bad "kurtosis engine will not start"; fi
  else
    bad "kurtosis missing: brew install kurtosis-tech/tap/kurtosis-cli"
  fi

  echo "Our hashes against #12845 @ ${PINNED_HEAD:0:8}"
  py="$(python_with_keccak)"
  if [ -z "$py" ]; then
    bad "no python3 with hashlib keccak-256 (needs OpenSSL >= 3.2)"
  else
    out="$("$py" "$ROOT/frame/identity_vectors.py" --results "${TMPDIR:-/tmp}/pqaa-treehash-ready" \
           --profile SSZ-45U SSZ-45U-8250 SSZ-45U-mixed 2>&1)" && ok "$(echo "$out" | tr '\n' ' ')" || bad "$out"
  fi

  echo "Images"
  for i in "${IMAGES[@]}"; do
    docker pull -q "$i" >/dev/null 2>&1 && ok "$i" || bad "cannot pull $i"
  done
}

upstream_checks() {
  echo "Upstream (news, never a failure)"
  head="$(gh pr view 12845 -R ethereum/EIPs --json headRefOid --jq .headRefOid 2>/dev/null)"
  if [ "$head" = "$PINNED_HEAD" ]; then ok "PR #12845 head is still ${PINNED_HEAD:0:8}"
  elif [ -n "$head" ]; then note "PR #12845 head moved to ${head:0:8}: re-pin the vectors (frame/identity_vectors.py) and check frame/treehash_builder.py"
  else note "could not read PR #12845 (gh auth?)"; fi

  body="$(gh api "repos/ethereum/EIPs/issues/comments/$COMMENT_ID" --jq .body 2>/dev/null | tr -d '\r' \
          | awk '/^```yaml/{f=1;next} /^```/{f=0} f')"
  if [ -z "$body" ]; then note "could not read the devnet comment"
  elif diff -q <(echo "$body") <(grep -v '^#' "$HERE/devnet-1-treehash.yaml" | sed '/./,$!d') >/dev/null; then
    ok "Etan's devnet-1 config is unchanged"
  else
    note "Etan's devnet-1 config changed: diff it against devnet-1-treehash.yaml"
  fi

  found=0
  for el in "${ELS[@]}"; do
    tags="$(curl -fsS "https://hub.docker.com/v2/repositories/ethpandaops/$el/tags?page_size=100&name=treehash" 2>/dev/null \
            | python3 -c 'import json,sys; print(" ".join([t["name"] for t in json.load(sys.stdin).get("results", []) if "-linux-" not in t["name"]][:3]))' 2>/dev/null)"
    if [ -n "$tags" ]; then note "EL build: ethpandaops/$el: $tags"; found=1; fi
  done
  [ "$found" = 1 ] || note "no EL build of #12845 on Docker Hub ethpandaops/* yet (searched 'treehash')"
}

[ "${1:-}" = "--upstream" ] || local_checks
upstream_checks
echo
[ "$fail" = 0 ] && echo "READY: the environment can run devnet-1 as soon as an EL build exists." || echo "NOT READY: see FAIL lines."
exit "$fail"
