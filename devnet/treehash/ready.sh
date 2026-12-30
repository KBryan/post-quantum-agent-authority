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
# 0f923526 = 1d62dd5e + later master merges: vectors unchanged (README)
PINNED_HEAD=751a03daa0c02edca3fdf9963ba6830a03eb56d7
COMMENT_ID=7893564092
IMAGES=(
  ethpandaops/nimbus-eth2:8141-treehash-minimal
  ghcr.io/etan-status/spamoor:8141-treehash
  ethpandaops/ethereum-genesis-generator:6.2.15
)
# Docker Hub repositories that may publish an EL build of #12845; Nethermind's are under its own organisation
EL_REPOS=(ethpandaops/{besu,erigon,ethrex,geth,nethermind,nimbus-eth1,reth} nethermindeth/nethermind
          ${PQAA_PROBE_REPO:+ethpandaops/$PQAA_PROBE_REPO})
# EL builds on GitHub's registry, as repository:tag. ethrex publishes there, not on Docker Hub
GHCR_BUILDS=(lambdaclass/ethrex:hegota-devnet-1-treehash)
# The builds of our last devnet run (results/treehash-devnet-1-ethrex-e95c8c5/). Update them after each run. Digests,
# because ethrex and nimbus-eth1 are pushed again under the same tag.
LAST_RUN="sha256:501817a7c8cd sha256:fc7345c69043 sha256:8b3dc3e88c29"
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
           --profile SSZ-45U-30041216 SSZ-45U-8250 SSZ-45U-mixed 2>&1)" && ok "$(echo "$out" | tr '\n' ' ')" || bad "$out"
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

  found=0 unread=0
  for repo in "${EL_REPOS[@]}"; do
    for name in treehash devnet-1-ssz; do  # nimbus-eth1 tags its builds hegota-devnet-1-ssz
      if ! line="$(curl -fsS -m 20 "https://hub.docker.com/v2/repositories/$repo/tags?page_size=100&ordering=last_updated&name=$name" 2>/dev/null \
                   | python3 -c '
import json, sys
tags = [t for t in json.load(sys.stdin)["results"] if "-linux-" not in t["name"]]
if tags:
    t = max(tags, key=lambda t: t["last_updated"])
    digest = (t.get("digest") or "")[:19]
    ran = digest in sys.argv[1].split()
    print("ran" if ran else "NEW", t["name"], digest, "pushed", t["last_updated"][:16] + "Z")' "$LAST_RUN" 2>/dev/null)"; then
        note "could not read the tags of $repo ($name)"; unread=1; continue
      fi
      case "$line" in
        ran*) ok "EL build already run: $repo:${line#ran }"; found=1 ;;
        NEW*) note "NEW EL build, not run yet: $repo:${line#NEW }"; found=1 ;;
      esac
    done
  done
  for build in "${GHCR_BUILDS[@]}"; do
    repo="${build%%:*}"
    token="$(curl -fsS -m 20 "https://ghcr.io/token?scope=repository:$repo:pull" 2>/dev/null \
             | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])' 2>/dev/null)"
    digest="$(curl -fsSI -m 20 -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.index.v1+json' \
              -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
              "https://ghcr.io/v2/$repo/manifests/${build##*:}" 2>/dev/null \
              | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print substr($2, 1, 19)}')"
    if [ -z "$digest" ]; then note "could not read ghcr.io/$build"; unread=1; continue; fi
    found=1
    case " $LAST_RUN " in
      *" $digest "*) ok "EL build already run: ghcr.io/$build $digest" ;;
      *) note "NEW EL build, not run yet: ghcr.io/$build $digest" ;;
    esac
  done
  [ "$found" = 1 ] || [ "$unread" = 1 ] || note "no EL build of #12845 on Docker Hub (searched 'treehash' and 'devnet-1-ssz')"
}

[ "${1:-}" = "--upstream" ] || local_checks
upstream_checks
echo
[ "$fail" = 0 ] && echo "READY: the environment can run devnet-1." || echo "NOT READY: see FAIL lines."
exit "$fail"
