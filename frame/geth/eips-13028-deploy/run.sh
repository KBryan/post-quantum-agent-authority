#!/usr/bin/env bash
# Fetches go-ethereum at the pinned commit twice, applies the patches and runs the tests of both rules.
# Usage: ./run.sh [new directory for the checkouts]    Needs git and Go.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
commit=137e737c1d3b6083061ea351ffdc3e70f5c1b934 # branch hegota-devnet-1
dir=${1:-$(mktemp -d)/deploy}
[ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }
checkout() { # name, patches
  local to=$dir/$1; shift
  git init -q "$to"
  git -C "$to" fetch -q --depth 1 https://github.com/ethereum/go-ethereum "$commit"
  git -C "$to" checkout -q FETCH_HEAD
  for p in "$@"; do git -C "$to" apply --whitespace=nowarn "$p"; done
}
checkout 13028 "$here/geth-13028.patch"
checkout 13025 "$here/../eips-13025-vouch/geth-137e737c.patch" "$here/geth-13025.patch"
status=0
for rule in 13028 13025; do
  echo "== EIPs#$rule"
  (cd "$dir/$rule" && go test ./core/txpool/framepool -count=1 -v -run '^Test(Deploy|Keystore|Verify)') || status=1
done
exit $status
