#!/usr/bin/env bash
# Fetches go-ethereum at the pinned commit, applies the patch of ../erc8580-upgrade, adds its test and this one, and runs this one.
# Usage: ./run.sh [new directory for the checkout]    Needs git and Go.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$here/../erc8580-upgrade
commit=137e737c1d3b6083061ea351ffdc3e70f5c1b934 # branch hegota-devnet-1
dir=${1:-$(mktemp -d)/go-ethereum}
[ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }
git init -q "$dir"
cd "$dir"
git fetch -q --depth 1 https://github.com/ethereum/go-ethereum "$commit"
git checkout -q FETCH_HEAD
git apply "$base/geth-137e737c.patch"
mkdir -p core/testdata/erc8580
cp "$base/artifacts.json" core/testdata/erc8580/
cp "$here/artifacts.json" core/testdata/erc8580/artifacts1271.json
cp "$base/erc8580_test.go" "$here/erc1271_test.go" core/
echo "checkout: $dir"
go test ./core -count=1 -v -run '^TestERC1271'
