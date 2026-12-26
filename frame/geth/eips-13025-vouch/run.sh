#!/usr/bin/env bash
# Fetches go-ethereum at the pinned commit, applies the patch and runs the tests.
# Usage: ./run.sh [new directory for the checkout]    Needs git and Go.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
commit=137e737c1d3b6083061ea351ffdc3e70f5c1b934 # branch hegota-devnet-1
dir=${1:-$(mktemp -d)/go-ethereum}
[ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }
git init -q "$dir"
cd "$dir"
git fetch -q --depth 1 https://github.com/ethereum/go-ethereum "$commit"
git checkout -q FETCH_HEAD
git apply "$here/geth-137e737c.patch"
echo "checkout: $dir"
go test ./core -count=1 -v -run '^(Test13025AsWritten|TestRelayedVouch|TestVouchData|TestVouchInput|TestVouchSafe|TestKeyedTransfer|TestKeyedCallGas|TestLowGasSignature)$'
