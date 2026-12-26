#!/usr/bin/env bash
# Fetches both clients at the pinned commits, adds the tests and runs them.
# Usage: ./run.sh geth|nethermind [new directory for the checkout]    Needs git, and Go or Docker.
# SENDERS=20 gives a quick check. Do not run both at once for timings.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
client=${1:?geth or nethermind}
dir=${2:-$(mktemp -d)/$client}
[ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }
fetch() { git init -q "$dir"; git -C "$dir" fetch -q --depth 1 "$1" "$2"; git -C "$dir" checkout -q FETCH_HEAD; }
export SENDERS=${SENDERS:-1000}
case $client in
geth) # branch hegota-devnet-1
  fetch https://github.com/ethereum/go-ethereum 137e737c1d3b6083061ea351ffdc3e70f5c1b934
  cp "$here/recheck_test.go" "$dir/core/txpool/framepool/"
  # The limit is a constant; the test needs to raise it.
  perl -0pi -e 's/const \(\n\tMaxVerifyGas /var (\n\tMaxVerifyGas /' "$dir/core/txpool/framepool/prefix.go"
  cd "$dir" && go test ./core/txpool/framepool -count=1 -v -run '^TestRecheck' ;;
nethermind) # branch master
  fetch https://github.com/NethermindEth/nethermind 77cf7f9e52e926d15f30d00fafc856ded90facd6
  cp "$here/RecheckMeasurement.cs" "$dir/src/Nethermind/Nethermind.TxPool.Test/"
  docker run --rm -e SENDERS -v "$dir:/src" -w /src/src/Nethermind mcr.microsoft.com/dotnet/sdk:11.0 sh -c '
    dotnet build Nethermind.TxPool.Test -c release -v q &&
    dotnet artifacts/bin/Nethermind.TxPool.Test/release/Nethermind.TxPool.Test.dll --filter "FullyQualifiedName~RecheckMeasurement"' ;;
*) echo "geth or nethermind" >&2; exit 1 ;;
esac
