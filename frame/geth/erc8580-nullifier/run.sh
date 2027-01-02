#!/usr/bin/env bash
# Runs the tests. Needs Go 1.27 and solc 0.8.24 or later (SOLC=/path/to/solc to choose one).
set -euo pipefail
cd "$(dirname "$0")"
go test -count=1 -v -timeout 30m . 2>&1 | grep -vE '^\s*$|DEBUG|INFO|WARN' | tee results.log
