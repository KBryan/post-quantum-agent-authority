#!/bin/sh
# Usage: EELS=<unpatched execution-specs devnets/hegota/1 @ 8f251b18, after uv sync --all-packages> native/fill.sh OUT_DIR
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export PQAA_REPO=$(cd "$here/../../.." && pwd) PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tests/bogota"
cp "$here/test_rotation_equivalents.py" "$work/tests/bogota/"
cd "$EELS"
.venv/bin/fill "$work/tests/bogota/test_rotation_equivalents.py" --rootdir "$work" --fork Bogota --output "$out" --clean -m blockchain_test_engine -q
