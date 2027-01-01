#!/usr/bin/env bash
# Fill the EIP-8585 tests on EELS devnets/hegota/0 with our reading of EIP-8585 applied.
#
#   git clone -b devnets/hegota/0 https://github.com/ethereum/execution-specs eels-8585   # @ f3ca78c839
#   (cd eels-8585 && git checkout f3ca78c839 && git apply "$PQAA"/frame/eels-patches/eels-f3ca78c8-eip8585.patch && uv sync)
#   frame/continuity/run_8585.sh eels-8585 OUT [pytest -k expression]
set -euo pipefail
EELS=$(cd "$1" && pwd); OUT=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
DEST="$EELS/tests/bogota/pqaa_continuity"
mkdir -p "$DEST"
cp "$HERE/test_authority_continuity.py" "$HERE/test_eip8585_codeless.py" "$DEST/"
: > "$DEST/__init__.py"
rm -rf "$OUT/manifest"
cd "$EELS"
PQAA_CONTINUITY_DIR="$HERE" PQAA_CONTINUITY_MANIFEST="$OUT/manifest" \
  uv run fill tests/bogota/pqaa_continuity/test_eip8585_codeless.py --fork Bogota --output "$OUT/fixtures" --clean \
  -n 6 -m blockchain_test "${@:+-k}" "$@" > "$OUT/fill.log" 2>&1 || { tail -60 "$OUT/fill.log"; exit 1; }
tail -4 "$OUT/fill.log"
git -C "$EELS" rev-parse HEAD > "$OUT/eels-commit.txt"
