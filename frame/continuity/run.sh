#!/usr/bin/env bash
# Fill the authority continuity tests on an UNMODIFIED EELS checkout of devnets/hegota/0.
#
#   git clone -b devnets/hegota/0 https://github.com/ethereum/execution-specs eels-hegota0   # @ f3ca78c839
#   (cd eels-hegota0 && git checkout f3ca78c839 && uv sync)
#   frame/continuity/run.sh eels-hegota0 OUT [pytest -k expression]
#
# Copies test_authority_continuity.py into EELS's test tree (tests/bogota/pqaa_continuity/, a new directory: no
# upstream file is changed), fills it for fork Bogota, and writes fixtures to OUT/fixtures and the slot and block
# manifests to OUT/manifest. Then: python3 frame/continuity/extract.py OUT
set -euo pipefail
EELS=$(cd "$1" && pwd); OUT=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(git -C "$EELS" rev-parse HEAD)" = "f3ca78c8393dc172aa26a4bce905dd209c48f240" ] || \
  echo "warning: EELS is not at f3ca78c839: $(git -C "$EELS" rev-parse HEAD)" >&2
DEST="$EELS/tests/bogota/pqaa_continuity"
mkdir -p "$DEST"
cp "$HERE/test_authority_continuity.py" "$DEST/"
: > "$DEST/__init__.py"
rm -rf "$OUT/manifest" "$OUT/dump"
cd "$EELS"
PQAA_CONTINUITY_DIR="$HERE" PQAA_CONTINUITY_MANIFEST="$OUT/manifest" \
  uv run fill tests/bogota/pqaa_continuity --fork Bogota --output "$OUT/fixtures" --clean --evm-dump-dir "$OUT/dump" -n 4 "${@:+-k}" "$@" \
  2>&1 | tee "$OUT/fill.log" | tail -25
git -C "$EELS" rev-parse HEAD > "$OUT/eels-commit.txt"
