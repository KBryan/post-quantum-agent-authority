#!/usr/bin/env bash
# Replay the ERC-8107 reference suite, and this repo's PQ-account integration, against one
# ethereum/ERCs commit, and write a dated record of what ran.
#
# usage: scripts/erc8107-replay.sh [--vendor] <ERCs commit or ref>
#
#   ERCs commit   The commit on ethereum/ERCs to replay, e.g. the master commit where
#                 erc-8107.md first says `status: Last Call`. A ref (master, a PR head SHA)
#                 is resolved to a full SHA first.
#   --vendor      Also copy that commit's assets/erc-8107/contracts into
#                 contracts/external/erc8107/contracts and update contracts/external/SOURCE.md.
#                 Without it the integration runs in a temporary copy and the repo is untouched.
#
# environment
#   ARCHIVE_RPC_URL   Mainnet RPC that serves state at the continuity suite's PINNED_BLOCK
#                     (an archive node). Required: without it the continuity tests skip, and a
#                     skip is recorded as NOT RUN, never as a pass.
#   MAINNET_RPC_URL   Mainnet RPC for this repo's Erc8107ForkTest, which forks the latest block.
#                     Defaults to ARCHIVE_RPC_URL.
#   FORGE             forge binary (default: forge on PATH, else ~/.foundry/bin/forge).
#
# output: replays/erc-8107/<UTC date>-<sha12>/REPORT.md plus one log per run.
# RPC URLs never appear in the report or the logs: they are redacted before anything is written.
# Exit status: 0 only if every run passed with nothing skipped.

set -euo pipefail

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

VENDOR=0
REF=""
for a in "$@"; do
  case "$a" in
    --vendor) VENDOR=1 ;;
    -h|--help) usage ;;
    -*) echo "unknown option: $a" >&2; usage ;;
    *) [ -z "$REF" ] && REF=$a || usage ;;
  esac
done
[ -n "$REF" ] || usage

ROOT=$(cd "$(dirname "$0")/.." && pwd)
FORGE=${FORGE:-$(command -v forge || echo "$HOME/.foundry/bin/forge")}
[ -x "$FORGE" ] || { echo "forge not found; set FORGE" >&2; exit 2; }
: "${ARCHIVE_RPC_URL:?set ARCHIVE_RPC_URL to a mainnet archive RPC (the continuity tests need state at their pinned block)}"
MAINNET_RPC_URL=${MAINNET_RPC_URL:-$ARCHIVE_RPC_URL}
for lib in forge-std openzeppelin-contracts; do
  [ -e "$ROOT/contracts/lib/$lib/.git" ] || { echo "contracts/lib/$lib missing: run git submodule update --init --recursive" >&2; exit 2; }
done

redact() { # stdin -> stdout, with both RPC URLs replaced
  local a=$ARCHIVE_RPC_URL m=$MAINNET_RPC_URL
  awk -v a="$a" -v m="$m" '{ while ((i = index($0, a)) > 0) $0 = substr($0, 1, i-1) "<ARCHIVE_RPC_URL>" substr($0, i+length(a));
                             while ((i = index($0, m)) > 0) $0 = substr($0, 1, i-1) "<MAINNET_RPC_URL>" substr($0, i+length(m)); print }'
}
sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/erc8107-replay.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# --- 1. Fetch exactly that commit (sparse: the spec and the two asset folders) ---------------
if [[ $REF =~ ^[0-9a-f]{7,39}$ ]]; then # git can fetch a full SHA but not an abbreviated one
  FULL=$(gh api "repos/ethereum/ERCs/commits/$REF" --jq .sha 2>/dev/null) ||
    { echo "cannot resolve abbreviated SHA $REF (needs gh); pass the full 40-character SHA" >&2; exit 2; }
  REF=$FULL
fi
echo "fetching ethereum/ERCs@$REF"
ERCS=$WORK/ERCs
git init -q "$ERCS"
git -C "$ERCS" remote add origin https://github.com/ethereum/ERCs.git
git -C "$ERCS" sparse-checkout set --no-cone /ERCS/erc-8107.md /assets/erc-8107/ /assets/erc-8001/ >/dev/null
git -C "$ERCS" fetch -q --depth 1 --filter=blob:none origin "$REF"
git -C "$ERCS" checkout -q FETCH_HEAD
SHA=$(git -C "$ERCS" rev-parse HEAD)
SHORT=${SHA:0:12}
COMMIT_DATE=$(TZ=UTC git -C "$ERCS" show -s --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd HEAD)
SPEC=$ERCS/ERCS/erc-8107.md
ASSET=$ERCS/assets/erc-8107
[ -f "$SPEC" ] && [ -f "$ASSET/contracts/TrustRegistry.sol" ] || { echo "erc-8107 files not found at $SHA" >&2; exit 1; }

front() { awk -v k="$1" 'NR==1&&/^---$/{f=1;next} f&&/^---$/{exit} f&&index($0,k": ")==1{sub(k": ","");print}' "$SPEC"; }
STATUS=$(front status)
DEADLINE=$(front last-call-deadline)
PINNED=$(grep -h -o 'PINNED_BLOCK = [0-9_]*' "$ASSET"/tests/continuity/*.t.sol 2>/dev/null | tr -d '_' | awk '{print $3}' | sort -u | tr '\n' ' ' | sed 's/ $//' || true)

OUT=$ROOT/replays/erc-8107/$(date -u +%Y-%m-%d)-$SHORT
mkdir -p "$OUT"
echo "record: ${OUT#$ROOT/}"

# --- 2. Harness for the published suite, files used exactly as published ---------------------
# The asset folder has no foundry.toml, so the harness supplies one: forge-std and
# OpenZeppelin come from this repo's pinned submodules, and the versions go in the report.
H=$WORK/harness
mkdir -p "$H/lib"
cp -R "$ASSET/contracts" "$H/contracts"
cp -R "$ASSET/tests" "$H/tests"
ln -s "$ROOT/contracts/lib/forge-std" "$H/lib/forge-std"
ln -s "$ROOT/contracts/lib/openzeppelin-contracts" "$H/lib/openzeppelin-contracts"
SOLC=$(awk -F'"' '/^solc_version/{print $2}' "$ROOT/contracts/foundry.toml")
EVM=$(awk -F'"' '/^evm_version/{print $2}' "$ROOT/contracts/foundry.toml")
cat > "$H/foundry.toml" <<EOF
[profile.default]
src = "contracts"
test = "tests"
libs = ["lib"]
solc_version = "$SOLC"
evm_version = "$EVM"
remappings = [
  "forge-std/=lib/forge-std/src/",
  "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
]
EOF

# Each run: name | dir | log | forge args. Records pass/fail/skip counts from forge's summary.
RUNS=()
run() {
  local name=$1 dir=$2 log=$3; shift 3
  echo "running: $name"
  (cd "$dir" && "$FORGE" test "$@" 2>&1) | redact > "$OUT/$log" || true
  local s p f k blocks
  s=$(grep -E '^Ran [0-9]+ test suites?' "$OUT/$log" | tail -1 || true)
  p=$(sed -E -n 's/.*: ([0-9]+) tests passed.*/\1/p' <<<"$s"); p=${p:-0}
  f=$(sed -E -n 's/.* ([0-9]+) failed.*/\1/p' <<<"$s"); f=${f:-0}
  k=$(sed -E -n 's/.* ([0-9]+) skipped.*/\1/p' <<<"$s"); k=${k:-0}
  blocks=$(grep -h -o 'fork block: [0-9]*' "$OUT/$log" | awk '{print $3}' | sort -u | tr '\n' ' ' | sed 's/ $//' || true)
  local verdict=PASS
  if grep -q 'Compiler run failed' "$OUT/$log"; then verdict="BUILD FAILED (see log)"
  elif grep -qiE 'pruned history|archive requests|missing trie node|historical state .* (not available|unavailable)' "$OUT/$log"; then
    verdict="NOT RUN (RPC has no archive state at this block)"
  elif [ -z "$s" ]; then verdict="ERROR (no summary; see log)"
  elif [ "$f" != 0 ]; then verdict=FAIL
  elif [ "$k" != 0 ]; then verdict="NOT RUN ($k skipped)"
  elif [ "$p" = 0 ]; then verdict="NOT RUN (0 tests)"; fi
  RUNS+=("$name|$p|$f|$k|${blocks:-}|$verdict|$log|$*")
}

# 2a. Reference suite (no network).
run "Reference suite (TrustRegistry.t.sol)" "$H" reference.log \
  --match-path 'tests/TrustRegistry.t.sol' -vv

# 2b. Continuity suite, on a fork at its own pinned block (the tests skip at any other block).
for b in $PINNED; do
  run "Continuity suite at block $b" "$H" "continuity-$b.log" \
    --match-path 'tests/continuity/*' --fork-url "$ARCHIVE_RPC_URL" --fork-block-number "$b" -vv
done
[ -n "$PINNED" ] || RUNS+=("Continuity suite|0|0|0||NOT RUN (no PINNED_BLOCK found)|-|-")

# --- 3. This repo's integration against that commit's TrustRegistry --------------------------
if [ $VENDOR = 1 ]; then
  IT=$ROOT/contracts
  cp "$ASSET"/contracts/*.sol "$IT/external/erc8107/contracts/"
else
  IT=$WORK/it
  mkdir -p "$IT"
  (cd "$ROOT/contracts" && tar cf - --exclude ./lib --exclude ./out --exclude ./cache .) | (cd "$IT" && tar xf -)
  ln -s "$ROOT/contracts/lib" "$IT/lib"
  cp "$ASSET"/contracts/*.sol "$IT/external/erc8107/contracts/"
fi
# The test forks the latest block itself, from MAINNET_RPC_URL.
export MAINNET_RPC_URL
run "PQ account integration (Erc8107ForkTest, latest block)" "$IT" integration.log \
  --match-contract Erc8107ForkTest -vv

if [ $VENDOR = 1 ]; then
  {
    echo "Vendored unmodified from ethereum/ERCs:"
    echo "- assets/erc-8001: ethereum/ERCs@d4ede02a59da8fcfda7017d8705c54a869729896"
    echo "- assets/erc-8107: ethereum/ERCs@$SHA (replayed $(date -u +%Y-%m-%d), see ${OUT#$ROOT/}/REPORT.md)"
    echo "CC0/MIT as stated in each file."
  } > "$ROOT/contracts/external/SOURCE.md"
fi

# --- 4. Report -------------------------------------------------------------------------------
OVERALL=PASS
for r in "${RUNS[@]}"; do [ "$(cut -d'|' -f6 <<<"$r")" = PASS ] || OVERALL="NOT CLEAN"; done
OZ=$(git -C "$ROOT/contracts/lib/openzeppelin-contracts" describe --tags --always)
FSTD=$(git -C "$ROOT/contracts/lib/forge-std" describe --tags --always)
VENDORED=$ROOT/contracts/external/erc8107/contracts/TrustRegistry.sol

{
  echo "# ERC-8107 replay: ethereum/ERCs@$SHORT"
  echo
  echo "**Overall: $OVERALL**. A skipped test counts as not run, never as passed."
  echo
  echo "## What was replayed"
  echo
  echo "| | |"
  echo "|---|---|"
  echo "| ERCs commit | \`$SHA\` ($COMMIT_DATE) |"
  echo "| Spec status | \`${STATUS:-?}\`$([ -n "$DEADLINE" ] && echo ", last-call-deadline \`$DEADLINE\`") |"
  echo "| Replayed at | $(date -u +%Y-%m-%dT%H:%M:%SZ) |"
  echo "| Continuity pinned block | ${PINNED:-none found} |"
  echo
  echo "| File at that commit | sha256 |"
  echo "|---|---|"
  echo "| \`ERCS/erc-8107.md\` | \`$(sha256 "$SPEC")\` |"
  for f in "$ASSET"/contracts/*.sol; do echo "| \`assets/erc-8107/contracts/$(basename "$f")\` | \`$(sha256 "$f")\` |"; done
  for f in $(cd "$ASSET/tests" && find . -type f | sort); do echo "| \`assets/erc-8107/tests/${f#./}\` | \`$(sha256 "$ASSET/tests/$f")\` |"; done
  echo
  if [ $VENDOR = 1 ]; then
    echo "The integration ran against \`contracts/external/erc8107\` after vendoring this commit (\`--vendor\`)."
  elif [ "$(sha256 "$ASSET/contracts/TrustRegistry.sol")" = "$(sha256 "$VENDORED")" ]; then
    echo "\`TrustRegistry.sol\` at this commit is identical to the copy vendored in this repo."
  else
    echo "\`TrustRegistry.sol\` at this commit **differs** from the copy vendored in this repo; the integration ran against this commit's copy in a temporary tree (the repo was not changed). Rerun with \`--vendor\` to adopt it."
  fi
  echo
  echo "## Results"
  echo
  echo "| Run | Passed | Failed | Skipped | Fork block(s) logged | Verdict | Log |"
  echo "|---|---|---|---|---|---|---|"
  for r in "${RUNS[@]}"; do
    IFS='|' read -r n p f k b v l _ <<<"$r"
    echo "| $n | $p | $f | $k | ${b:--} | $v | $([ "$l" = - ] && echo - || echo "[\`$l\`]($l)") |"
  done
  echo
  echo "The continuity suite runs at its own pinned block; the integration test forks the latest block, so the two describe different chain states."
  echo
  echo "## Commands"
  echo
  echo '```'
  for r in "${RUNS[@]}"; do IFS='|' read -r n _ _ _ _ _ _ c <<<"$r"; [ "$c" = - ] || echo "forge test $c" | redact; done
  echo '```'
  echo
  echo "## Toolchain"
  echo
  echo "- $("$FORGE" --version | head -1)"
  echo "- solc $SOLC, evm_version $EVM (from this repo's foundry.toml; the asset folder pins neither)"
  echo "- forge-std $FSTD, OpenZeppelin Contracts $OZ (this repo's submodules; the asset folder pins neither)"
  echo "- Script: \`scripts/erc8107-replay.sh\` at this repo's commit \`$(git -C "$ROOT" rev-parse --short HEAD)\`$(git -C "$ROOT" diff --quiet HEAD -- scripts/erc8107-replay.sh || echo ' (modified)')"
  echo
  echo "## Code and text differences"
  echo
  echo "None recorded by the script. Add any as numbered items (E1, E2, ...) with the spec section and the failing test."
} > "$OUT/REPORT.md"

echo
sed -n '/^## Results/,/^The continuity/p' "$OUT/REPORT.md" | sed '$d'
echo "Overall: $OVERALL  ->  ${OUT#$ROOT/}/REPORT.md"
[ "$OVERALL" = PASS ]
