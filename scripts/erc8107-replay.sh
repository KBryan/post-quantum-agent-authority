#!/usr/bin/env bash
# Replay the ERC-8107 reference suite, and this repo's PQ-account integration, against one
# ethereum/ERCs commit, and write a dated record of what ran.
#
# usage: scripts/erc8107-replay.sh [--vendor] <ERCs commit or ref>
#
#   ERCs commit   The commit on ethereum/ERCs to replay, e.g. the master commit where
#                 erc-8107.md first says `status: Last Call`. A ref (master, a PR head SHA)
#                 is resolved to a full SHA first.
#   --vendor      If, and only if, every run passes: replace contracts/external/erc8107/contracts
#                 with that commit's assets/erc-8107/contracts and update the erc-8107 line of
#                 contracts/external/SOURCE.md. Every run uses a temporary copy of contracts/, so
#                 the repo is never changed by a replay that is not clean.
#
# environment
#   ARCHIVE_RPC_URL   Mainnet RPC that serves state at each continuity file's PINNED_BLOCK
#                     (an archive node). Required: without it the continuity tests skip, and a
#                     skip is recorded as NOT RUN, never as a pass.
#   MAINNET_RPC_URL   Mainnet RPC for this repo's Erc8107ForkTest, which forks the latest block.
#                     Defaults to ARCHIVE_RPC_URL.
#   FORGE             forge binary (default: forge on PATH, else ~/.foundry/bin/forge).
#   ERCS_REMOTE       Git remote to fetch from (default: https://github.com/ethereum/ERCs.git).
#
# output: replays/erc-8107/<UTC date>-<sha12>/REPORT.md plus one log per run. The script refuses
# to reuse an existing folder, so a record never mixes logs from two runs.
#
# Secrets: every log line, and the commands in the report, pass through `redact`. It removes each
# RPC URL, with and without a trailing slash, and each part of it that can carry a key: the host,
# the user-info, the path and query, and every path or query segment of 8 or more characters.
# A key that a provider transforms (re-encodes, truncates) before printing is not caught.
# No RPC URL is ever passed on a command line, where any process on the machine could read it
# (ps): forge gets the archive URL through a named endpoint (replay_archive) that the harness's
# foundry.toml reads from ARCHIVE_RPC_URL, and the fork test reads MAINNET_RPC_URL itself. Both
# are environment variables, which only processes of the same user (and root) can read.
#
# Exit status: 0 only if every run passed with nothing skipped; 2 for a usage or setup error.

set -euo pipefail

usage() { sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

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
ERCS_REMOTE=${ERCS_REMOTE:-https://github.com/ethereum/ERCs.git}
[ -x "$FORGE" ] || { echo "forge not found; set FORGE" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq not found" >&2; exit 2; }
if command -v shasum >/dev/null; then sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
elif command -v sha256sum >/dev/null; then sha256() { sha256sum "$1" | cut -d' ' -f1; }
else echo "neither shasum nor sha256sum found" >&2; exit 2; fi
: "${ARCHIVE_RPC_URL:?set ARCHIVE_RPC_URL to a mainnet archive RPC (the continuity tests need state at their pinned block)}"
MAINNET_RPC_URL=${MAINNET_RPC_URL:-$ARCHIVE_RPC_URL}
export ARCHIVE_RPC_URL MAINNET_RPC_URL # read by forge (replay_archive) and by Erc8107ForkTest
for lib in forge-std openzeppelin-contracts; do
  [ -e "$ROOT/contracts/lib/$lib/.git" ] || { echo "contracts/lib/$lib missing: run git submodule update --init --recursive" >&2; exit 2; }
done

# Constructors of TrustRegistry that Erc8107ForkTest deploys correctly: it encodes
# (ens, nameWrapper, RESOLVE_GAS), which a two-argument constructor ignores the tail of.
# Keep in step with contracts/test/Erc8107Fork.t.sol. Any other constructor makes the
# integration run NOT VALID, because the test would pass it arguments it does not expect.
KNOWN_CTORS="address ensRegistry,address nameWrapper_
address ensRegistry,address nameWrapper_,uint256 resolveGas_"

SOURCE_MD=$ROOT/contracts/external/SOURCE.md
VENDOR_DIR=$ROOT/contracts/external/erc8107/contracts
# SOURCE.md must be exactly the original one-line form (one commit for both assets) or exactly
# the per-asset form this script writes. Anything else, including an extra hand-written line, is
# refused before any work, so --vendor never overwrites text it did not write.
source_md_oneline() { echo "Vendored unmodified from ethereum/ERCs@$1 (assets/erc-8001, assets/erc-8107). CC0/MIT as stated in each file."; }
source_md_per_asset() {
  echo "Vendored unmodified from ethereum/ERCs. CC0/MIT as stated in each file."
  echo "- assets/erc-8001: ethereum/ERCs@$1"
  echo "- assets/erc-8107: ethereum/ERCs@$2"
}
source_md_8001() { # print the erc-8001 commit if SOURCE.md is exactly one of the two forms
  local shas a b
  shas=$(grep -o 'ethereum/ERCs@[0-9a-f]\{40\}' "$SOURCE_MD" | cut -d@ -f2 || true)
  a=$(sed -n 1p <<<"$shas"); b=$(sed -n 2p <<<"$shas")
  [ -n "$a" ] || return 1
  if [ -z "$b" ] && [ "$(source_md_oneline "$a")" = "$(cat "$SOURCE_MD")" ]; then echo "$a"
  elif [ -n "$b" ] && [ "$(source_md_per_asset "$a" "$b")" = "$(cat "$SOURCE_MD")" ]; then echo "$a"
  else return 1; fi
}
if [ $VENDOR = 1 ]; then
  SHA_8001=$(source_md_8001) && [ -n "$SHA_8001" ] ||
    { echo "--vendor: unrecognised $SOURCE_MD format; not vendoring" >&2; exit 2; }
fi

# --- Redaction --------------------------------------------------------------------------------
url_parts() { # every part of URL $1 that may carry a secret, one per line
  local u=$1 rest hostport path userinfo="" host
  printf '%s\n' "${u%/}"
  rest=${u#*://}
  hostport=${rest%%[/?]*}
  path=${rest#"$hostport"}
  case $hostport in
    *@*) userinfo=${hostport%@*}; host=${hostport##*@} ;;
    *) host=$hostport ;;
  esac
  printf '%s\n' "$host" "$userinfo"
  path=${path#/}; path=${path%/}
  printf '%s\n' "$path"
  printf '%s\n' "$path" "$userinfo" | tr '/?&=:' '\n\n\n\n\n' | awk 'length >= 8'
}
# Longest first, so a whole URL is replaced before any of its parts. Parts under 4 characters
# (such as "v2") are left alone.
REDACT_TOKENS=$({ url_parts "$ARCHIVE_RPC_URL"; url_parts "$MAINNET_RPC_URL"; } |
  awk 'length >= 4' | sort -u | awk '{ print length "\t" $0 }' | sort -rn | cut -f2-)
redact() { # stdin -> stdout
  REDACT_A=$ARCHIVE_RPC_URL REDACT_M=$MAINNET_RPC_URL REDACT_T=$REDACT_TOKENS awk '
    function sub_all(s, x, r,   i, o) { o = ""; while ((i = index(s, x)) > 0) { o = o substr(s, 1, i-1) r; s = substr(s, i + length(x)) } return o s }
    BEGIN { n = split(ENVIRON["REDACT_T"], t, "\n") }
    { $0 = sub_all($0, ENVIRON["REDACT_A"], "<ARCHIVE_RPC_URL>")
      $0 = sub_all($0, ENVIRON["REDACT_M"], "<MAINNET_RPC_URL>")
      for (j = 1; j <= n; j++) if (t[j] != "") $0 = sub_all($0, t[j], "<REDACTED>")
      print }'
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/erc8107-replay.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# --- 1. Fetch exactly that commit (sparse: the spec and the asset folder) --------------------
if [[ $REF =~ ^[0-9a-f]{7,39}$ ]]; then # git can fetch a full SHA but not an abbreviated one
  FULL=$(gh api "repos/ethereum/ERCs/commits/$REF" --jq .sha 2>/dev/null) ||
    { echo "cannot resolve abbreviated SHA $REF (needs gh); pass the full 40-character SHA" >&2; exit 2; }
  REF=$FULL
fi
echo "fetching ethereum/ERCs@$REF"
ERCS=$WORK/ERCs
git init -q "$ERCS"
git -C "$ERCS" remote add origin "$ERCS_REMOTE"
git -C "$ERCS" sparse-checkout set --no-cone /ERCS/erc-8107.md /assets/erc-8107/ >/dev/null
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
# Each continuity test file pins its own block and skips at any other, so each file runs alone at
# its block. CONT holds "file|block"; block is empty when a file pins no block or several.
CONT=()
NCONT=0
CONT_DESC=""
while IFS= read -r f; do
  blocks=$(grep -o 'PINNED_BLOCK = [0-9_]*' "$ASSET/tests/$f" | tr -d '_' | awk '{print $3}' | sort -u || true)
  [ "$(grep -c . <<<"$blocks" || true)" = 1 ] || blocks=""
  CONT+=("$f|$blocks")
  NCONT=$((NCONT + 1))
  CONT_DESC="$CONT_DESC${CONT_DESC:+, }\`${f#continuity/}\` ${blocks:-(no single PINNED_BLOCK)}"
done < <(cd "$ASSET/tests" && find continuity -name '*.t.sol' 2>/dev/null | LC_ALL=C sort)

OUT=$ROOT/replays/erc-8107/$(date -u +%Y-%m-%d)-$SHORT
[ ! -e "$OUT" ] || { echo "${OUT#$ROOT/} already exists; move or delete it to replay again" >&2; exit 2; }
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

[rpc_endpoints]
replay_archive = "\${ARCHIVE_RPC_URL}"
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

# 2b. Continuity suite: each file on a fork at the block it pins.
for c in ${CONT[@]+"${CONT[@]}"}; do
  f=${c%|*}; b=${c#*|}
  if [ -z "$b" ]; then
    RUNS+=("Continuity: ${f#continuity/}|0|0|0||NOT RUN (file pins no single PINNED_BLOCK)|-|-")
  else
    run "Continuity: ${f#continuity/} at block $b" "$H" "continuity-$(basename "$f" .t.sol)-$b.log" \
      --match-path "tests/$f" --fork-url replay_archive --fork-block-number "$b" -vv
  fi
done
[ $NCONT -gt 0 ] || RUNS+=("Continuity suite|0|0|0||NOT RUN (no continuity test files found)|-|-")

# --- 3. This repo's integration against that commit's TrustRegistry, in a temporary copy -----
CTOR=$(cd "$H" && "$FORGE" inspect TrustRegistry abi --json 2>/dev/null |
  jq -r '[.[] | select(.type == "constructor") | .inputs[] | .type + " " + .name] | join(",")' 2>/dev/null || true)
IT_NAME="PQ account integration (Erc8107ForkTest, latest block)"
if [ -z "$CTOR" ]; then
  RUNS+=("$IT_NAME|0|0|0||NOT RUN (could not read TrustRegistry's constructor)|-|-")
elif ! grep -qxF "$CTOR" <<<"$KNOWN_CTORS"; then
  RUNS+=("$IT_NAME|0|0|0||NOT VALID (constructor ($CTOR) is not one the fork test deploys correctly)|-|-")
else
  IT=$WORK/it
  mkdir -p "$IT"
  (cd "$ROOT/contracts" && tar cf - --exclude ./lib --exclude ./out --exclude ./cache .) | (cd "$IT" && tar xf -)
  ln -s "$ROOT/contracts/lib" "$IT/lib"
  rm -rf "$IT/external/erc8107/contracts"
  cp -R "$ASSET/contracts" "$IT/external/erc8107/contracts"
  run "$IT_NAME" "$IT" integration.log --match-contract Erc8107ForkTest -vv
fi

# --- 4. Verdict, then vendoring only on a clean replay ---------------------------------------
OVERALL=PASS
for r in "${RUNS[@]}"; do [ "$(cut -d'|' -f6 <<<"$r")" = PASS ] || OVERALL="NOT CLEAN"; done

# Compared before vendoring, so the report describes the repo as it was when the replay ran.
SAME_AS_VENDORED=0
[ -f "$VENDOR_DIR/TrustRegistry.sol" ] &&
  [ "$(sha256 "$ASSET/contracts/TrustRegistry.sol")" = "$(sha256 "$VENDOR_DIR/TrustRegistry.sol")" ] && SAME_AS_VENDORED=1

VENDOR_NOTE=""
if [ $VENDOR = 1 ]; then
  if [ "$OVERALL" = PASS ]; then
    rm -rf "$VENDOR_DIR"
    cp -R "$ASSET/contracts" "$VENDOR_DIR"
    source_md_per_asset "$SHA_8001" "$SHA" > "$SOURCE_MD"
    VENDOR_NOTE="Vendored: \`contracts/external/erc8107/contracts\` replaced with this commit's \`assets/erc-8107/contracts\`, and the erc-8107 line of \`contracts/external/SOURCE.md\` set to this commit."
  else
    VENDOR_NOTE="Not vendored: \`--vendor\` was given, but the replay is not clean, so the repo was left unchanged."
  fi
fi

# --- 5. Report -------------------------------------------------------------------------------
OZ=$(git -C "$ROOT/contracts/lib/openzeppelin-contracts" describe --tags --always)
FSTD=$(git -C "$ROOT/contracts/lib/forge-std" describe --tags --always)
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
  echo "| Continuity files and pinned blocks | ${CONT_DESC:-none found} |"
  echo "| TrustRegistry constructor | \`(${CTOR:-unreadable})\` |"
  echo
  echo "| File at that commit | sha256 |"
  echo "|---|---|"
  echo "| \`ERCS/erc-8107.md\` | \`$(sha256 "$SPEC")\` |"
  (cd "$ERCS" && find assets/erc-8107 -type f | LC_ALL=C sort) | while IFS= read -r f; do
    echo "| \`$f\` | \`$(sha256 "$ERCS/$f")\` |"
  done
  echo
  if [ $SAME_AS_VENDORED = 1 ]; then
    echo "\`TrustRegistry.sol\` at this commit is identical to the copy vendored in this repo before this run."
  else
    echo "\`TrustRegistry.sol\` at this commit **differs** from the copy vendored in this repo before this run. The integration ran against this commit's copy in a temporary tree."
  fi
  [ -z "$VENDOR_NOTE" ] || { echo; echo "$VENDOR_NOTE"; }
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
  echo "\`replay_archive\` is the harness's named endpoint for ARCHIVE_RPC_URL. The continuity suite runs at its own pinned block; the integration test forks the latest block, so the two describe different chain states."
  echo
  echo "## Commands"
  echo
  echo '```'
  for r in "${RUNS[@]}"; do IFS='|' read -r n _ _ _ _ _ _ c <<<"$r"; [ "$c" = - ] || echo "forge test $c"; done | redact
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
[ -z "$VENDOR_NOTE" ] || echo "$VENDOR_NOTE"
echo "Overall: $OVERALL  ->  ${OUT#$ROOT/}/REPORT.md"
[ "$OVERALL" = PASS ]
