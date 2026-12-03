#!/usr/bin/env bash
# Negative tests for scripts/erc8107-replay.sh. No network, and the real repo is never changed:
# the replay runs from a throwaway copy of this repo, fetches from a local fixture ERCs repo, and
# uses a fake `forge test` that prints RPC secrets in several forms. `forge inspect` is the real
# one, so the constructor check reads real ABIs.
#
# usage: scripts/tests/erc8107-replay.test.sh      (exit 0 only if every check passes)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
REAL_FORGE=${FORGE:-$(command -v forge || echo "$HOME/.foundry/bin/forge")}
T=$(mktemp -d "${TMPDIR:-/tmp}/erc8107-replay-test.XXXXXX")
trap '[ -n "${KEEP:-}" ] || rm -rf "$T"' EXIT
FAILS=0
check() { if eval "$2"; then echo "ok   - $1"; else echo "FAIL - $1"; FAILS=$((FAILS + 1)); fi; }
git_q() { git -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }

# --- Throwaway copy of the repo (contracts/lib is linked, not copied) -------------------------
R=$T/repo
mkdir -p "$R/scripts" "$R/contracts"
cp "$REPO/scripts/erc8107-replay.sh" "$R/scripts/"
(cd "$REPO/contracts" && tar cf - --exclude ./lib --exclude ./out --exclude ./cache .) | (cd "$R/contracts" && tar xf -)
ln -s "$REPO/contracts/lib" "$R/contracts/lib"
git_q -C "$R" init -q && git_q -C "$R" add -A && git_q -C "$R" commit -q -m fixture
VD=$R/contracts/external/erc8107/contracts
SRC=$R/contracts/external/SOURCE.md
# The tests' own hashing: shasum if present, else sha256sum (same output format).
if command -v shasum >/dev/null; then SUM=(shasum -a 256)
elif command -v sha256sum >/dev/null; then SUM=(sha256sum)
else echo "neither shasum nor sha256sum found" >&2; exit 2; fi
tree_sum() { (cd "$1" && find . -type f | LC_ALL=C sort | xargs "${SUM[@]}") | "${SUM[@]}" | cut -d' ' -f1; }

# --- Fixture ERCs repo: five commits ---------------------------------------------------------
F=$T/ERCs
mkdir -p "$F/ERCS" "$F/assets/erc-8107/contracts" "$F/assets/erc-8107/tests/continuity"
printf -- '---\neip: 8107\nstatus: Last Call\nlast-call-deadline: 2026-12-31\n---\n\n## Abstract\n' > "$F/ERCS/erc-8107.md"
cp "$REPO/contracts/external/erc8107/contracts/"*.sol "$F/assets/erc-8107/contracts/"
printf 'pragma solidity ^0.8.20;\ncontract RefPlaceholder {}\n' > "$F/assets/erc-8107/tests/TrustRegistry.t.sol"
printf 'pragma solidity ^0.8.20;\ncontract ContPlaceholder { uint256 constant PINNED_BLOCK = 1_000; }\n' > "$F/assets/erc-8107/tests/continuity/A.fork.t.sol"
git_q -C "$F" init -q -b main && git_q -C "$F" add -A && git_q -C "$F" commit -q -m same
SHA_SAME=$(git -C "$F" rev-parse HEAD)
echo "// differs from the vendored copy" >> "$F/assets/erc-8107/contracts/TrustRegistry.sol"
git_q -C "$F" commit -q -am differs
SHA_DIFF=$(git -C "$F" rev-parse HEAD)
printf 'pragma solidity ^0.8.20;\ncontract ContB { uint256 constant PINNED_BLOCK = 2_000; }\n' > "$F/assets/erc-8107/tests/continuity/B.fork.t.sol"
git_q -C "$F" add -A && git_q -C "$F" commit -q -m two-pins
SHA_PINS=$(git -C "$F" rev-parse HEAD)
printf 'pragma solidity ^0.8.20;\ncontract ContC {}\n' > "$F/assets/erc-8107/tests/continuity/C.fork.t.sol"
printf 'pragma solidity ^0.8.20;\ncontract ContD { uint256 constant PINNED_BLOCK = 1; uint256 constant X = 0; }\n// PINNED_BLOCK = 2\n' > "$F/assets/erc-8107/tests/continuity/D.fork.t.sol"
git_q -C "$F" add -A && git_q -C "$F" commit -q -m unpinned
SHA_UNPIN=$(git -C "$F" rev-parse HEAD)
sed -i.bak 's/constructor(address ensRegistry, address nameWrapper_)/constructor(address ensRegistry, address nameWrapper_, address extra_)/' \
  "$F/assets/erc-8107/contracts/TrustRegistry.sol" && rm "$F/assets/erc-8107/contracts/TrustRegistry.sol.bak"
grep -q 'address extra_' "$F/assets/erc-8107/contracts/TrustRegistry.sol" || { echo "fixture: constructor edit did not apply" >&2; exit 2; }
git_q -C "$F" commit -q -am unknown-ctor
SHA_CTOR=$(git -C "$F" rev-parse HEAD)

# --- Fake forge: `test` prints secrets, then a summary chosen by FAKE_MODE --------------------
FAKE=$T/forge
cat > "$FAKE" <<'EOF'
#!/usr/bin/env bash
# Record the raw, unredacted command line, and the config a fork run was given.
printf '%s\n' "$*" >> "$FAKE_LOG/argv.log"
case " $* " in *" --fork-url "*) cp foundry.toml "$FAKE_LOG/fork-foundry.toml" ;; esac
case "$1" in
  --version) echo "forge Version: fake"; exit 0 ;;
  inspect) exec "$REAL_FORGE" "$@" ;;
esac
echo "error sending request for url ($ARCHIVE_RPC_URL)"
echo "without slash: ${ARCHIVE_RPC_URL%/}"
echo "host only: https://rpc.example.test/"
echo "key alone: SECRETKEY0123456789"
echo "key in query: https://rpc.example.test/v2/SECRETKEY0123456789?foo=bar"
echo "user-info: user:p4ssw0rd-secret"
echo "mainnet: $MAINNET_RPC_URL and MAINKEY987654321"
echo "args: $*"
if [ "${FAKE_MODE:-pass}" = fail ]; then
  echo "Ran 1 test suite in 1s (1s CPU time): 0 tests passed, 1 failed, 0 skipped (1 total tests)"
else
  echo "Ran 1 test suite in 1s (1s CPU time): 2 tests passed, 0 failed, 0 skipped (2 total tests)"
fi
EOF
chmod +x "$FAKE"

export REAL_FORGE FORGE=$FAKE ERCS_REMOTE=file://$F FAKE_LOG=$T
export ARCHIVE_RPC_URL='https://user:p4ssw0rd-secret@rpc.example.test/v2/SECRETKEY0123456789/'
export MAINNET_RPC_URL='https://other.example.test/v3/MAINKEY987654321'
SECRETS='SECRETKEY|p4ssw0rd|rpc\.example\.test|MAINKEY|other\.example\.test'
replay() { local rc=0; "$R/scripts/erc8107-replay.sh" "$@" > "$T/out.txt" 2>&1 || rc=$?; echo $rc; }
out_dir() { echo "$R/replays/erc-8107/$(date -u +%Y-%m-%d)-${1:0:12}"; }

VD0=$(tree_sum "$VD"); SRC0=$("${SUM[@]}" < "$SRC")

# 1. Clean run: no secret anywhere in the record or on stdout; constructor recorded.
rc=$(replay "$SHA_SAME")
O=$(out_dir "$SHA_SAME")
check "clean run exits 0" '[ "$rc" = 0 ]'
check "no secret in report, logs or stdout (fix 1)" '[ -f "$O/REPORT.md" ] && ! grep -rqE "$SECRETS" "$O" "$T/out.txt"'
check "redaction markers present in logs" 'grep -q "<ARCHIVE_RPC_URL>" "$O/reference.log" && grep -q "<REDACTED>" "$O/reference.log"'
check "no secret on any forge command line (fix 4)" '[ -s "$T/argv.log" ] && ! grep -qE "$SECRETS" "$T/argv.log"'
check "continuity run uses the named endpoint (fix 4)" 'grep -q -- "--fork-url replay_archive --fork-block-number 1000" "$T/argv.log"'
check "harness config refers to the variable, not the URL (fix 4)" 'grep -qF "replay_archive = \"\${ARCHIVE_RPC_URL}\"" "$T/fork-foundry.toml" && ! grep -qE "$SECRETS" "$T/fork-foundry.toml"'
check "constructor recorded (fix 3)" 'grep -qF "(address ensRegistry,address nameWrapper_)" "$O/REPORT.md"'
check "repo unchanged without --vendor" '[ "$(tree_sum "$VD")" = "$VD0" ] && [ "$("${SUM[@]}" < "$SRC")" = "$SRC0" ]'

# 2. Same commit, same day: refuses, and leaves the existing record alone (fix 5).
R0=$("${SUM[@]}" < "$O/REPORT.md")
rc=$(replay "$SHA_SAME")
check "existing record folder: exits 2 (fix 5)" '[ "$rc" = 2 ] && grep -q "already exists" "$T/out.txt"'
check "existing record untouched (fix 5)" '[ "$("${SUM[@]}" < "$O/REPORT.md")" = "$R0" ]'

# 3. --vendor on a failing replay: repo unchanged (fix 2).
touch "$VD/Stale.sol"; git_q -C "$R" add -A; git_q -C "$R" commit -q -m stale
VD1=$(tree_sum "$VD")
rc=$(FAKE_MODE=fail replay --vendor "$SHA_DIFF")
check "failing --vendor exits 1" '[ "$rc" = 1 ]'
check "failing --vendor leaves vendored contracts unchanged (fix 2)" '[ "$(tree_sum "$VD")" = "$VD1" ]'
check "failing --vendor leaves SOURCE.md unchanged (fix 2)" '[ "$("${SUM[@]}" < "$SRC")" = "$SRC0" ]'
check "report says not vendored" 'grep -q "Not vendored" "$(out_dir "$SHA_DIFF")/REPORT.md"'

# 4. --vendor on a clean replay: folder replaced (stale file gone), only the erc-8107 line moves (fix 2).
rm -rf "$(out_dir "$SHA_DIFF")"
rc=$(replay --vendor "$SHA_DIFF")
check "clean --vendor exits 0" '[ "$rc" = 0 ]'
check "vendored folder equals the commit's contracts" '[ "$(tree_sum "$VD")" = "$(cd "$T" && git -C "$F" archive "$SHA_DIFF" assets/erc-8107/contracts | tar xf - -C "$T" && tree_sum "$T/assets/erc-8107/contracts")" ]'
check "stale vendored file removed" '[ ! -e "$VD/Stale.sol" ]'
check "SOURCE.md keeps the erc-8001 commit" 'grep -qx -- "- assets/erc-8001: ethereum/ERCs@d4ede02a59da8fcfda7017d8705c54a869729896" "$SRC"'
check "SOURCE.md erc-8107 line is the replayed commit" 'grep -qx -- "- assets/erc-8107: ethereum/ERCs@$SHA_DIFF" "$SRC"'
check "SOURCE.md references no untracked replay file" '! grep -q replays "$SRC"'
check "report compares against the copy from before vendoring" 'grep -q "differs" "$(out_dir "$SHA_DIFF")/REPORT.md"'

# 5. --vendor again from the per-asset SOURCE.md form is accepted (round trip).
rm -rf "$(out_dir "$SHA_SAME")"
rc=$(replay --vendor "$SHA_SAME")
check "second --vendor from per-asset SOURCE.md exits 0" '[ "$rc" = 0 ] && grep -qx -- "- assets/erc-8107: ethereum/ERCs@$SHA_SAME" "$SRC"'

# 6a. Two files pinning different blocks: each runs alone at its own block, and the replay is clean (finding 6).
: > "$T/argv.log"
rc=$(replay "$SHA_PINS")
check "two pinned blocks: clean run exits 0 (finding 6)" '[ "$rc" = 0 ]'
check "A runs alone at 1000 (finding 6)" 'grep -q -- "--match-path tests/continuity/A.fork.t.sol --fork-url replay_archive --fork-block-number 1000" "$T/argv.log"'
check "B runs alone at 2000 (finding 6)" 'grep -q -- "--match-path tests/continuity/B.fork.t.sol --fork-url replay_archive --fork-block-number 2000" "$T/argv.log"'
check "no file runs at another file's block (finding 6)" '! grep -qE "A\.fork\.t\.sol .*2000|B\.fork\.t\.sol .*1000|continuity/\*" "$T/argv.log"'
check "report lists each file with its block (finding 6)" 'grep -qF "\`A.fork.t.sol\` 1000, \`B.fork.t.sol\` 2000" "$(out_dir "$SHA_PINS")/REPORT.md"'

# 6b. A file pinning no block, and one pinning two: both NOT RUN, never run at a guessed block (finding 6).
: > "$T/argv.log"
rc=$(replay "$SHA_UNPIN")
O6=$(out_dir "$SHA_UNPIN")/REPORT.md
check "unpinned files: exits 1 (finding 6)" '[ "$rc" = 1 ]'
check "file with no pin reported NOT RUN (finding 6)" 'grep -q "^| Continuity: C.fork.t.sol |.*NOT RUN (file pins no single PINNED_BLOCK)" "$O6"'
check "file with two pins reported NOT RUN (finding 6)" 'grep -q "^| Continuity: D.fork.t.sol |.*NOT RUN (file pins no single PINNED_BLOCK)" "$O6"'
check "C and D never run (finding 6)" '! grep -qE "continuity/(C|D)\.fork\.t\.sol" "$T/argv.log"'
check "A and B still run (finding 6)" 'grep -q "A.fork.t.sol --fork-url replay_archive --fork-block-number 1000" "$T/argv.log" && grep -q "B.fork.t.sol --fork-url replay_archive --fork-block-number 2000" "$T/argv.log"'

# 7. Unknown constructor: integration NOT VALID, overall not clean, even though forge "passes" (fix 3).
rc=$(replay "$SHA_CTOR")
check "unknown constructor exits 1 (fix 3)" '[ "$rc" = 1 ]'
check "unknown constructor reported NOT VALID (fix 3)" 'grep -q "NOT VALID (constructor (address ensRegistry,address nameWrapper_,address extra_)" "$(out_dir "$SHA_CTOR")/REPORT.md"'

# 8. Unrecognised SOURCE.md: --vendor refuses before doing anything.
echo "hand-edited" >> "$SRC"
rc=$(replay --vendor "$SHA_CTOR")
check "unrecognised SOURCE.md: --vendor exits 2 before fetching" '[ "$rc" = 2 ] && ! grep -q fetching "$T/out.txt"'

# 9. Hashing tool: shasum (macOS) or sha256sum (coreutils), whichever exists; neither is an error.
# Each run gets a PATH of links to every tool on the real PATH except the excluded ones.
bin_without() { # label, then the tools to leave out
  local dir=$T/bin-$1 skip=" ${*:2} " d f; mkdir -p "$dir"
  local IFS=:; for d in $PATH; do
    for f in "$d"/*; do
      case "$skip" in *" ${f##*/} "*) continue ;; esac
      [ -x "$f" ] && [ ! -e "$dir/${f##*/}" ] && ln -s "$f" "$dir/${f##*/}"
    done
  done
  echo "$dir"
}
SPEC_SUM=$(git -C "$F" show "$SHA_SAME:ERCS/erc-8107.md" | "${SUM[@]}" | cut -d' ' -f1)
for tool in shasum sha256sum; do
  other=$([ $tool = shasum ] && echo sha256sum || echo shasum)
  if ! command -v $tool >/dev/null; then echo "skip - only $tool: $tool is not on this system's PATH"; continue; fi
  B=$(bin_without "$other" "$other")
  check "only $tool: $other is off the test PATH" '! PATH=$B command -v $other >/dev/null && PATH=$B command -v $tool >/dev/null'
  rm -rf "$(out_dir "$SHA_SAME")"
  rc=$(PATH=$B replay "$SHA_SAME")
  check "only $tool: clean run exits 0" '[ "$rc" = 0 ]'
  check "only $tool: report has the right spec hash" 'grep -qF "| \`ERCS/erc-8107.md\` | \`$SPEC_SUM\` |" "$(out_dir "$SHA_SAME")/REPORT.md"'
done
B=$(bin_without none shasum sha256sum)
check "no hashing tool: both are off the test PATH" '! PATH=$B command -v shasum >/dev/null && ! PATH=$B command -v sha256sum >/dev/null'
rm -rf "$(out_dir "$SHA_SAME")"
rc=$(PATH=$B replay "$SHA_SAME")
check "no hashing tool: exits 2 before fetching" '[ "$rc" = 2 ] && grep -q "neither shasum nor sha256sum" "$T/out.txt" && ! grep -q fetching "$T/out.txt"'

echo
[ $FAILS = 0 ] && echo "all checks passed" || { echo "$FAILS check(s) failed"; exit 1; }
