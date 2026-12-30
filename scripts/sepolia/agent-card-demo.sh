#!/usr/bin/env bash
# Deploys a test token and an agent card on Sepolia, then runs a demo (agent-card-demo.md).
#   scripts/sepolia/agent-card-demo.sh [keystore account] [demo|guard]
#   scripts/sepolia/agent-card-demo.sh <keystore account> live <agent's user>     a card that stays open, for daily use
#   scripts/sepolia/agent-card-demo.sh <keystore account> close <folder of the live card>
# The account (default pqaa-sepolia-2) only pays for gas. `demo` attacks the card; `guard` adds the approver and the watcher.
# Uses leaves of the master key in PQAA_KEY_DIR (default ~/pqaa-sepolia/key): 4 for a demo, 3 for `live` and 1 for `close`.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd)
sender=${1:-pqaa-sepolia-2} kind=${2:-demo}
export ETH_RPC_URL=${ETH_RPC_URL:-${SEPOLIA_RPC_URL:-https://ethereum-sepolia-rpc.publicnode.com}}
export PQAA_ACCOUNT=${PQAA_ACCOUNT:-0xD84Ed9ffE4116808706075fd7b781471EB2176A9}
export PQAA_KEY_DIR=${PQAA_KEY_DIR:-$HOME/pqaa-sepolia/key} PQAA_SENDER=$sender
out=${PQAA_OUT:-$HOME/pqaa-sepolia}/card-$kind-$(date +%Y%m%d-%H%M%S)
fail() { echo "agent-card-demo.sh: $*" >&2; exit 1; }

case $kind in
  demo|guard) ;;
  live) agent=${3:?the user that the agent runs as} ;;
  close) live=$(cd "${3:?the folder of the live card}" && pwd); [[ -f $live/agent-card-live.json ]] || fail "no live card in $live" ;;
  *) fail "the second argument is demo, guard, live or close" ;;
esac
[[ $(cast chain-id) == 11155111 ]] || fail "not Sepolia"
[[ -x $root/rust/target/release/pqaa ]] || fail "build the signer first: (cd rust && cargo build --release --locked)"

password=$(mktemp); trap 'rm -f "$password"' EXIT
read -rsp "Password of the keystore account $sender: " p; echo >&2
printf %s "$p" > "$password"; unset p
address=$(cast wallet address --account "$sender" --password-file "$password" 2>/dev/null) || fail "wrong password for $sender; nothing was sent"
echo "gas wallet $address, $(cast balance -e "$address") ETH"
export PQAA_SENDER_PASSWORD_FILE=$password

if [[ $kind == close ]]; then
  export PQAA_TOKEN PQAA_CARD PQAA_DEMO_DIR=$live/keys
  PQAA_TOKEN=$(jq -r .token "$live/agent-card-live.json") PQAA_CARD=$(jq -r .card "$live/agent-card-live.json")
  python3 "$root/scripts/sepolia/agent_card_live.py" close > "$live/agent-card-close.json"
  echo "Record: $live/agent-card-close.json"; exit
fi

if [[ $kind == live ]]; then # the agent makes its own key, so that no other user ever has it
  as() { if [[ $agent == "$(id -un)" ]]; then "$@"; else sudo -H -u "$agent" "$@"; fi; }
  [[ $agent != "$(id -un)" || ${PQAA_SAME_USER:-} == true ]] || fail "the agent must run as another user than you"
  id -u "$agent" >/dev/null 2>&1 || fail "there is no user $agent: see docs/agent-card-service.md"
  [[ $agent == "$(id -un)" || " $(id -Gn "$agent") " != *" admin "* ]] || fail "$agent is an administrator"
  echo "Setting up the agent as $agent; sudo may ask for your login password." >&2
  export PQAA_AGENT_DIR
  home=${PQAA_AGENT_HOME:-$(cd / && as sh -c 'cd && pwd')} || fail "$agent has no home folder: sudo createhomedir -c -u $agent"
  PQAA_AGENT_DIR=$home/$(basename "$out")
  kit=$(mktemp -d); trap 'rm -rf "$password" "$kit"' EXIT
  mkdir "$kit/bin"; cp -L "$(command -v cast)" "$root/rust/target/release/pqaa" "$kit/bin/"; cp "$root/scripts/card_pay.py" "$kit/"
  # Through a pipe: the agent's user cannot read the owner's files.
  tar -c -C "$kit" bin card_pay.py | (cd / && as sh -c 'umask 077; mkdir "$1" && tar -x -C "$1"' sh "$PQAA_AGENT_DIR")
  PQAA_AGENT=$(cd / && as python3 "$PQAA_AGENT_DIR/card_pay.py" init --dir "$PQAA_AGENT_DIR"); export PQAA_AGENT
fi

cd "$root/contracts"
forge script script/DeployAgentCard.s.sol:DeployAgentCard --rpc-url "$ETH_RPC_URL" --account "$sender" --password-file "$password" \
  --sender "$address" --broadcast --skip-simulation --slow --start-fresh
run=broadcast/DeployAgentCard.s.sol/11155111/run-latest.json
[[ $(jq -r '[.receipts[].status] | join(" ")' "$run") == "0x1 0x1" ]] || fail "the deployment failed: $run"
export PQAA_TOKEN PQAA_CARD PQAA_DEMO_DIR=$out/keys
PQAA_TOKEN=$(jq -r '.transactions[] | select(.contractName == "DemoToken") | .contractAddress' "$run")
PQAA_CARD=$(jq -r '.transactions[] | select(.contractName == "AgentCard") | .contractAddress' "$run")
for _ in $(seq 30); do [[ $(cast code "$PQAA_CARD") != 0x ]] && break; sleep 2; done
sleep 12 # one more block, so that the endpoint's other nodes have the card too

mkdir -p "$out"; cp "$run" "$out/deploy-run-latest.json"
cd "$root"; python3 "scripts/sepolia/agent_card_$kind.py" > "$out/agent-card-$kind.json"
echo "Record: $out/agent-card-$kind.json"

if [[ $kind == live ]]; then
  (cd / && as sh -c 'umask 077; cat > "$1/pay.json"' sh "$PQAA_AGENT_DIR") < "$out/pay.json"
  shop=$(jq -r .shop "$out/agent-card-live.json")
  cat <<END

The card is open and holds 200 worthless tokens. Nothing watches it yet. Next, from $root:

  python3 scripts/card_service.py install --dir $out/owner
  python3 scripts/card_service.py check-agent --dir $out/owner --user $agent

For mails, put email.json into $out/owner and run install again (docs/agent-card-notify.md).
When check-agent says "is kept out, and can ask", let the agent pay 1 (approved by the rules), then 3 (waits for you):

  cd / && sudo -H -u $agent python3 $PQAA_AGENT_DIR/card_pay.py pay --dir $PQAA_AGENT_DIR --payee $shop --amount 1000000 --ref inv-1

END
fi
