#!/usr/bin/env bash
# Deploys a test token and an agent card on Sepolia, then runs a demo (agent-card-demo.md).
#   scripts/sepolia/agent-card-demo.sh [keystore account] [demo|guard]
# The account (default pqaa-sepolia-2) only pays for gas. `demo` attacks the card; `guard` adds the approver and the watcher.
# Uses 4 leaves of the master key in PQAA_KEY_DIR (default ~/pqaa-sepolia/key).
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd)
sender=${1:-pqaa-sepolia-2} kind=${2:-demo}
export ETH_RPC_URL=${ETH_RPC_URL:-${SEPOLIA_RPC_URL:-https://ethereum-sepolia-rpc.publicnode.com}}
export PQAA_ACCOUNT=${PQAA_ACCOUNT:-0xD84Ed9ffE4116808706075fd7b781471EB2176A9}
export PQAA_KEY_DIR=${PQAA_KEY_DIR:-$HOME/pqaa-sepolia/key} PQAA_SENDER=$sender
out=${PQAA_OUT:-$HOME/pqaa-sepolia}/card-$kind-$(date +%Y%m%d-%H%M%S)
fail() { echo "agent-card-demo.sh: $*" >&2; exit 1; }

[[ $kind == demo || $kind == guard ]] || fail "the second argument is demo or guard"
[[ $(cast chain-id) == 11155111 ]] || fail "not Sepolia"
[[ -x $root/rust/target/release/pqaa ]] || fail "build the signer first: (cd rust && cargo build --release --locked)"

password=$(mktemp); trap 'rm -f "$password"' EXIT
read -rsp "Password of the keystore account $sender: " p; echo >&2
printf %s "$p" > "$password"; unset p
address=$(cast wallet address --account "$sender" --password-file "$password" 2>/dev/null) || fail "wrong password for $sender; nothing was sent"
echo "gas wallet $address, $(cast balance -e "$address") ETH"
export PQAA_SENDER_PASSWORD_FILE=$password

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
