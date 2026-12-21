#!/bin/bash
# A private chain that finalises: Nethermind #17101 (EIP-8141) behind one Nimbus beacon node with 64 validators.
#
#   devnet/finality/run.sh up DIR     # DIR/preload.json from `frame/lean_signer_e2e.py prepare`; RPC on 127.0.0.1:8547
#   devnet/finality/run.sh down DIR
#
# Minimal preset, Gloas from genesis, 6 s slots: blocks become final about two to three epochs (96 to 144 s) after
# they are made. Nethermind turns on EIP-8141 from the Geth-genesis key eip8141PrototypeTime (on top of Amsterdam),
# which the generator does not write, so the EL genesis is made first, the key added, and the CL genesis made from it.
# Heze stays off: Nimbus's Heze and this Nethermind's Bogota are different forks. Test keys only.
set -euo pipefail

GEN=ethpandaops/ethereum-genesis-generator:6.2.15
EL=pqaa-nethermind:pr17101-cd4c64c
CL=ethpandaops/nimbus-eth2:8141-treehash-minimal
NET=pqaa-finality
N=64

cmd=${1:?up or down}
DIR=$(cd "${2:?run directory}" && pwd)

if [ "$cmd" = down ]; then
    docker rm -f pqaa-fin-el pqaa-fin-cl >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    exit 0
fi
[ "$cmd" = up ] || { echo "up or down" >&2; exit 2; }
[ -f "$DIR/preload.json" ] || { echo "$DIR/preload.json is missing" >&2; exit 2; }
[ ! -e "$DIR/gen" ] || { echo "$DIR/gen exists: use a fresh directory" >&2; exit 2; }
mkdir -p "$DIR/gen" "$DIR/el" "$DIR/cl"

env=(-e PRESET_BASE=minimal -e CHAIN_ID=99 -e NUMBER_OF_VALIDATORS=$N -e GLOAS_FORK_EPOCH=0
     -e GENESIS_TIMESTAMP="$(date +%s)" -e GENESIS_DELAY=30
     -e ADDITIONAL_PRELOADED_CONTRACTS="$(cat "$DIR/preload.json")")
docker run --rm "${env[@]}" -v "$DIR/gen:/data" "$GEN" el >"$DIR/gen.log" 2>&1
g="$DIR/gen/metadata/genesis.json"
jq '.config.eip8141PrototypeTime = .config.amsterdamTime' "$g" >"$g.new" && mv "$g.new" "$g"
docker run --rm "${env[@]}" -v "$DIR/gen:/data" "$GEN" all >>"$DIR/gen.log" 2>&1
: >"$DIR/gen/metadata/bootstrap_nodes.txt"   # one node, no peers to find

mnemonic=$(docker run --rm --entrypoint sh "$GEN" -c '. /defaults/defaults.env; echo "$EL_AND_CL_MNEMONIC"')
docker run --rm -v "$DIR/gen:/data" --entrypoint eth2-val-tools "$GEN" keystores --insecure --prysm-pass x \
    --out-loc /data/keys --source-mnemonic "$mnemonic" --source-min 0 --source-max $N >>"$DIR/gen.log" 2>&1

docker network create "$NET" >/dev/null
docker run -d --name pqaa-fin-el --network "$NET" -p 127.0.0.1:8547:8545 -v "$DIR/gen:/gen" -v "$DIR/el:/data" "$EL" \
    --datadir /data --Init.ChainSpecPath /gen/metadata/genesis.json --JsonRpc.Enabled true --JsonRpc.Host 0.0.0.0 \
    --JsonRpc.EnabledModules Eth,Net,Web3,TxPool --JsonRpc.EngineHost 0.0.0.0 --JsonRpc.EnginePort 8551 \
    --JsonRpc.JwtSecretFile /gen/jwt/jwtsecret --Network.MaxActivePeers 0 --Sync.FastSync false --Sync.SnapSync false \
    --Merge.Enabled true >/dev/null
docker run -d --name pqaa-fin-cl --network "$NET" -v "$DIR/gen:/gen" -v "$DIR/cl:/data" "$CL" \
    --network=/gen/metadata --data-dir=/data --el=http://pqaa-fin-el:8551 --jwt-secret=/gen/jwt/jwtsecret \
    --validators-dir=/gen/keys/nimbus-keys --secrets-dir=/gen/keys/secrets --non-interactive --insecure-netkey-password \
    --doppelganger-detection=off --subscribe-all-subnets --enr-auto-update=false --nat=extip:127.0.0.1 \
    --suggested-fee-recipient=0x0000000000000000000000000000000000000001 --rest --rest-address=0.0.0.0 >/dev/null
jq -r '"genesis time \(.timestamp | tonumber), chain id \(.config.chainId)"' "$g"
