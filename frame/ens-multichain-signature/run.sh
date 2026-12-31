#!/usr/bin/env bash
# One ENS signature on five chains, through eth_call on the deployed contracts. Sends no transaction.
# Usage: ./run.sh    Needs Foundry (forge, cast) and network access. Replace an RPC with e.g. RPC_BASE=https://...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

registrar=0x0000000000D8e504002cC26E3Ec46D81971C1664 # ENS L2ReverseRegistrar, same address on all five chains
sig='setNameForAddrWithSignature(address,uint256,string,uint256[],bytes)'
chains="8453 10 42161 59144 534352"
# anvil's public test keys
eoa=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
eoa_key=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
key=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
wrong_key=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
account=0x00000000000000000000000000000000c0ffee01
caller=0x00000000000000000000000000000000c0ffee02
name=test.eth
expiry=$(($(date +%s) + 2400)) # ENS allows at most one hour

rpc() {
  case $1 in
    8453) echo "${RPC_BASE:-https://mainnet.base.org}" ;;
    10) echo "${RPC_OPTIMISM:-https://mainnet.optimism.io}" ;;
    42161) echo "${RPC_ARBITRUM:-https://arb1.arbitrum.io/rpc}" ;;
    59144) echo "${RPC_LINEA:-https://rpc.linea.build}" ;;
    534352) echo "${RPC_SCROLL:-https://rpc.scroll.io}" ;;
  esac
}
word() { cast to-uint256 "$1"; }
sign() { cast wallet sign --no-hash --private-key "$1" "$2"; }

mkdir "$tmp/src"; cp "$here/StandIn.sol" "$tmp/src/"
printf '[profile.default]\nsrc = "src"\n' > "$tmp/foundry.toml"
(cd "$tmp" && forge build -q)
as_written=$(cd "$tmp" && forge inspect AsWritten deployedBytecode)
with_chain_id=$(cd "$tmp" && forge inspect WithChainId deployedBytecode)

# The hash that ENS computes. It covers the coin types of all five chains (ENSIP-11: 0x80000000 | chain ID).
coins=""; coin_words=""
for id in $chains; do
  c=$((0x80000000 | id)); coins="$coins${coins:+,}$c"; coin_words="$coin_words $(word $c)"
done
ens_hash() {
  local inner
  inner=$(cast keccak "$(cast concat-hex $registrar "$(cast sig "$sig")" "$1" "$(word $expiry)" "$(cast from-utf8 $name)" $coin_words)")
  cast keccak "$(cast concat-hex 0x19457468657265756d205369676e6564204d6573736167653a0a3332 "$inner")"
}
hash=$(ens_hash $account)
msg=$(cast keccak "$(cast concat-hex 0x1900 $account "$hash")")
msg_for_chain() { cast keccak "$(cast concat-hex 0x1900 $account "$(word "$1")" "$hash")"; }

eoa_sig=$(sign $eoa_key "$(ens_hash $eoa)")
one_sig=$(sign $key "$msg")
wrong_sig=$(sign $wrong_key "$msg")
base_sig=$(sign $key "$(msg_for_chain 8453)")

# check <chain> <label> <ok|rejected> <address> <signature> <code of the address>
# "rejected" means exactly ENS's InvalidSignature(). Anything else that fails is an error, never a rejection.
check() {
  local out got try
  for try in 1 2 3; do
    if out=$(cast call $registrar "$sig" "$4" $expiry $name "[$coins]" "$5" --from $caller \
      --rpc-url "$(rpc "$1")" --override-code "$4:$6" 2>&1); then got=ok; break
    elif [[ $out == *8baa579f* ]]; then got=rejected; break
    else got="error: $(echo "$out" | tr '\n' ' ' | cut -c1-160)"; sleep 2; fi
  done
  local mark=PASS; [ "$got" = "$3" ] || mark=FAIL
  printf '%s  chain %-6s  %-46s  %s\n' $mark "$1" "$2" "$got"
}
chain() {
  local id=$1 real other=rejected
  real=$(cast chain-id --rpc-url "$(rpc "$id")") || real=none
  [ "$real" = "$id" ] || { echo "FAIL  chain $id: the RPC answers for chain $real"; return; }
  [ "$id" != 8453 ] || other=ok
  check "$id" "plain EOA, one signature" ok $eoa "$eoa_sig" 0x
  check "$id" "message of #13025, the same signature" ok $account "$one_sig" "$as_written"
  check "$id" "message of #13025, wrong key" rejected $account "$wrong_sig" "$as_written"
  check "$id" "with chain ID, signature made for Base" $other $account "$base_sig" "$with_chain_id"
  check "$id" "with chain ID, signature made for this chain" ok $account "$(sign $key "$(msg_for_chain "$id")")" "$with_chain_id"
}

# The message format, against the test case in the EIP (account 0x11..11, hash 0x22..22)
vector=$(cast keccak 0x1900$(printf '11%.0s' {1..20})$(printf '22%.0s' {1..32}))
if [ "$vector" = 0x111d85cde0e6bdb77002ef12f7d26b6b47d2ecda7e567b0b4fac35496f5a865a ]; then
  echo "PASS  message format matches the EIP's test case" > "$tmp/vector.log"
else
  echo "FAIL  message format gives $vector" > "$tmp/vector.log"
fi

for id in $chains; do chain "$id" > "$tmp/$id.log" 2>&1 & done
wait
for id in vector $chains; do cat "$tmp/$id.log"; done | tee "$tmp/all.log"
passed=$(grep -c '^PASS' "$tmp/all.log" || true)
echo "$passed of 26 checks as expected"
[ "$passed" = 26 ] && ! grep -qv '^PASS' "$tmp/all.log"
