#!/usr/bin/env bash
# Live check of a deployed PQAuthorityAccount (scripts/sepolia/README.md): the LMS master key
# authorises one execute through `pqaa`, the leaf is consumed on chain, and a replay of the
# same request reverts. Prints one JSON record on stdout; progress goes to stderr.
#
#   ETH_RPC_URL     RPC endpoint (read by cast)
#   PQAA_ACCOUNT    the deployed account
#   PQAA_KEY_DIR    the key's primary directory (its witnesses come from key.json)
#   PQAA_SENDER     the foundry keystore account that pays for the transaction (--account)
#   PQAA_BIN        the pqaa binary (default: rust/target/release/pqaa)
#   PQAA_REHEARSAL  true: also allow a local anvil chain (31337)
#
# The execute calls the sender's own address with no value and no data: it moves nothing, and
# exercises the whole authority path (LMS verification, nonce = leaf, single use).
set -euo pipefail

: "${ETH_RPC_URL:?}" "${PQAA_ACCOUNT:?}" "${PQAA_KEY_DIR:?}" "${PQAA_SENDER:?}"
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${PQAA_BIN:-$root/rust/target/release/pqaa}
send_auth=(--account "$PQAA_SENDER")
[[ -n "${PQAA_SENDER_PASSWORD_FILE:-}" ]] && send_auth+=(--password-file "$PQAA_SENDER_PASSWORD_FILE")
[[ "${PQAA_SENDER_UNLOCKED:-false}" == true ]] && send_auth=(--unlocked --from "$PQAA_SENDER")

chain=$(cast chain-id)
if [[ "$chain" != 11155111 ]] && ! [[ "${PQAA_REHEARSAL:-false}" == true && "$chain" == 31337 ]]; then
  echo "smoke.sh: chain $chain is not Sepolia" >&2; exit 1
fi

key_id=$("$bin" pubkey --dir "$PQAA_KEY_DIR" | jq -r .keyId)
public_key=$("$bin" pubkey --dir "$PQAA_KEY_DIR" | jq -r .publicKey)
on_chain_key=$(cast call "$PQAA_ACCOUNT" "masterKeyId()(bytes32)")
[[ "$on_chain_key" == "$key_id" ]] || { echo "smoke.sh: account key $on_chain_key is not $key_id" >&2; exit 1; }

if [[ "${PQAA_SENDER_UNLOCKED:-false}" == true ]]; then target=$PQAA_SENDER
else target=$(cast wallet address "${send_auth[@]}"); fi

leaf=$("$bin" reserve --dir "$PQAA_KEY_DIR" | jq -r .leaf)
echo "reserved leaf $leaf" >&2
[[ $(cast call "$PQAA_ACCOUNT" "isNonceUsed(bytes32,uint256)(bool)" "$key_id" "$leaf") == false ]] \
  || { echo "smoke.sh: leaf $leaf is already used on chain" >&2; exit 1; }

deadline=$(( $(cast block latest --field timestamp) + 3600 ))
call_gas=100000
digest=$("$bin" digest execute --chain-id "$chain" --account "$PQAA_ACCOUNT" --grant-id 0 \
  --nonce "$leaf" --target "$target" --value 0 --data 0x --call-gas "$call_gas" \
  --deadline "$deadline" | jq -r .digest)
signature=$("$bin" sign --dir "$PQAA_KEY_DIR" --leaf "$leaf" --digest "$digest" | jq -r .signature)

sig_fn="execute((uint256,uint256,address,uint256,bytes,uint256,uint64),(bytes,bytes,bytes32[][]))"
req="(0,$leaf,$target,0,0x,$call_gas,$deadline)"
auth="($public_key,$signature,[])"

echo "sending execute" >&2
receipt=$(cast send "$PQAA_ACCOUNT" "$sig_fn" "$req" "$auth" "${send_auth[@]}" --json)
status=$(jq -r .status <<<"$receipt")
[[ "$status" == 0x1 ]] || { echo "smoke.sh: execute failed: $receipt" >&2; exit 1; }

used=$(cast call "$PQAA_ACCOUNT" "isNonceUsed(bytes32,uint256)(bool)" "$key_id" "$leaf")
[[ "$used" == true ]] || { echo "smoke.sh: leaf $leaf not marked used" >&2; exit 1; }

# The same request again must revert (single use). A call, not a transaction: it costs nothing.
if cast call "$PQAA_ACCOUNT" "$sig_fn" "$req" "$auth" --from "$target" >/dev/null 2>&1; then
  echo "smoke.sh: a replay of leaf $leaf did not revert" >&2; exit 1
fi

jq -n --arg chain "$chain" --arg account "$PQAA_ACCOUNT" --arg keyId "$key_id" \
  --arg leaf "$leaf" --arg digest "$digest" --arg tx "$(jq -r .transactionHash <<<"$receipt")" \
  --arg block "$(jq -r .blockNumber <<<"$receipt")" --arg gasUsed "$(jq -r .gasUsed <<<"$receipt")" \
  --arg sigBytes "$(( (${#signature} - 2) / 2 ))" \
  '{chainId: $chain, account: $account, masterKeyId: $keyId, leaf: ($leaf | tonumber),
    digest: $digest, executeTx: $tx, block: $block, gasUsed: $gasUsed,
    signatureBytes: ($sigBytes | tonumber), leafUsedOnChain: true, replayReverted: true}'
