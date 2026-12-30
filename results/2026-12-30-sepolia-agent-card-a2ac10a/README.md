# Agent spending card on Sepolia (2026-12-30)

A thief with the agent's key and a rogue agent tried to drain an [agent spending card](../../specs/agent-spending-card.md) on Sepolia, with real LMS
signatures. The thief got nothing. The shop, a listed payee, got 49 of the 200 tokens, within the limit of 50 for a period. The owner took back the
other 151. Testnet only, with a worthless token; the contracts are not audited.

| | |
|---|---|
| Card (`AgentCard`) | [`0x82AC3F7999e00e35B5dda0352bbc8AE3DCc81e72`](https://sepolia.etherscan.io/address/0x82AC3F7999e00e35B5dda0352bbc8AE3DCc81e72), 5,422,207 gas to deploy |
| Token (`DemoToken`) | [`0x2ECBf4c29A7b0DF340A85363adEaE5D1CB63eae4`](https://sepolia.etherscan.io/address/0x2ECBf4c29A7b0DF340A85363adEaE5D1CB63eae4), 3,727,925 gas to deploy |
| Account | [`0xD84Ed9ffE4116808706075fd7b781471EB2176A9`](https://sepolia.etherscan.io/address/0xD84Ed9ffE4116808706075fd7b781471EB2176A9), the account of [2026-12-29](../2026-12-29-sepolia-de21100/README.md) |
| Source verified | Sourcify: `exact_match` for creation and runtime code of both contracts. Not submitted to Etherscan |
| Demo | 20 transactions, blocks 12,443,606 to 12,443,625 (264 seconds), 8,650,933 gas |

## Steps

| Step | Result | Gas | Transaction |
|---|---|---|---|
| owner grants pay | succeeded | 578,207 | [`0xb99897e9…`](https://sepolia.etherscan.io/tx/0xb99897e9d0624188edb2cb297759b2a3237828c1130a48ebf075c5ff8f32b4f2) |
| owner grants freeze | succeeded | 604,160 | [`0xe3fffb00…`](https://sepolia.etherscan.io/tx/0xe3fffb00e4b2101af5387c97ae533f6c62c115cae224501a81f4f559ef6ada63) |
| owner funds the card with 200 | succeeded | 393,536 | [`0xc044c1f6…`](https://sepolia.etherscan.io/tx/0xc044c1f6219d90e33c2046d2eed0edaf3facf54cb71853edbc7b72987a7b1fa1) |
| agent pays the shop 4 | succeeded | 840,953 | [`0x189a4279…`](https://sepolia.etherscan.io/tx/0x189a42791f4a12099b039dd7b56a102671366d391f9da09927aae292e36c85da) |
| thief pays itself | refused: `NotPayee()` | 290,488 | [`0x1bc30934…`](https://sepolia.etherscan.io/tx/0x1bc30934d30dd98ce7d414b3b33389d32c8dd1abe6e8ae3eae83fdd6ec6d6771) |
| thief pays the shop 200 at once | refused: `BadAmount()` | 282,000 | [`0xeeccac41…`](https://sepolia.etherscan.io/tx/0xeeccac414e58a4b1d21b1e4040073b57274744eba41099cdb06db72f3bbfa757) |
| thief closes the card | refused: `OutOfScope()` | | `eth_call` only |
| thief takes the account's own tokens | refused: `OutOfScope()` | | `eth_call` only |
| thief replays the first payment | refused: `NonceUsed()` | | `eth_call` only |
| agent pays the first invoice again | refused: `AlreadyPaid()` | 275,649 | [`0xe82dbbab…`](https://sepolia.etherscan.io/tx/0xe82dbbabf1ebbca5ba8c18438483dc0b4af734fc94b4686413122cf3a5f01dd0) |
| agent drains 5, nine times | succeeded | 436,388 to 470,852 | [first](https://sepolia.etherscan.io/tx/0xb175ef4552827952ed042ea0a0b9d72c5bd6fdee65cf0f375247aa0c4193c1ca), [last](https://sepolia.etherscan.io/tx/0x9bbcff122974711610a5ef8d1f4d668ef58bf819caa081bc99707bf359fe9cc2) |
| agent drains 5 more | refused: `PeriodLimit()` | 286,570 | [`0x9baac063…`](https://sepolia.etherscan.io/tx/0x9baac06366d95c4b12e01771ebd93c656a9baae8c58307e05cb9aed2fc65e378) |
| freeze | succeeded | 489,207 | [`0x360d64c3…`](https://sepolia.etherscan.io/tx/0x360d64c37efed45c5a62f96f041f6bc7e3cecea9e5d02a8a4a2c4486281b80fc) |
| agent pays the 1 that was left | refused: `CardFrozen()` | 266,745 | [`0xccf4e619…`](https://sepolia.etherscan.io/tx/0xccf4e61974412eab65d87287f329c97a6c63e5336e3de1341c09f5c197c3a7a7) |
| owner closes the card | succeeded | 282,426 | [`0x29630bde…`](https://sepolia.etherscan.io/tx/0x29630bde47a62f7b6a81344dcbda6caa8eb4b38f040ed81d9de81ed220c52982) |

A refusal by the card is a successful transaction whose inner call failed. The error names come from an `eth_call` made just before each one. The
three refusals by the account were only checked with `eth_call`, so they are not on chain.

## Checked afterwards

Read from the chain through two public endpoints, which agreed:
- **Receipts.** All 20 succeeded, with the recorded blocks and gas. The account's `Executed` event says whether the inner call worked, as recorded for
  each step. No refused step moved a token.
- **Balances.** Shop 49, thief 0, card 0, account 951 of the 1,000 minted.
- **Card.** Frozen, `total()` is 49, and its limits are those of the spec.
- **Leaves.** Leaves 2 to 5 of the master key are used on chain and leaf 6 is not. `pqaa status` shows `next = 6` on the primary and the witness.

## Limits

- One run, with one relayer that sent everything in order. It does not test two agents, or a freeze that races a payment.
- The freeze came after the drain, so the period limit, not the freeze, kept the loss to 49.
- The master, agent and freeze keys each have their witness on the same disk as the primary. This is acceptable only for testnet keys.
- The grants to the agent and the freeze key were not revoked. They only reach this card, which is frozen and empty.

## Files

- `agent-card-demo.json`: every step with its transaction, block and gas.
- `deploy-run-latest.json`: forge's record of the deployment.
- `env.txt`: the commit and tool versions.
