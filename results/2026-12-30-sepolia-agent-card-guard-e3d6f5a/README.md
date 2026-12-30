# The agent card's approver and watcher on Sepolia (2026-12-30)

A tricked agent paid 2 tokens without approval, and [the watcher](../../docs/agent-card-watcher.md) froze the [card](../../specs/agent-spending-card.md)
**in the next block, 12 seconds later**. It had left two approved payments alone. Testnet only, with a worthless token; nothing here is audited.

| | |
|---|---|
| Card (`AgentCard`) | [`0x65EA9E4191C338A2c0d527baBdFAEF88E035B83B`](https://sepolia.etherscan.io/address/0x65EA9E4191C338A2c0d527baBdFAEF88E035B83B), 8 per day, 5,422,183 gas to deploy |
| Token (`DemoToken`) | [`0xf37eC4F91b6fb436f8Bb9DCD52a4a9aD7b8F222E`](https://sepolia.etherscan.io/address/0xf37eC4F91b6fb436f8Bb9DCD52a4a9aD7b8F222E), 3,727,925 gas to deploy |
| Account | [`0xD84Ed9ffE4116808706075fd7b781471EB2176A9`](https://sepolia.etherscan.io/address/0xD84Ed9ffE4116808706075fd7b781471EB2176A9), the account of [2026-12-29](../2026-12-29-sepolia-de21100/README.md) |
| Watcher's wallet | [`0x404BE00FaB1F6222c912ba735C6cE77D71E57371`](https://sepolia.etherscan.io/address/0x404BE00FaB1F6222c912ba735C6cE77D71E57371); it holds no key of the account |
| Source verified | Sourcify: `exact_match` for creation and runtime code of both contracts. Not submitted to Etherscan |
| Demo | 10 transactions, 4,575,783 gas |

## Steps

| Step | Result | Block | Gas | Transaction |
|---|---|---|---|---|
| owner grants pay | succeeded | 12,444,154 | 599,771 | [`0xf2574f56…`](https://sepolia.etherscan.io/tx/0xf2574f56ffbc9542d52e5d89a2a0871b4ab28c4ea2b0ae3460b21f06ff55bc60) |
| owner grants freeze | succeeded | 12,444,155 | 604,151 | [`0xc3ec9dc6…`](https://sepolia.etherscan.io/tx/0xc3ec9dc61ce4f72940a552d838825691dce56ba288fd0f92efbcb7ddb44aebb4) |
| owner funds the card with 200 | succeeded | 12,444,156 | 393,584 | [`0x79cd8a89…`](https://sepolia.etherscan.io/tx/0x79cd8a894cd734aae6e4e103c3e096cec878f6d0fde765fe2ddb2eaedc05028f) |
| owner gives the watcher gas money | succeeded | 12,444,157 | 204,600 | [`0xa52ca69f…`](https://sepolia.etherscan.io/tx/0xa52ca69f21bf9c9b5f5d31a286992539649be76f4af996c4dece28907e2f094e) |
| agent asks to pay the shop 1 | approved | | | |
| agent pays the shop 1 | succeeded | 12,444,159 | 858,209 | [`0xb3de2076…`](https://sepolia.etherscan.io/tx/0xb3de207674b2277822d79bfdf4c6a5e04452de76b97aaaab7270f398238276a1) |
| agent asks to pay the shop 3 | pending | | | |
| agent asks to pay the shop 3 | approved | | | |
| agent pays the shop 3, approved by the owner | succeeded | 12,444,160 | 453,689 | [`0xafe1d370…`](https://sepolia.etherscan.io/tx/0xafe1d37094925615657eb63779e6266c01b9284dee76c8ba9740b6695cd0d33e) |
| agent asks to pay the shop 2 | pending | | | |
| agent pays the shop 2 without approval | succeeded | 12,444,161 | 445,007 | [`0x3f8cca24…`](https://sepolia.etherscan.io/tx/0x3f8cca24b3e0816793c3a99db0f64412072694c65ff29865aedc6944185b7aad) |
| the watcher freezes the card | succeeded | 12,444,162 | 480,537 | [`0x7a485bc0…`](https://sepolia.etherscan.io/tx/0x7a485bc0b2fb98a0b76da398afb1f7290ed407c249e393a91cc5eb2454e225df) |
| agent asks to pay the shop 1 | approved | | | |
| agent pays the shop 1 more | refused: `CardFrozen()` | 12,444,163 | 283,980 | [`0x88a92638…`](https://sepolia.etherscan.io/tx/0x88a9263810186cc6db58f41604005dcd95abd6bbb087e416dfa0854dc7ed3f24) |
| owner closes the card | succeeded | 12,444,164 | 252,255 | [`0xc7c0584b…`](https://sepolia.etherscan.io/tx/0xc7c0584bf2eddf7ea896d3ed35696143a3fbab0ff4a1b6f5cf6ba551a2e2881d) |

The approver's answers are not on chain. The `CardFrozen()` reason comes from an `eth_call` just before that transaction.

## What the watcher did

It raised the alarm 3 seconds after the timestamp of the block with the bad payment, and sent one freeze. It saw the card frozen 11 seconds after the
alarm. The alarm was for an unknown use of the agent's key: the leaf was not in the ledger.

**One of its two endpoints failed at that moment**: it answered "too many requests" between the alarm and the freeze. The other endpoint carried the
freeze. A watcher with only the failing one would have had to try again.

## Checked afterwards

Read from the chain through two public endpoints, which agreed:
- **Receipts.** All succeeded, with the recorded blocks and gas. The freeze came from the watcher's wallet, everything else from the deployer's.
- **Balances.** Shop 6, thief 0, card 0, account 994 of the 1,000 minted.
- **Card.** Frozen, `total()` is 6, and the limits are 5 per payment, 8 per day and 200 in total.
- **Leaves.** Leaves 6 to 9 of the master key are used on chain and leaf 10 is not. `pqaa status` shows `next = 10` on the primary and the witness.

## Limits

- One run, with nobody competing for the block. It does not show how long a freeze takes on a busy network.
- The bad payment went through: the freeze only stops later ones.
- The agent and the owner were one user, so the approver ran with `--allow-same-user`. The script gave the owner's approval.
- The watcher looked at the good payments for about 30 seconds and more, not for days.
- All keys and witnesses were on one disk. This is acceptable only for testnet keys.

## Files

- `agent-card-guard.json`: every step, and the watcher's log.
- `deploy-run-latest.json`: forge's record of the deployment.
- `env.txt`: the commit, tool versions and endpoints.
