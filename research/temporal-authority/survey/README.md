# Survey: what ERC-8001 coordinators check at execution

30 December 2026. Follow-up to the [temporal authority study](../README.md), which left one question open: do coordinators in use refuse a `Ready` intent, and
do their users expect a check at execution?

## Answer

- **Some coordinators refuse a `Ready` intent.** Of the seven read from source that record acceptances, four can refuse for a reason ERC-8001 does not list.
- **At least one deployed coordinator checks acceptance signatures again at execution** (model B). It is on Base Sepolia, its source was not found, and its author is not
  known. If a participant's account stops approving the signature, it refuses the intent.
- **The others judge the signature once**, when the acceptance is recorded (model A). Some check identity, trust or funds again.
- So implementers do differ on the question of the study. The evidence is small: test networks only, few authors, and one contract on the other side.
- **What users expect is not established.** One public comment bears on it, and it does not ask for a check at execution.

## Coordinators read from source

Read from source at the commits below. "Independent" means not written by the author of ERC-8001.

| Coordinator | Author | Acceptance signature checked | Checked at execution beyond status, expiries and payload hash | Model |
|---|---|---|---|---|
| [ERC-8448 order amendments][o] | independent | when recorded | gas left. Checking an ERC-1271 policy again is forbidden by ERC-8448 | A |
| [Contour][c] | independent | when recorded | nothing | A |
| [Stacks port][s] (Clarity) | independent | when recorded | nothing | A |
| [UberProtocol][u] | independent | **at settlement** | the acceptance itself: it is first submitted there | see below |
| [AtomicSwap][a] | ERC author | when recorded | token balances and allowances, through the transfers | A, and funds live |
| [Game development][g] | ERC author | when recorded | the caller must be the proposer or the submitter | A |
| [VoxelVerse][v] | ERC author | when recorded | hash of `executionData`, known coordination type | A |
| Autonomous Acres, V1 and V2 | ERC author | when recorded | V1: the participant still controls its ENS name. V2: the participant still passes the ERC-8107 gate, with a live name | A for the signature, B for identity and trust |

The table has eight rows. UberProtocol uses the types of ERC-8001 but not its lifecycle: there is no recorded acceptance and no `Ready`, so it is not among the seven.
Its acceptance is authorised in the state that executes, which avoids the question. It uses ECDSA only.

The source of Autonomous Acres is not public, so readers cannot check that row. Its two coordinators are deployed on Sepolia, at
`0xf6c8fb37D547778438250D4834f83652E1f2d79B` and `0xEf6912FE0e38ec4B9C6076C7F06ED4535368811A`. Neither has emitted an ERC-8001 event. An
earlier deployment of V1 has 10 executions (below). No refusal for a lost name was looked for on chain.

### An epoch in practice

Autonomous Acres also has a prototype, `GuardedCoordinator`, that is **not deployed** and so not counted above. It records the controller and the registration term of
each name on a participant's trust path, and refuses to execute if a controller changed or the name could have been registered again since. A renewal does not
count as a change. This is model D applied to identity, and the only example of it found. Two points carry over to the study:

- It covers names, not accounts. A key or policy change that leaves the name's controller in place is not seen.
- The epoch is taken from state that already exists, so ERC-8001 did not have to change. After a legitimate change, the proposer can record the names again, which
  answers the liveness cost of model D without a new acceptance. The participant does not sign again.

### Refusals of a `Ready` intent

| Coordinator | Reason | The intent afterwards |
|---|---|---|
| AtomicSwap | a transfer fails, for example because a party withdrew its allowance | stays `Ready` |
| Game development | the caller is neither proposer nor submitter | stays `Ready` |
| VoxelVerse | `executionData` does not match, or the type is unknown | stays `Ready` |
| Autonomous Acres | a participant lost its name, or was denied, after accepting | stays `Ready` |
| ERC-8448 order amendments | too little gas (`InsufficientExecutionGas`) | stays `Ready` |

The last is a refusal of the call, not of the intent: another caller can execute it at once. It is not counted among the four. So the permissive reading of the revert list of
`executeCoordination`, [the open question](../specification-matrix.md) of the study, is already in use. But all four are by the author of the ERC.

With AtomicSwap a party can stop a swap it has accepted by withdrawing its allowance. Nothing in ERC-8001 offers that: only the proposer can cancel before expiry.

## What the specifications say

Two merged ERCs require ERC-8001 (ethereum/ERCs at `4b3bed08`), and they choose differently, each for its own kind of state:

- ERC-8107: a coordinator that relies on the gate at execution SHOULD evaluate it again in the executing transaction.
- ERC-8448: a mutable ERC-1271 policy MUST NOT be checked again. Withdrawal is an explicit operation on the order.

They do not conflict. One is about trust, the other about signatures.

## What users say

Read: both Ethereum Magicians threads, [ERC-8001](https://ethereum-magicians.org/t/24989) and [ERC-8107](https://ethereum-magicians.org/t/27200).

- ERC-8001, post 7: a commenter wants clear ownership, approval, revocation and dispute processes for agents that have passed a coordination. They ask for limits
  on spending, not for authority to be checked at execution.
- ERC-8107: several participants worked on denial and changed names between acceptance and execution. That is about trust, and led to the recommendation above.

Nobody asks there whether an accepted signature should still count after a key or policy changes.

## Deployments

[`scan.py`](scan.py) searched every block since August 2025 for the four events of ERC-8001:

| Chain | Contracts | Proposed | Accepted | Executed |
|---|---|---|---|---|
| Ethereum | 0 | | | |
| Base | 0 | | | |
| Sepolia | 3 | 21 | 19 | 10 |
| Base Sepolia | 19 | 58 | 78 | 19 |

No range failed (9,930 requests). **No coordinator was found on the two main networks searched.** On Base Sepolia, 17 of the 19 contracts were used from one address, sometimes with others: they include the
published VoxelVerse coordinators, and all but one date from December 2025. The other two are from 17 October 2026 and were used by three addresses that appear nowhere else.
The three on Sepolia were used from one address of Autonomous Acres. The one with executions is an earlier deployment of its V1.

### Which of them ask again

Each of the 29 executions was replayed with `eth_call` in the state of the block before it. Then the code of one recorded acceptor at a time was replaced by a
contract that refuses every ERC-1271 signature, and by one that approves every signature. Nothing was sent to a chain.

| Contracts | Executions | Acceptor refuses | Acceptor approves |
|---|---|---|---|
| 6 on Base Sepolia, from December 2025 | 17 | executes | executes |
| `0x1a183a060c5e99c810c82450b330386ac2a4510c`, Autonomous Acres on Sepolia, September 2026 | 10 | executes | executes |
| `0xb3ed4f8f432cbd3d34590c6f38f807f6627f8eac`, October 2026 | 1 | **reverts: "Acceptance signature no longer valid"**, for each of the 3 acceptors | executes |
| `0xcdad440c648bad540470b999d12c927e5b493048`, December 2025 | 1 | no acceptance event for this intent | |

The other October contract, `0xff272fb56aed782bfacd9de3b882d794dcbe25c3`, has the same message in its code but no execution to replay. The message is not in the published
reference, nor in any public code found by search.

This coordinator behaves as the study's test contract for model B, with one difference that matters: it asks about the signature *recorded at acceptance*, not a new one. The study
found that this is the wrong question for an ERC-8580 account, whose signature stops verifying after 64 slots although nothing changed. Such an acceptance would have to be
executed within that window. For an ordinary contract wallet it works as a withdrawal: removing the signing key stops the intent.

## Limits

- Coordinators were found through GitHub code search, web search and the scan. Private or unindexed code is missed.
- The table of coordinators was read from source, not executed, and deployed bytecode was not matched to source. The replay is the only observation of deployed code.
- The scan finds only the exact events of ERC-8001. AtomicSwap and UberProtocol are deployed on Base Sepolia but emit others, so they are missing from it. Other chains were not searched.
- A replaced account is a simulation. No real participant changed its key between acceptance and execution.
- Contour says it is deployed on Robinhood Chain Testnet, and the Stacks port has a deployment script. Neither was confirmed on chain.
- Eight projects, four by one author, and 22 contracts on test networks, are too few for a claim about practice. No implementer was asked.

## What this changes in the study

- **The first milestone is partly met.** The study asked whether implementers disagree on a check at execution. They do: one deployed coordinator makes it, and ERC-8448 forbids it.
- Refusing a `Ready` intent for further reasons already happens, so a clarification of the revert list would describe it. It would be a non-normative note, since ERC-8001 is Final.
- A participant cannot tell from ERC-8001 which kind of coordinator it signs for. Whether that causes harm is not shown: nothing found is in use with real value.
- It does not support a new requirement on when signatures are checked.
- Next, if wanted: ask the independent authors, and whoever deployed the October contracts, why they chose as they did. That needs the owner's approval, since it means contacting them.

[o]: https://github.com/haot3x/agent-order-amendments/blob/55eb71429cc56774fe8e1c49022d0ebdec4a3d96/contracts/ExperimentalOrderAmendments.sol#L272
[c]: https://github.com/chboey/contour/blob/e1cb6660616d2fa583d7c5f48bf2e3a1e9afe452/contracts/src/agents/AgentCoordinationModule.sol#L158
[s]: https://github.com/whoabuddy/agent-coordination/blob/fba5eb6bcc0a1fb56ea83d7e41bbac9cd1924314/contracts/erc-8001.clar#L472
[u]: https://github.com/Lem0nTree/UberProtocol/blob/293c1bd91cd028f4e75c719b48bd9316b8afbb67/smartcontracts/contracts/base/AgentTaskManager.sol#L163
[a]: https://github.com/KBryan/erc8001atomicswap/blob/35942c6437348e4675d1f8b1ac45418fe73e4418/src/contracts/ERC8001.sol#L260
[g]: https://github.com/KBryan/erc8001-game-development/blob/a57def3364cb9f8c1221571e43c20ffe8d75ad3d/src/AgentCoordination.sol#L411
[v]: https://github.com/KBryan/erc8001-voxelverse/blob/145038da9fc4e75224b8fbc4182d6cab2a8a5f47/src/AgentCoordination.sol#L193
