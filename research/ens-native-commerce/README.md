# ENS-native autonomous agent commerce

**Status: research prototype.** Not audited, local chain only, synthetic names, tokens and deliveries. It proposes no standard and changes none.

Two agents find each other by ENS names, check trust, agree an order for AI inference, amend it, and settle it inside a mandate that the owner set. **No agent identity
registry is used, ERC-8004 included.** The parts: ENS (names), [ERC-8107](https://eips.ethereum.org/EIPS/eip-8107) (trust between names), [ERC-8001](https://eips.ethereum.org/EIPS/eip-8001)
(consent of both), [ERC-8448](https://eips.ethereum.org/EIPS/eip-8448) (amendments), this repository's `PQAuthorityAccount` (post-quantum authority) and a mandate written and proved in Verum.

```sh
git submodule update --init contracts/lib/forge-std contracts/lib/openzeppelin-contracts
./run.sh demo      # a few seconds: needs Foundry, python3 and node 24
./run.sh all       # everything; `./run.sh` lists the parts and what each needs
```

## The story

| | What happens | Total | Reserved | Settled | Available |
|---|---|---|---|---|---|
| A | `purchasing.3ei.eth` finds two providers. A is endorsed by the owner's validator. B is cheaper and nobody endorsed it, so the desk refuses it | 500 | 0 | 0 | 500 |
| B | both accept: 10 million tokens, 30 days, for 100 | 500 | 100 | 0 | 400 |
| C | both accept an amendment: 25 million tokens for 220. The order contract collects 120 more | 500 | 220 | 0 | 280 |
| D | an amendment to 320 is over the order's limit, and is refused | 500 | 220 | 0 | 280 |
| E | A delivers (synthetic), the agent accepts, and the escrow pays 220 once | 500 | 0 | 220 | 280 |

The same story runs with plain accounts and with post-quantum ones, where the owner, the agent and the provider sign with LMS keys.

## Documents

| File | Content |
|---|---|
| [architecture.md](architecture.md) | who does what, the order of calls, and why there is a desk |
| [requirements.md](requirements.md) | each requirement, its state and its evidence |
| [standards-matrix.md](standards-matrix.md) | what each standard requires, what we added, what does not fit |
| [identity-binding.md](identity-binding.md), [trust-policy.md](trust-policy.md) | ENS, ERC-8107, and their limits |
| [financial-invariants.md](financial-invariants.md) | the eight financial properties and the assurance of each |
| [tla/](tla/README.md) | the model of the life cycle |
| [economics.md](economics.md) | gas and illustrative fees |
| [limitations.md](limitations.md) | what this does not show |
| [results/tables.md](results/tables.md), `results/result.json` | measured results |
| [pr-description.md](pr-description.md) | draft text for a pull request |

Code: [`CommercePolicy.verum`](../../contracts/verum/agent-commerce/README.md), [`CommerceDesk.sol`](../../contracts/extensions/agent-commerce/CommerceDesk.sol),
[tests](../../contracts/test/agent-commerce), `demo.py` (the chain run), `identity.py` (offchain checks), `controls.py` (does a check notice when a rule is missing?).
