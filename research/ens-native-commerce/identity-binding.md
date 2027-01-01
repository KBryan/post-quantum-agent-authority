# Identity binding

## What is real and what is simulated

ENS's own compiled contracts (`ENSRegistry`, `BaseRegistrarImplementation`, `PublicResolver`, `ReverseRegistrar` of `@ensdomains/ens-contracts` 1.6.2) run on a local chain. Simulated: the root, and a
controller that registers `3ei.eth` and `provider.eth` without a price. No name was registered on a public network. The NameWrapper is not deployed, so wrapped names are not tested.

| Name | Controller | Address record |
|---|---|---|
| `3ei.eth`, `provider.eth` | the test's admin | |
| `treasury.3ei.eth` | the owner | the owner |
| `purchasing.3ei.eth` | the owner | the desk, which is the party to ERC-8001 |
| `research.3ei.eth` | the owner | the agent's account |
| `validator.3ei.eth` | the validator | the validator |
| `audit.3ei.eth` | the owner | the owner. Created, and used by nothing yet |
| `inference-a.provider.eth`, `inference-b.provider.eth` | each provider | each provider |

## Service records

One text record, `pqaa.agent-service`, holds JSON: name, category, models, pricing, payment asset, chain id, endpoint, terms version and order contract
([fixtures/commerce.json](fixtures/commerce.json)). The key is this experiment's own, not an ENS standard. The endpoints are under `.example` and do not exist.

The agent compares the name, category, asset, chain and order contract with what it needs. **The record is a claim by the name's controller.** It shows nothing about quality, and it may change
after it was read. What binds the parties is the hash of the terms in the order.

## The chain of binding

name → resolver → address → party to the intent. ERC-8107 resolves the name itself when it is asked (`validateParticipantAddress`), so the agent cannot pass another address.

## Limits

1. **A new registration keeps old trust.** When a name expires and somebody else registers it, the endorsement is still there. ERC-8107 says so itself. The demo shows it: onchain the
   stranger is trusted. `identity.py` compares the logs and says `ended`.
2. That check is offchain. The desk does not know its answer, so an agent that skips it, or whose key is stolen, is not stopped. `active` also needs a node that tells the truth and serves
   old state; missing evidence gives `unknown`, and then the agent does not buy.
3. **The parent of an unwrapped subname can give it to somebody else** at any time. `identity.py` reports `moved` if the controller is not the one at the time of the endorsement. That does not show a move
   there and back again.
4. ERC-8107 as published reads ENSv1's registry. Names that exist only in ENSv2 are not visible to it, and nothing here was tested with ENSv2.
