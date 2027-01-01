# Architecture

```
 owner (treasury.3ei.eth) ──approves merchants, unfreezes──► CommercePolicy (Verum): limits, reservations, settled. No money, no calls
        │ freeze, revoke, withdraw                                 ▲ asks before, reports after
        ▼                                                          │
 agent (a key with a grant) ──five functions──► CommerceDesk (Solidity): holds the money, is the buyer, ERC-1271 for its own calls only
                                                  │            │                  │
                                  "is it trusted?"│            │ first agreement  │ order, escrow, amendments
                                                  ▼            ▼                  ▼
                                       ERC-8107 registry   ERC-8001 coordinator   ERC-8448 coordinator and order contract
                                                  │            ▲                  ▲
                                                  ▼            └──── provider ────┘
                                                 ENS
```

| Question | Answered by | Not by |
|---|---|---|
| Who is this? | ENS | |
| Who vouches for it? | ERC-8107, from the owner's name through its validator | the mandate |
| May the agent sign? | a `PQAuthorityAccount` grant: five functions of one desk | |
| May it buy this, for this much? | the Verum policy | trust, consent |
| Did both agree to exactly this? | ERC-8001 | the mandate |
| What is the order now? | the ERC-8448 order contract | the coordination's status |

## Why a desk

The buyer has to hold tokens, allow the order contract to collect them, and be a party to ERC-8001. Neither existing contract can be that:

- **AgentCard** pays listed payees with `transfer`. It has no allowance and no ERC-1271. So ERC-8448, which collects the supplement with `transferFrom`, cannot use it. It can fund the desk
  as one of its payees, and then both mandates count (`test_agent_card_cannot_be_the_buyer_but_can_fund_the_desk`). It was not changed.
- **PQAuthorityAccount** grants limit the target and the function, not the amount inside a call. An agent with a grant for `approve` or for accepting intents would have no spending limit.

The desk builds every intent itself and says yes, by ERC-1271, to one digest during the call that builds it. The agent never signs an intent, so a stolen agent key can only do what
the desk's functions do within the mandate.

## Calls

1. `proposeOrder` (agent): asks for trust, proposes and accepts the ERC-8001 intent. Nothing is reserved, because the provider has agreed to nothing.
2. The provider accepts.
3. `openOrder` (agent): executes the intent, asks for trust again, reserves, and creates the order, which collects the price into escrow. One transaction. The intent's hash is the order's id.
4. `agreeOrder` (provider) at the order contract. ERC-8448's reference needs this before an order can be amended.
5. `proposeAmendment` (agent): asks for trust, reserves the supplement, allows its collection, proposes and accepts.
6. The provider accepts. Then **anyone** executes: the order contract collects the supplement and moves to the next revision, or nothing changes and the attempt is used up.
7. `reconcile` (anyone): the desk reads the order contract. Applied: the reservation is now escrow. Ended otherwise: the supplement is free again. Until then the supplement stays reserved, so the
   budget errs on the safe side.
8. The provider submits its work; `settle` (agent or owner) pays from escrow. `refund` takes the money back after a cancelled offer or a missed deadline.

ERC-8448's coordinator MUST reject other coordination types, so the first agreement needs an ERC-8001 coordinator of its own.

## Freeze and revoke

ERC-8448 does not ask for signatures, trust or authority again when it applies an amendment that both accepted. What it does need is the allowance. So the owner's `freeze` sets the allowance
to zero: an accepted amendment with a supplement then fails as a whole. An amendment without a supplement still applies, since nothing is collected.

| | Active | Frozen | Revoked | Expired |
|---|---|---|---|---|
| New orders, new amendments | yes | no | no | no |
| Collect an agreed supplement | yes | no | no | no: no intent outlives the mandate |
| Accept a delivery and pay from escrow | agent, owner | owner | owner | agent, owner |
| Refund, withdraw an amendment | agent, owner | agent, owner | agent, owner | agent, owner |
| Back to active | | the owner, at the policy; then anyone calls `syncAllowance` | never | never |

Money in escrow belongs to the order. Freezing does not take it back.
