# Agent spending card

> **Status, 2026-12-30.** Built and tested locally: `contracts/src/AgentCard.sol`, with a second version in Verum
> ([`contracts/verum/agent-card/`](../contracts/verum/agent-card/README.md)). Not audited. The Sepolia demo ran the same day, with a
> worthless token ([record](../results/2026-12-30-sepolia-agent-card-a2ac10a/README.md)).

**Goal.** An agent pays approved services in one stablecoin, inside limits that neither the agent nor a thief who has its key can
change. `PQAuthorityAccount` grants already limit which function a key may call, how often and until when, but not a token payment's
amount or recipient. The card adds those two.

## Design

`AgentCard` is one small contract that holds only the card's budget. Everything in its constructor is immutable: `account` (the owner's
`PQAuthorityAccount`), `token`, `payees` (1 to 16), `maxPerPayment`, `maxPerPeriod`, `period`, `maxTotal` and `expiry`.

| Function | Effect |
|---|---|
| `pay(payee, amount, ref)` | Pays if every rule below holds, and emits `Paid` |
| `freeze()` | Stops payments for good |
| `close()` | Freezes, and returns the balance to `account` |

Only `account` may call them. **No function changes a limit or a payee.** To change one, close the card and deploy another.

`pay` reverts unless all of these hold:
1. the card is not frozen or expired;
2. `payee` is on the list, and `amount` is not zero;
3. `amount` ≤ `maxPerPayment`, and the period and lifetime totals stay within `maxPerPeriod` and `maxTotal`;
4. `(payee, ref)` has not been paid before, so an invoice is paid once.

The card is funded with a plain token transfer. Totals are written before the token is called. Periods are fixed windows from deployment, so up to twice `maxPerPeriod` can be spent
around a boundary.

**Keys.** Each is a separate LMS key. A grant has zero ETH value and one scope item.

| Key | Permission | Kept |
|---|---|---|
| Master | everything, including `close()` and revoking grants | offline |
| Agent | grant for `AgentCard.pay` | with the agent's signer |
| Freeze | grant for `AgentCard.freeze` | on the owner's phone or a monitor |

Each payment is an `execute` signed by the agent key with a short deadline. Anyone may submit it. It uses one leaf, even if `pay` fails, so an
H10 tree allows at most 1,024 attempts. The agent grant's `maxUses` and `validUntil` match the card.

## What it stops

| Attack | Result |
|---|---|
| Agent key stolen, or agent tricked by a prompt | Pays only listed payees, up to the remaining limits, until frozen, revoked or expired |
| Signed payment replayed, or invoice paid twice | Refused: used leaf, or used `ref` |
| Agent key calls `close`, the token or any other target | Refused: out of the grant's scope |
| Freeze key stolen | Payments stop. No funds move |

**What it does not stop:** wasting the allowance on a listed payee, or colluding with one; theft of the master key; the token's issuer freezing
the card. The payer of gas and the token's own admin keys are not post-quantum. **Payments are public.**

## Tests that must pass

- **Unit:** each rule at its limit and one above; the period boundary; a token that returns `false`, and one that re-enters.
- **Invariants (fuzzed):** paid out ≤ `maxTotal`; paid per period ≤ `maxPerPeriod`; tokens go only to listed payees or `account`; nothing is paid after a freeze.
- **Attacks, through the real account and LMS signatures:** every row of the table above.
- **Controls:** remove each `pay` rule in turn; at least one test must fail each time.
- **Sepolia demo:** one good payment, then a stolen key and a rogue agent each try to drain the card, then a freeze.
- **Gas** of a full payment. Measured with an H5/W4 key, without intrinsic and calldata cost: 330,142 at Osaka prices, of which `pay` is about
  82,000. In money: about a cent or less on layer 2 networks, too much for small
  payments on mainnet ([costs](../docs/agent-card-cost.md)).

All pass: the Sepolia demo, 83 tests on Osaka and Amsterdam prices, and 30 of 30 controls
(`scripts/agent_card_controls.py`).

**The freeze does not protect the current period.** A thief can take what is left of the period limit in one transaction, so the limit and the length
of the period set the loss ([study](../docs/agent-card-freeze-race.md)).

## Not in version 1

Raising limits in place, several tokens, swaps, x402 or other payment protocols, and privacy. Later steps: a delay on owner changes, payments
tied to ERC-8001 agreements, then funding cards from a shielded pool.

## Decisions (owner, 2026-12-30)

1. **Limits for the demo:** 5 per payment, 8 per day, 200 in total, 30 days, 3 payees. Until later the same day this was 50 per 7 days, which the
   recorded Sepolia run and the contract tests use. A shorter period cuts what a thief can take ([study](../docs/agent-card-freeze-race.md)).
2. **Fixed limits:** yes. A new card per change is less convenient, but leaves no setter to attack.
3. **Freeze is permanent:** yes, so a stolen freeze key cannot unfreeze, and neither can a mistake.
