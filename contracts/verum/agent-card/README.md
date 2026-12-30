# The agent spending card in Verum

`AgentCard.verum` is a second implementation of [`specs/agent-spending-card.md`](../../../specs/agent-spending-card.md), in
[Verum](https://github.com/KBryan/verified-solidity). `generated/` is what `reach-sol` 0.1.19 made from it: Solidity, ABI and proof
report. Do not edit it. The first implementation is [`src/AgentCard.sol`](../../src/AgentCard.sol). Research prototype, not audited.

```sh
cd contracts/verum/agent-card
reach-sol --verum-only --no-smt-cache -o generated AgentCard.verum     # prove and generate again
reach-sol --reproduce generated/AgentCard.main.verify.json             # check the committed report
cd ../.. && forge test --match-path 'test/agent-card/*'                # both versions, one test suite
python3 ../scripts/agent_card_controls.py                              # remove each rule in turn
```

CI runs the tests on the committed Solidity. It does not run the Verum compiler.

## What is proved, and what is only tested

The verifier proves 221 claims, among them: the total and the period's count stay within their limits; a payment is within its limit,
goes to a listed payee, comes before the expiry and any freeze, and its invoice was not paid before; no arithmetic overflows.

It proves these about the program's own variables. If the count of a period's spending is updated wrongly, the proof still passes. A
control does exactly that, and only the tests notice. Of 14 changes that each remove a rule, the verifier refuses 9. The tests catch the other 5:
who may call each of the three functions, that wrong count, and a `close` that does not freeze.

## Differences from `AgentCard.sol`

| | Solidity | Verum |
|---|---|---|
| Function names | `pay`, `freeze`, `close` | `Card_pay`, `Card_freeze`, `Card_close` |
| Payees | 1 to 16 | exactly 16 (repeat one to fill the list) |
| Zero address as payee or account | refused | not checked |
| Token calls | only to pay or close | also `transferFrom(account, card, 0)` in every call, `Card_freeze` too |
| Code size | 3,152 bytes | 9,061 bytes |
| `pay` alone, Osaka / Amsterdam | 81,758 / 193,378 gas | 156,803 / 289,923 gas |
| `execute` with an H5/W4 key and `pay` | 330,142 / 456,562 gas | 409,500 / 557,420 gas |

Gas is measured in Foundry for a later payment to the same payee, without the transaction's intrinsic and calldata cost.

**The token calls matter.** A token that refuses transfers of 0 locks the Verum card's money, and a token that is paused or blocks the
account also blocks its freeze. `test_verum_token_that_refuses_zero_locks_the_card` records the first.

**Deploy the Solidity version.** It is smaller and cheaper, and its freeze does not depend on the token. The Verum project itself says not to hold
real assets with its output yet. The Verum version is here as a check: a fuzz test sends both the same random calls and fails if they disagree.
