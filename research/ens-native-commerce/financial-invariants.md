# Financial invariants

`available = total − reserved − settled`, in whole token units. A *period* is a fixed window of 30 days from the mandate's start. A reservation counts in every period until it ends. Settled money
counts in the period in which it was settled.

## Levels of assurance

| Level | Meaning here |
|---|---|
| VERIFIER_PROVED | `verumc` proved it for the Verum program, for all inputs |
| RUNTIME_ENFORCED | the contract reverts otherwise. The program's `assert` only repeats the check, so the proof adds nothing |
| MODEL_CHECKED | TLC found no violation within small bounds. Not a proof |
| INTEGRATION_TESTED | tests of the real contracts together, some of them random |
| ASSUMED, UNSUPPORTED | as they say |

FORMALLY_PROVED_MODEL is used for nothing: no model was proved.

## The eight properties

| | Property | Level | How |
|---|---|---|---|
| P1 | reserved + settled ≤ budget | **VERIFIER_PROVED**, MODEL_CHECKED, INTEGRATION_TESTED | loop invariant, and asserts in `open` and `amend` |
| P2 | each transfer ≤ 150, an order ≤ 300 | **VERIFIER_PROVED** for the amounts that the policy lets through, INTEGRATION_TESTED for the transfers | asserts from the checks |
| P3 | new price = old price + supplement | **VERIFIER_PROVED** in the policy, MODEL_CHECKED, INTEGRATION_TESTED against the order contract | assert |
| P4 | each applied amendment is exactly one revision | RUNTIME_ENFORCED, MODEL_CHECKED, INTEGRATION_TESTED | the order contract counts; the policy refuses another number |
| P5 | a failed amendment changes nothing | RUNTIME_ENFORCED, MODEL_CHECKED, INTEGRATION_TESTED | the order contract reverts the attempt; the policy frees the supplement |
| P6 | both parties accept | RUNTIME_ENFORCED by the coordinators, MODEL_CHECKED, INTEGRATION_TESTED | not a property of the policy, which sees no signatures |
| P7 | an order is settled once | RUNTIME_ENFORCED, MODEL_CHECKED, INTEGRATION_TESTED | its stage, in both contracts |
| P8 | nothing new without an active mandate, an approved merchant and the service | RUNTIME_ENFORCED, INTEGRATION_TESTED | checks in `open` and `amend` |

Also **VERIFIER_PROVED**: what the open orders hold adds up to `reserved`, so each reservation is counted once; the policy holds no money; no arithmetic overflows.

For P4, P5, P7 and P8 the source also has an `assert`. It repeats the check just before it, so the compiler settles it
without the solver and the proof report lists nothing under these names. They are therefore not claimed as proved. They are not empty either: for P4 and P8 a control removes the check, and the verifier then
refuses the program at that `assert`.

## The proof

`verumc` 0.1.22 with z3 4.12.5: 6,165 theorems, none failed, none vacuous, no assumptions
([report](../../contracts/verum/agent-commerce/generated/CommercePolicy.main.verify.json)). Most are one claim on many paths, so the number says little about strength.

**What the proof does not cover:** the Solidity that `verumc` writes and `solc` compiles; the desk; the token; that the desk reports the truth to the policy; and whether the right order is changed. For these:

- `PolicyDifferential.t.sol` sends the same random calls to the generated contract and to one written by hand, and compares every answer and record.
- `CommerceInvariant.t.sol` runs random sequences through all contracts. After each step the mandate, the order contract and the token must agree.
- `controls.py` removes one rule at a time. All 20 removals are noticed: 5 by the verifier, 3 only by native tests, 12 by Solidity tests. The 3 are programs that the verifier accepts, such as one
  where the desk, and not the owner, approves merchants.

## Reconciliation at the end of the story

| Record | Says |
|---|---|
| mandate | total 500, reserved 0, settled 220, available 280 |
| order contract | settled, revision 1, price 220, escrow 0 |
| token | provider 220, desk 780 of 1,000, order contract 0 |
