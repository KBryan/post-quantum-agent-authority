# Agent coordination: ERC-8001, ERC-8107, ERC-8547

A small secondary study in the model (`model/agents.py`, 6 of 6 tests). It uses the vendored ERC-8001 reference. The trust gate is a **stub switch**, not an
ERC-8107 registry. No ERC was changed.

**Accepting is not authorising execution.** In ERC-8001 the agents' signatures make a coordination `Ready`. After that, anyone may execute it. A reveal is
one more way to do so, and adds no consent.

| Question | Answer | Test |
|---|---|---|
| Execute a coordination in a reveal? | **Yes.** `executeCoordination` accepts any caller. Reveal: 43,723 gas | AC-01 |
| Sponsored? | **Yes.** In the test the other agent paid. Nothing ties the payer to the coordination, so an outsider could; that was not run | AC-01 |
| Concealed? | **Mostly not.** See below | AC-05 |
| Trust checked at execution? | **Yes**, if the coordinator asks in the executing call. Trust withdrawn after the commit stops the reveal | AC-04, stub |
| An acceptance expires between the blocks? | The reveal reverts, the coordination stays `Ready`, the payer pays the gas | AC-03 |
| Cancelled after the commit? | The proposer can cancel in block N-1, and the reveal reverts. A reveal cannot cancel for the proposer before expiry: the caller is `ENTRY_POINT` | AC-02 |
| Somebody executes in public first? | The reveal reverts | AC-06 |
| ERC-8547 evidence afterwards? | Status and events are as usual, but `CoordinationExecuted` names `0xaa` as executor, since that is the caller. Who paid is known only from the commit | read in the code |

## What stays public

`proposeCoordination` publishes the participants, the type, the value and the whole payload. Acceptances are public too. An observer rebuilt the commitment
from that data and the usual gas limits. A reveal therefore hides **when** a coordination runs, not **what** it is.

- **Partial remedy, tested:** 32 unpublished bytes in `executionData` make the commitment unguessable. The reference ignores the field, but a coordinator
  that reads it would need room for them.
- To hide the payload too, a proposal would have to publish only its hash. The reference requires the payload, so that is a question for ERC-8001, not for EIP-8209.
