# Client interoperability

**No client supports EIP-8209.** Searches of the execution-specs, geth, Nethermind, Nimbus, Erigon, Reth and ethrex repositories found no
implementation (Besu's could not be searched). The three clients below were also asked directly.

## Images

| Client | Image | Digest |
|---|---|---|
| geth | `ethpandaops/geth:hegota-devnet-1-137e737` | `db74f364…` |
| Nethermind | `ethpandaops/nethermind:hegota-devnet-1-e16518a` | `7ba697ac…` |
| Nimbus | `ethpandaops/nimbus-eth1:hegota-devnet-1-f72a88f` | `479587c0…` |

All three have 40-byte leanSPHINCS (`27c690a`, EIPs#12932), so the old split between Nethermind and Nimbus does not arise. The blocks come from
EELS `devnets/hegota/1` @ `8f251b18`. A first try with `forks/bogota` failed on all three: devnet-1 needs a system contract at
`0x8874…8483` that this branch does not have.

## Results: 33 of 33 agree with EELS

Each client got the same payloads through the Engine API, on a fresh chain per case. "Valid" means the same state root, receipts, gas and
access list as EELS. A `DEFAULT` frame stands in for the `REVEAL` frame: both have `ENTRY_POINT` as caller.

| Case | Block | Rotation |
|---|---|---|
| Rotation from `ENTRY_POINT`, sponsor pays | valid | done |
| then: transfer by the retired key | **invalid** | |
| then: transfer by the new key | valid | |
| Account with no ETH: rotation, then a call by the new key, sponsors pay | valid | done |
| No recovery proof; wrong key's claim; expired | valid (3 cases) | reverted |
| Corrupt proof | **invalid** | |
| Limit of 39,631 for `rotate`, **the account is the sender** | valid | **done** |
| Limit of 39,631 for `rotate`, **the sponsor is the sender** | valid | **reverted** |
| Limit of 42,531 for `rotate`, the sponsor is the sender | valid | done |
| A `COMMIT` frame (mode 5) | **invalid** | |
| A `REVEAL` frame (mode 6) | **invalid** | |

The two rows with 39,631 confirm on clients what [findings.md](findings.md) §1 rests on: the sender alone decides whether the frame has enough gas.

## What is missing

- **Modes 5 and 6.** geth: "unknown frame mode". Nethermind: "frame mode must be DEFAULT, VERIFY, SENDER, ASSERT, or PROOF". Nimbus: "frame mode exceeds 3".
  EELS cannot decode them either.
- Behind that: storage of commitments, escrow and refund, reveals first in the block, a transaction without a payer, and the attesters' rule in a
  consensus client.

Not done: a run with consensus clients. It would add nothing, because no part of EIP-8209 could run.
