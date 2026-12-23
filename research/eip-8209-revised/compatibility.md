# Compatibility with PqaaLeanAccount

EIP-8209 @ `643ad71e`, EIP-8141 @ `3c628d52`. The account is `PqaaLeanAccountWide`, the existing build for 40-byte leanSPHINCS keys. It needed
no change. [SPEC] is read in the text; [MODEL] was run ([matrix.md](matrix.md)); test names in brackets.

| Point | Requirement [SPEC] | Our account |
|---|---|---|
| Commit frames | `PROOF` and `VERIFY` frames, then `COMMIT` frames | sent by any sponsor; the account takes no part |
| Reveal frames | optional `PROOF` frames, then `REVEAL` frames, nothing else | one leanSPHINCS proof, one call of `rotate` (CR-01) |
| Modes | `COMMIT` 5, `REVEAL` 6; #12869 would make them 6 and 7 | not read by the account in a reveal |
| `HASCLAIM` | works as in EIP-8141, since the proof is in the same transaction | `rotate` finds the recovery key's claim |
| Caller | `ENTRY_POINT`, `0xaa` | `rotate` accepts any caller. The account's entry-point branch acts only in a `VERIFY` frame |
| Approval | scope bits must be zero, no payer is set | `rotate` approves nothing |
| Batch flag | not forbidden | a batch reverts the rotation with the call after it (EN-04) |
| Payment | the escrow of the committing payer | the account needs no ETH (CR-02) |
| Nonce | no rule | the account's nonce does not move. Its `epoch` stops replays |
| Commitment | all frames, proofs elided | computable before the proof exists, given its length |
| Order | first in block N, among reveals in `RANDAO` order | see below |
| Reservation | 1,000,000 gas per commitment | at most 455,264 is charged |
| Missed slot | the commitment waits for the next block | the signed `deadline` does not wait (CR-11) |

## Is the authorisation model compatible?

**Yes.** The right to rotate comes from a claim over a digest of the chain, account, epoch, new key and deadline. It depends on neither the
sender, the nonce nor the payer, so a reveal can carry it.

- **Transfers cannot be hidden.** They need the account as caller, and a reveal's caller is `ENTRY_POINT`.
- **Nor can a thief use a reveal** to act as the account. Another person's reveal ahead of ours in the shuffle can change the outcome only with a
  second rotation signed by the recovery key. Then the first to run wins (CR-12).

## What the text leaves open

| # | Question | Model's choice | Evidence |
|---|---|---|---|
| 1 | Is a reveal's `sender` bound to anything? | no; it still starts warm | EN-01, EN-02: **an attack** |
| 2 | What if the reveal needs more than the reservation? Which gas counts: intrinsic, floor, state? | all of it; over is invalid | CR-13 |
| 3 | How does a reveal name several commitments? | it cannot | CR-12 |
| 4 | Two commitments to one hash: whose escrow pays? | the older | CR-08 |
| 5 | When is block N-1 "confirmed", so that revealing is safe? | not modelled | EN-05 |
| 6 | Which slot's deadline applies after a missed slot? | not modelled | none |
| 7 | Where are commitments stored, and at what cost? | outside the state | none |
| 8 | What is `payer` in a reveal's receipt? | zero address, as #12845 proposes | none |
| 9 | Do attesters accept an altered copy as "the corresponding revelation"? | not modelled; the text's test is a matching commitment, which the copy passes | EN-02 |

## Assumptions

- A builder includes the reveal. Without the attesters' rule it need not, and the escrow burns.
- The recovery key is not stolen, and the new key was never published.
- leanSPHINCS is as strong as claimed. Its authors mark it as not for production.
