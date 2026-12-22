# Study: hiding a key rotation until it is ordered

Written 2026-12-20. Research only. Nothing was sent to a public network. Findings 1 to 3 were
posted the same day on Ethereum Magicians as [post #11](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/11); see §8.

**Question.** Can `PqaaLeanAccount`'s rotation stay hidden until its place in the chain is fixed, using the commit-reveal frames of
[EIP-8209](https://eips.ethereum.org/EIPS/eip-8209) (Draft, not on Hegotá's list)?

**Answer.** Yes, as EIP-8209 is written since 2026-12-22, apart from its fork-choice rule, which was not tested (§6). A reveal may
carry proof frames and the commitment covers every frame, proofs elided. The text studied here, of 2026-10-20 (`cae82202`), had
neither, and the rotation did not work under it. [ethereum/EIPs#13000](https://github.com/ethereum/EIPs/pull/13000) made both changes (§8).

"Merged text" below means the text of 2026-10-20. Findings 1, 2 and 6 describe problems that the current text no longer has.

Labels: [SPEC] read in the EIP, [TEST] run here, [ARITH] calculated, [ASSUMED] not checked.

## 1. Findings

1. **The merged text cannot carry the rotation.** A `REVEAL` transaction "cannot mix `REVEAL` frames with any other frame modes" [SPEC].
   `rotate` tests its recovery proof with `HASCLAIM`, which needs a `PROOF` frame in the same transaction. With the proof the reveal is
   invalid. Without it, `rotate` reverts and the commitment is used up [TEST]. The same holds for any call that tests a claim.
2. **Allowing proof frames is not enough.** The commitment covers the reveal frame alone. Anyone who sees the reveal can remove the
   proof, or swap in a valid proof of another claim, and land that copy first. It matches the commitment, reverts and uses it up. The owner's
   reveal is then invalid [TEST]. The key does not change, but the rotation fails and is now public.
3. **Covering the claims closes it.** The commitment becomes the hash of every frame of the reveal, with proofs elided as in EIP-8141's
   signature hash. Both copies are refused and the owner's reveal lands [TEST]. A corrupt proof of the right length is refused too,
   and does not use up the commitment.
4. **Hiding costs little gas, but the payer needs a deposit.** See §3.
5. **A reveal cannot act as the account.** Its caller is `ENTRY_POINT` [SPEC, TEST]. `rotate` accepts any caller, so it fits. A transfer from
   the account does not, so EIP-8209 does not hide ordinary transactions of an account like ours.
6. **One commitment per reveal transaction, not per frame.** With one commitment per `REVEAL` frame, an observer who sees
   a reveal of two frames can land a copy that holds the proofs and the second frame alone. It matches, runs, and the
   owner's reveal is then invalid: the call ran, the rotation did not [TEST]. A commitment over every frame, as in
   finding 3, refuses the copy. For a reveal of one frame the two rules give the same hash (added 2026-12-21).

## 2. What hiding is worth

- **It removes the warning.** Today a thief who holds the operational key sees the rotation in the mempool and can empty the account ahead
  of it. The control shows this: the thief's transfer, then the public rotation, in one block [TEST]. With a reveal, nothing but other
  reveals may come before it in block N, and the old key fails right after it [TEST].
- **It does not help an account that is already empty,** and it does not stop a thief who empties it before or during block N-1.
- **It matters most where the thief is waiting,** or cannot take everything at once: locked, vesting or staked assets.
- **The commit shows** who pays, and that something is committed. It holds neither the account, the recovery key, the new key nor the digest
  [TEST]. A sponsor known to serve the account gives it away.
- **The new key must be unknown to others.** There is no salt. With a known new key, trying 3,600 deadlines found the commitment [TEST].
  `rotate` fixes its calldata length, so a salt cannot be added there. A fresh, unpublished key is enough.

## 3. Cost [TEST]

| | Gas |
|---|---|
| Commit, sent by a sponsor | 23,128 |
| Reveal of the rotation | 299,528 |
| **Hidden rotation** | **322,656** |
| Public rotation, same arguments | 309,688 |

That is 4% more. On top, the payer has 1,000,000 gas held at the next block's highest possible base fee, and gets back what the reveal does
not use. **With no reveal in the next block it loses all of it** [TEST]. At a base fee of 1 gwei that is 0.001125 ETH [ARITH].

After a missed reveal the same signed rotation can be committed again, and works [TEST]. But if the reveal was broadcast, it is no longer
hidden.

## 4. Gaps in the text

The prototype had to choose an answer for each:

| Open point | Choice made here |
|---|---|
| How the payload is encoded before hashing | `keccak256(rlp(frame))`, or the list of frames under finding 3. Settled by EIPs #13000 as that list. EIPs #12845 proposes `hash_tree_root` |
| Two commitments to the same hash | the oldest is used first |
| What `sender` and `nonce` mean in a reveal | ignored |
| Whether the calldata floor counts against the 1,000,000 | yes |

- **Copied commitments.** Anyone can commit to a hash seen in the mempool. If the thief's copy comes first, the thief's escrow pays for the
  reveal, and the sponsor's stays held. Sending the reveal twice releases it: the second call reverts and the sponsor gets the rest back
  [TEST]. Putting the payer into the hash would avoid this.
- **`sender` is not authenticated.** The same reveal lands under another sender and nonce [TEST]. Code must not trust `TXPARAM(0x02)` in a
  reveal, and a pool has to recognise duplicates by commitment, not by transaction hash.

## 5. Options

| Option | Assessment |
|---|---|
| **Suggest findings 1 to 3 to EIP-8209's authors** | Done: posted, then merged with finding 6 as EIPs #13000 (§8). A small change, useful to any account that tests claims. The authors aim at the fork after Hegotá and invited collaboration in the [discussion](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105) |
| Check the recovery signature from calldata with a contract verifier | Fits the merged text. LMS H10/W4 needs about 150,000 to 175,000 gas, inside the reservation [ARITH]. It needs another account, and brings back LMS's signer rules |
| Put the proof in the commit transaction | Works against the purpose: the claim shows the recovery key, so the thief is warned |
| Change `PqaaLeanAccount` | Not needed. The account ran unchanged |

## 6. What was not tested

- **The rule that makes hiding useful:** attesters must reject a block that leaves out a timely reveal. EELS has no fork choice. Without it,
  a builder can drop the reveal, which also burns the escrow.
- The order of several reveals, the two-second deadline, the mempool and missed slots. Reveals of several frames were tested
  only for finding 6.
- Any client. No client implements EIP-8209 as far as we know [ASSUMED].
- The prototype keeps commitments outside the state. A real design has to store them, at a cost not counted here.

## 7. Reproduce

Patch: `frame/eels-patches/eels-4209-eip8209.patch`, after the four others (`frame/README.md`). Results and scenarios:
[`frame/results/hidden-rotation/`](../frame/results/hidden-rotation/README.md).

## 8. Upstream feedback

Posted by the owner (KBryan) at 2026-12-20T14:26:00Z in the EIP-8209 thread: [post #11](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/11). No reply when recorded. The text, without
its links to this study, the results and the patch:

> We tested EIP-8209 for recovering an account after its operational key is stolen. The recovery key signs, a sponsor pays, and the thief
> gets no warning before ordering.
>
> It fits our design, but REVEAL can't include the PROOF frames our rotation needs for HASCLAIM.
>
> Simply allowing proofs isn't enough. Someone could strip the proof, submit the reveal first and consume the commitment.
>
> Our fix was to commit to all frames, with proofs elided as in EIP-8141. We tested it on EELS, though fork choice isn't modelled yet.
>
> @alex-forshtat-tbk, would you be open to allowing proof frames in REVEAL? Happy to draft the change.

The post offers a draft of the change to the EIP. The author replied on 2026-12-21 ([post #12](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/12)):
allowing a `PROOF` frame in the reveal "is becoming essential in the PQ model", and they will review the change. Finding 6 was
tested before drafting it. The change was opened as [ethereum/EIPs#13000](https://github.com/ethereum/EIPs/pull/13000) and announced in
[post #13](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/13) the same day.

It was merged on 2026-12-22 at 12:01 UTC (`643ad71e`), as submitted. The merged rule is the prototype's `bound`: one commitment per
reveal transaction, `keccak256(rlp([elide(frame) for frame in tx.frames]))`. Proof frames count against the 1,000,000 gas reservation.
The other open points of §4 remain. The frame modes are still 5 and 6; EIPs #12869, which would make them 6 and 7, is open.
