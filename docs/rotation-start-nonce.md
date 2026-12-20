# The new tree's first nonce when a sponsor sends the rotation

Recorded 2026-12-19. Follows [the sponsor-sender test](../frame/results/sponsor-sender/README.md).

**Question.** In that shape the recovery key signs `n0`, the first nonce of the new tree, before it knows where the
rotation lands. Is that safe if a thief moves the account's nonce first?

**Answer: yes, under three rules.** A thief can then only waste some of the new tree's windows.

1. **Sign the account's finalized nonce as `n0`.** Not the nonce + 1, which is right only for today's rotation, where the
   account is the sender and its nonce is used.
2. **Make the new tree outlast the old one:** it needs more windows than the old tree has left, counted from `n0`.
3. **Use the new key only after the rotation is final,** and take `n0` from the `Rotated` log. This is already our rule.

## Why

A transaction at nonce `n` needs a leaf in `[K(n - n0), K(n - n0) + K)`, and `n >= n0`.

| Signed `n0` | Effect |
|---|---|
| Equal to the nonce where it lands | Exact: the first window is used first |
| Lower, by `d` | Works. The first `d` windows are skipped and never used |
| Higher | **Locked.** Only the new key can move the nonce, and it cannot sign yet |

- **The thief's reach is bounded.** Each nonce needs a window of the old tree. With `n0` the finalized nonce, the thief can
  skip at most the windows the old tree has left from there. An old H10 tree at `K = 4` has 256 in all.
- **Same size is enough only if the old tree has been used.** The new tree then keeps at least as many windows as the old
  one had used. One height step up (H5 to H10, H10 to H15) always leaves room.
- **No one-time key is used twice** in any case: for a fixed `n0` each nonce has its own window, and the signer never goes
  back to an earlier leaf.
- **Neither failure is final.** Another recovery works from both states, as it does not depend on `n0`. It costs another
  rotation, and with an LMS recovery key another recovery leaf.

## Evidence

**Model** [MC], bounded, not a proof: `tla/StartNonce.tla`, [`tla/README.md`](../tla/README.md) §25. The three rules hold with a thief
and reorgs. Breaking any one of them fails: nonce + 1, an unfinalized nonce with a reorg, too small a tree, or signing
before finality.

**The real account's code** [TEST]: `frame/eels_start_nonce.py`, 6 of 6 cases as expected
([CSV](../frame/results/eels-start-nonce.csv)). `PqaaFrameAccountR` on EELS `52ca492`, from the storage such a rotation would
leave:
- `n0` = nonce: the new key works at once.
- `n0` = nonce + 1: every transaction is refused. Another recovery unlocks the account.
- Thief took 2 nonces: two windows are skipped, then it works.
- Thief took 7 of an H5 tree's 8: only the last window works. Took all 8: nothing does.

**Our own test had this mistake.** The sponsor-sender runs first signed `n0` = 8 for an account at nonce 7, which would have
locked a real account. The test account has no operational path, so nothing failed. It now signs 7; both clients were
run again, 30/30 each.

## What a port to `PqaaFrameAccountR` needs

- A rotation that other senders may call, with `n0` among the signed arguments. The account cannot check `n0`, because it
  cannot read its own nonce, so rules 1 and 2 belong in the recovery signer.
- A recovery signer that takes the finalized nonce from the chain and refuses a tree that is too small. Today's signer
  does neither, because `rotate` sets `n0` itself.
- If today's rotation stays as well, each shape needs its own `n0` rule, and the two must not be mixed up.

**Not covered**
- The sponsor-sender rotation was not run on R itself; it cannot receive one.
- The model has one rotation and one signed `n0`. If the owner signs a second one, either can land; rule 3 covers which
  `n0` applies, but this was not modelled.
- It assumes the account's nonce moves only through its own transactions. R's code contains no `CREATE`.
