# Alternative: a sponsor-sent rotation with an LMS operational key

**Built 2026-12-21** (steps 1 to 4 of §7) as `PqaaClaimAccountR`, on the owner's decisions: a leanSPHINCS recovery key, R's own
recovery path dropped, a deadline. Results: [`frame/results/claim-account-r/`](../frame/results/claim-account-r/README.md); model:
`tla/ClaimRotation.tla`. go-ethereum #36447's pool admits every rotation sent by a sponsor and refuses every LMS transaction
(step 4, a test-only variant for its older claims). The recovery signer (step 5) is `pqaa-lean sign-claim-r`, for test keys only:
[`claim-recovery-signer.md`](claim-recovery-signer.md). Its operational signer is `pqaa claim-sign`, also for test keys only
(2026-12-22): [`claim-operational-signer.md`](claim-operational-signer.md). The text below is the design as
written; the build follows it.

**Not the chosen design.** On 2026-12-19 the owner chose leanSPHINCS for both keys:
[`sponsor-sent-rotation-design.md`](sponsor-sent-rotation-design.md). This version is kept for a chain or a user that needs LMS
for ordinary transactions. Its three decisions (§8) were not taken.

**Design only, for approval.** No account, verifier or signer changes in this PR. Written 2026-12-19. It builds on
[the sponsor-sender test](../frame/results/sponsor-sender/README.md) and
[the starting nonce analysis](rotation-start-nonce.md).

## 1. Goal

An account whose operational key is stolen, and which has no ETH, can install a new key through the public mempool as
EIPs #12991 (a draft) would restrict it. Someone else pays. The thief can delay this by paying more, but cannot change
it, replay it or make it fail.

## 2. It has to be a new account

`PqaaFrameAccountR` cannot be extended to do this:
- **It uses a format EIP-8141 has removed.** It reads signatures with `SIGPARAM` and `SIGDATACOPY` (EELS `52ca492`).
  Master has proof frames and `HASCLAIM` instead.
- **The path needs proof frames.** #12991 admits only proofs by protocol verifiers.

So this is a new account on proof frames, called `PqaaClaimAccountR` here. It takes its operational path from
`PqaaClaimAccountZ`, and the rules of `rotate` from R. R stays as it is, with its recorded results.

## 3. The account

### 3.1 Storage

| Slot | Content | Compared with R |
|---|---|---|
| 0, 1 | operational LMS key and root | same |
| 2 | `n0`, the first nonce of the operational tree | same |
| 3, 4 | recovery key: a 36-byte leanSPHINCS public key | was an LMS key and root |
| `keccak256(I, 6)` | 1 once the tree `I` is retired | same |

There is no recovery floor: a stateless recovery key has no leaves to run out of.

### 3.2 Operational path (VERIFY)

As `PqaaClaimAccountZ`, design D, with one change: the window in the claim is `n - n0`, and `n < n0` is refused. The
existing verifier `LmsClaimVerifierD` takes the window as an input, so it does not change.

### 3.3 `rotate(key, root, n0, deadline)`

Any caller, in any frame that can write. It:
1. reverts if `block.timestamp > deadline`;
2. computes

   ```
   Drot = keccak256(TAG, chainid, account, slot 0, key, root, n0, deadline)
   ```

3. requires `HASCLAIM(LEANSPHINCS_VERIFIER, 36 || 32 || recovery key || Drot)`;
4. checks the new key as R's `check_new_key` does: valid LMS types, non-zero root, and an `I` that is neither current nor
   retired;
5. requires `n0 < 2^64`;
6. retires the old `I`, writes slots 0 to 2, and emits `Rotated(n0, key, root)`.

It makes no calls, so it cannot be re-entered.

### 3.4 Why each part is there

| Part | Without it |
|---|---|
| Any caller | Only the account could send it: #12991 excludes that shape, and the thief can take its nonces |
| `key`, `root`, `n0` in the digest | Whoever submits it installs another key, or locks the new one with a high `n0` |
| slot 0 in the digest | A second signed rotation lands after the first. Slot 0 never repeats, as a retired `I` cannot return |
| `chainid`, `account` | It replays on another chain or account with the same recovery key |
| `TAG` | A signature made for something else could be used here |
| `deadline` | An old signed rotation stays usable for as long as the key it retires is in use. Anyone could later install a key the owner has discarded, or a tree whose windows have passed |
| new key checks | A retired tree returns and its one-time keys are used again |

**A failed rotation costs the account nothing.** The sponsor pays, so finding G5-R (a failed rotation replayed at the
account's cost) cannot occur. The signature stays valid until it lands or expires.

**One check we must not add:** that the new `n0` is at least the old one. It looks sensible, but if an earlier rotation set
`n0` too high, it would block the recovery that fixes it.

## 4. The signer

The account cannot read its own nonce, so it cannot judge `n0`. The recovery signer must:
1. take the account's nonce, `n0` and code from a **finalized** block, with that block's number and hash;
2. set the signed `n0` to that nonce, and accept no other value;
3. refuse a tree that is too small: require `2^h_new / K > n0_old + 2^h_old / K - n0`;
4. check the new key against slot 0 and the retired record, so that a rotation that would fail is not signed;
5. build `Drot` itself from these fields, never sign a hash it is handed, and show the new key, `n0` and deadline.

The new operational key binds `n0` from the finalized `Rotated` log, as now (`--rotated-log`). Two changes there:
- the event's layout, as there is no floor;
- `frame-rotate-data` refuses a key with `n0` = 0, because today's rotation always sets at least 1. Here 0 is possible.

The Rust signer has no leanSPHINCS today. Signing it needs a vetted implementation, which we have not chosen.

## 5. What this does not solve

- **Delay.** A builder can leave the rotation out, and a thief can outbid it. The thief can no longer invalidate it by
  taking nonces.
- **The sponsor's risk.** If the rotation reverts, the sponsor still pays. It should simulate first. After that, only
  another signed rotation landing first, or the deadline, can make it fail.
- **LMS transactions stay private under #12991.** The operational path uses a contract verifier. Only recovery becomes public.
- **Losing the recovery key,** or having it stolen. It is fixed at deployment, as in R.

## 6. Cost [ARITH, not measured]

From the fixture's leanSPHINCS run on Nethermind: a floor of 305,656, and 97,920 state gas per new slot.

| Rotation | New slots | Estimate |
|---|---|---|
| First, `n0` still zero in storage | 2 (`n0`, retired tree) | about 504,000 |
| Later | 1 (retired tree) | about 406,000 |

The fixture paid 599,416 for three new slots. The estimates add about 2,000 for the longer calldata. The key checks add
execution gas, but the floor sets the price.

## 7. Plan, if approved

1. **Model.** Extend `tla/StartNonce.tla` with a second signed rotation, the deadline and a discarded key. Controls: no slot 0
   in the digest, no deadline, and the `n0` check that §3.4 rejects.
2. **Account.** Yul, plus a Python reference and vectors for `Drot`.
3. **Tests on EELS and Nethermind,** each with a control that rotates:
   - an operational transaction, a rotation sent by a sponsor, then one by the new key, with nonces taken in between;
   - every row of §3.4, each also with that part removed from the account;
   - `n0` one too high, then a second recovery.
4. **go-ethereum #36447's pool.** Its claims are still the older 64-byte format, so this needs a variant, as the fixture did.
5. **Signer.** The checks of §4, after the leanSPHINCS implementation is chosen. A separate PR.

**Risks:** #12991 is a draft and may change. So may `HASCLAIM`, which has changed twice this month. Steps 1 to 3 do not depend on
#12991; step 4 does.

**Master moved today.** `c1f411a6` (2026-12-19, 21:53 UTC) changed the preimage of the signature hash and dropped proofs from the
transaction hash. `Drot` uses neither, so the design stands. The EELS and Nethermind harnesses moved to it on 2026-12-20
(`frame/rules.py`); go-ethereum #36447 has not.

## 8. Decisions for the owner

1. **Recovery key: leanSPHINCS (recommended) or LMS.** LMS needs a contract verifier, so under #12991 the recovery could not be
   public, and it brings back the floor and leaf counting. leanSPHINCS can be backed up safely, but recovery then rests on a
   new scheme and on the clients' implementation of it.
2. **Drop R's own recovery path (recommended) or keep it.** In R the account can pay for its own recovery. Dropping that removes
   the cap, the shape checks and the gas prechecks. The cost: if the operational key is lost or used up, the owner needs a
   second account with some ETH, even when this one has funds.
3. **A deadline (recommended) or none.** R has none. With one, an unused signature expires, and the owner must sign again if
   inclusion takes longer.

**Outside this design, but worth deciding first:** whether the operational key should still be LMS. With a leanSPHINCS
operational key there are no windows, no `n0` and no starting nonce problem, and ordinary transactions would be public under
#12991 too. Our [latest figures](proof-floor-12919-report.md) give LMS no remaining advantage in price and public admission
together. The design above keeps LMS because it is what this project studies.
