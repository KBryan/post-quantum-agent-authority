# The recovery signer of PqaaClaimAccountR

**Built 2026-12-21, for test keys only.** It implements §4 of [the account's design](sponsor-sent-rotation-lms-alternative.md),
except the signature scheme itself: leanSPHINCS has no vetted implementation. Research, not audited.

Code: `rust/src/claim_recovery.rs` (the rules), `pqaa-lean sign-claim-r` (`rust/src/bin/pqaa-lean.rs`), `frame/claim_state.py`
(fetches the chain state). It shares its key store, signature count and `Scheme` with [`PqaaLeanAccount`'s signer](lean-recovery-signer.md),
so a leanSPHINCS recovery key has one count whichever account it rotates.

## 1. Use

| Step | Where | Command |
|---|---|---|
| 1. Make the new tree | device for the operational key | `pqaa keygen --lms H10 --ots W4 --frame-k 4 ...`, then `pqaa pubkey`: its `fingerprint` is what the owner will type |
| 2. Fetch the account's state | any computer | `frame/claim_state.py --rpc URL --account 0xA --new-tree pubkey.json > state.json` |
| 3. Sign | recovery device | `pqaa-lean sign-claim-r --dir D --state state.json --new-tree pubkey.json` shows the rotation and asks for the fingerprint |
| 4. Submit | any sponsor | puts the printed claim and proof in a proof frame, and calls the account with the printed calldata |

The fingerprint is not in either file. The owner reads it on the device that holds the tree, so a computer in between cannot swap
the tree unnoticed. **Decided 2026-12-21:** the owner confirms the new tree by its fingerprint only. An LMS tree that signed a check
message would spend a one-time leaf. A tree that does not work locks the account's operational path, and another recovery fixes that.

## 2. What it checks before it signs

The five rules of the design's §4:
1. **A final block.** The account's code, nonce and storage come from the final block, with its number and hash. The account's last
   change must be final: slots 0 to 2 must be the same at the head.
2. **`n0` is the account's nonce in that block,** and no other value. If the head is ahead, the owner is warned: the new tree then
   starts at window `head nonce - n0` (`tla/README.md` §28; `docs/rotation-start-nonce.md`).
3. **A tree large enough:** `2^h_new / 4 > n0_old + 2^h_old / 4 - n0`. The new tree's windows must end after the current tree's.
4. **A tree the account takes:** LMS type H5 to H25, LM-OTS type W1 to W8, zero low bytes, a non-zero root, not the current tree
   (nor its identifier), and not a tree the account has retired. The state holds that record, read at the slot the new tree gives.
5. **It builds `Drot` itself** from these fields, never signs a hash it is handed, and shows the final block, the current and new
   trees, `n0` and the deadline. It also names the account's LMS verifier: whoever controls that contract controls the account.

As for `PqaaLeanAccount`:
- **The account:** its code is `PqaaClaimAccountR`'s runtime (one runtime for both leanSPHINCS revisions), and its recovery key is this one.
- **The state:** at most an hour old by this computer's clock; the final block is not after the head.
- **The deadline:** 24 hours from now by default, 7 days at most.
- **The count,** written to disk before signing; **its own signature,** verified before it is released. A test store is refused on
  Ethereum mainnet.

**One rotation at a time.** It refuses a rotation to another tree while an earlier one over the same slot 0 can still land: until a
final block is past its deadline. A signature over an earlier slot 0 is dead, because that tree is retired and never returns. Asking
again returns the same signature, so a lost output or a crash needs no new one. A later final block with a higher nonce gives a new
signature for the same tree. Both install that tree, and whichever lands has an `n0` no higher than the account's nonce.
**Decided 2026-12-21:** no `--replace` for now. It needs its own model first, as `tla/LeanReplace.tla` was for `PqaaLeanAccount`.

## 3. What it trusts

**The state file.** It comes from a node, and the signer cannot check it. A false one can:
- give a nonce that is too high: the account is locked until another recovery (`CR_MonoN0`, `tla/README.md` §28). A nonce that is too low
  makes the new tree start at a later window;
- claim a change is final when it is not. If the account's tree then changes, the signature cannot land (slot 0 is in `Drot`). An
  earlier rotation could still land unannounced;
- hide that the tree was retired. The rotation then reverts on chain;
- claim an account is this one when it is not. The owner sees the address and the final block before signing.

It cannot change the new tree. Ask a node you run. The store and this computer's clock are trusted as in `lean-recovery-signer.md` §5.

## 4. Tests

- **Rust** (`rust/tests/claim_recovery.rs`, in CI): 16 tests with a toy scheme, most for both leanSPHINCS revisions:
  - `Drot` and the calldata against the account's vectors (nine of ten: the tenth has a deadline above 2^64);
  - the size rule at its boundary, also for a locked account;
  - each refusal, and one rotation at a time;
  - power loss at every file operation;
  - a damaged store, the store file, and the command line.
- **Weakened versions:** 33, each with one check removed or altered, including the command line's check of the tree's leaves per nonce.
  The tests failed for all 33. The first run caught 30. The three survivors (the LM-OTS type, a damaged stored signature, an expired
  signature returned again) each got a test.
- **With real leanSPHINCS test keys** (`frame/claim_signer_eels.py`):
  - `e03316df` on EELS (`PQAA_RULES=c1f411a6`): **14/14**. The account of `claim_account_r_run.py` is at nonce 1 in the final block,
    and the thief then sends two transactions. `pqaa-lean` signs `n0` = 1 from that block, a sponsor submits what it printed, and the
    rotation lands on EELS for 503,544 gas. The old tree is then refused and the new one works at window 2. A rotation to another
    tree is refused, and asking again returns the same signature. `pqaa pubkey` shows the fingerprint for a real `pqaa keygen` tree.
  - `27c690a` (`PQAA_RULES=1d62dd5e`, which no client runs): **15/15**. The same steps, checked against #12845's reference
    (`treehash_builder.verify_tx`), with the LMS proofs checked by `frame/lms.py`; the upstream code verifies the 6,772-byte signature.

  Results: `frame/results/claim-signer/`.

**Not covered:** a node. `claim_state.py` was not run against one here (its Keccak and retired slot match the repo's reference). A chain
that finalises, and a reorg, were not tried, as `lean_signer_e2e.py` did for the other account.

## 5. Not built

- **The operational signer of this account:** built 2026-12-22 as `pqaa claim-sign`
  ([`claim-operational-signer.md`](claim-operational-signer.md)). Its tree binds `n0` from the final block's storage, in the state
  file this signer uses too, rather than from the `Rotated` log foreseen here.
- **`--replace`,** see §2.
- **A vetted leanSPHINCS,** as for `PqaaLeanAccount` (`lean-recovery-signer.md` §4).
