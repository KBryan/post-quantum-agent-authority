# The recovery signer of PqaaLeanAccount

**Built 2026-12-20, for test keys only.** It implements §4 of [the account's design](sponsor-sent-rotation-design.md), except the
signature itself: leanSPHINCS has no vetted implementation. Research, not audited.

Code: `rust/src/lean_recovery.rs` (rules), `rust/src/bin/pqaa-lean.rs` (command line), `frame/lean_state.py` (fetches the chain state).

## 1. Use

Two devices, each with its own key store. The recovery device can stay offline.

| Step | Where | Command |
|---|---|---|
| 1. Show that the new key works | device with the new key | `pqaa-lean prove-key` writes a file, and shows the key's **fingerprint** on the screen |
| 2. Fetch the account's state | any computer | `frame/lean_state.py --rpc URL --account 0xA > state.json` |
| 3. Sign | recovery device | `pqaa-lean sign --state state.json --new-key new.json` shows the rotation and asks for the fingerprint |
| 4. Submit | any sponsor | puts the printed claim and proof in a proof frame, and calls the account with the printed calldata |

The fingerprint is not in the file and not in the prompt. The owner has to read it on the device that made the key, so a computer in
between cannot swap the key unnoticed.

## 2. What it checks before it signs

- **It never signs a hash it is handed.** It builds `Drot` from the account, chain, epoch, new key and deadline.
- **The account:** its code is `PqaaLeanAccount` for the store's leanSPHINCS revision (§7), and its recovery key is this one.
- **The state:** at most an hour old by this computer's clock, and the account's last change is in a final block.
- **The new key:** well formed, shown to work, not the recovery key, not the key already in use.
- **The deadline:** 24 hours from now by default, 7 days at most.
- **One rotation at a time.** It refuses a rotation to another key while an earlier one can still land. That one is dead once the account has
  moved past its epoch, or a **final** block is past its deadline (`tla/README.md` §26). `--replace` is the exception: §3.
- **The count.** Each use of the key is counted, and written to disk before signing. It warns from 80% of the limit and stops at it.
- **Its own signature** is verified before it is released.

The same request again returns the same signature, so a lost output or a crash needs no new one.

Each store has a role. A recovery key signs rotations only. An operational key can only show that it works; signing transactions
is not built.

## 3. `--replace`: when an earlier rotation must not stand

For a new key that is stolen or lost before its rotation is final.

**One more signature is not enough.** Both are then valid for the same epoch, and whoever submits first decides. If the old one lands,
the new one is useless, and the owner needs the recovery device again while the thief has the account.

**So it signs a set:** the new key, once for each epoch the account can be in.
- **From** the epoch in the final block, so that a reorg cannot lead back to an epoch without one.
- **To** one past the last epoch at which an earlier signature can install another key.
- **With a deadline** no earlier than theirs.

Whatever lands, a signature for the new key is ready for the next epoch, so the owner has the last word [MC, `tla/README.md` §27]. It usually
takes two signatures. The account's contract is unchanged.

**The owner or sponsor must act on it:** submit the signature for the account's current epoch, and repeat until the account holds the new key
at the epoch the signer names, or later. A thief can still use the account in between; this shortens that time, and does not remove it.

It stays a separate flag because the normal case should leave no loose signatures. At most 16 epochs at once.

**Decided 2026-12-20:** this option, and a deadline of 24 hours by default and 7 days at most.

## 4. The missing part

The signature scheme is the trait `Scheme`: public key, sign, verify. Today one thing fills it: `--test-signer PROGRAM`, which runs a
program for each operation. `frame/lean_test_signer.py` does so with EELS's test package. A store made that way is marked as a test
store, and is **refused on Ethereum mainnet**. That is a guard against mistakes, not a lock: do not give it a key of value on any chain.

When a vetted implementation exists: write its `Scheme`, decide how the secret key is made, stored and backed up, and check its
signatures against a second verifier.

## 5. What it trusts

**The state file.** It comes from a node, and the signer cannot check it. A false one can:
- give a wrong epoch. The signature is then useless now, but works if the account reaches that epoch before the deadline;
- claim that a final block is past a deadline, or an epoch final, when it is not. An earlier rotation could then still land unannounced;
- claim an account is this one when it is not. The owner sees the address before signing.

It cannot change the new key. Ask a node you run.

**The store.** It holds no secret, but restoring an old copy forgets signatures: the count is too low, and an open rotation may be
missed, also by `--replace`. Unlike the LMS signer's store it keeps no second copy to notice this. Two devices with the same recovery key do not see each
other's rotations either.

**This computer's clock,** for the age of the state and the deadline.

## 6. Tests

- **Rust** (`rust/tests/lean_recovery.rs`, in CI): 33 tests with a toy scheme. One covers `Drot` against nine of the account's ten
  vectors (the tenth has a deadline above 2^64, which this signer cannot make). The other 16 run once for each leanSPHINCS revision
  (§7): each refusal, power loss at every file operation, every order in which the signatures of two replacements can land, the
  command line, and that a store refuses the other revision's account and keeps its own revision. Until 2026-12-21 there were 15,
  for `e03316df` only.
- **Weakened versions:** 29, each with one check removed or altered. The tests failed for 28. The other reuses signatures that expire before
  the ones they must outlast. Signatures that cover every epoch were made after those, with a deadline no earlier, so the case does not
  arise; the check stays. These runs were not kept.
- **End to end on Nethermind #17101 with leanSPHINCS test keys** (`frame/lean_signer_e2e.py`): 8/8 steps as expected. A sponsor submitted
  what `pqaa-lean` printed and the account rotated, for 309,688 gas; the new key then worked and the old one did not. `--replace` then
  moved the account to a third key before the first rotation was final. Results: `frame/results/lean-signer/signer-e2e.json`.
  The development chain finalises nothing, so there its genesis block stood for the final one.
- **End to end on a chain that finalises** (`devnet/finality/run.sh`: the same Nethermind behind one Nimbus beacon node, 64 validators,
  6 s slots): 14/14 steps as expected, with `lean_state.py` reading the real final block. The 8 steps above, then six more. Right after
  the third key was installed, the head held it and the final block did not (blocks 55 and 31), and the signer refused a plain
  rotation. The rotation became final 102 s later; the signer then signed a plain rotation, which installed a fourth key, and that key
  worked. A first run on a fresh chain, whose final block was still genesis for the first steps, also gave 14/14 (96 s to finality).
  Control: with the head passed off as the final block (`--final-tag latest`), the signer went on to sign where it must refuse, and
  `--replace` signed one epoch instead of two. Results: `frame/results/lean-signer/signer-e2e-finality.json` (the run on the older chain).

- **Offline, with real leanSPHINCS test keys** (`frame/lean_signer_offline.py`, 2026-12-21): `pqaa-lean` makes the stores, proves the
  new key and signs the rotation of `lean_signer_e2e.py`'s account, from a state built from that account's code and slots, with no
  node. `e03316df` (`PQAA_RULES=c1f411a6`): 4/4. The claim is 36 || 32 || key || `Drot`, and py_lean_pq verifies the
  5,646-byte signature. `27c690a` (`PQAA_RULES=1d62dd5e`): 6/6. The claim is 40 || 40 || key || `Drot` || 8 zero bytes; the
  upstream 27c690a code, with its own Keccak, verifies the 6,772-byte signature over it and not over the unpadded digest; and
  #12845's reference (`treehash_builder.verify_tx`) accepts the rotation transaction. Results: `results/lean-signer-offline/`.

**Not covered:** a chain that stops finalising. The final block then falls behind, and `lean_state.py` must read state that old;
`lean_state.py` stops if the node cannot answer, so nothing is signed; a node that has pruned that state was not tried. One
beacon node is not a network: reorgs and missed slots did not happen in these runs. The check signature of a secp256k1 or contract-verifier key is not supported: such a key needs
`--unchecked-new-key`. No node runs `27c690a`, so a 27c690a store has signed nothing a chain has executed.

## 7. leanSPHINCS revisions

A store records the leanSPHINCS revision of its key (`leanSphincs` in `lean-key.json`), chosen by `pqaa-lean init --lean-sphincs`:

| | `e03316df` (default) | `27c690a` |
|---|---|---|
| Pinned by | EIP-8141 `2a8d5a46` to `c1f411a6` | master `9d3f9505` (EIPs #12932); #12845 @ `1d62dd5e` |
| Public key | 36 bytes | 40 bytes |
| Claim `msg`, what the key signs | 32 bytes (the verifier appends 4 zero bytes) | 40 bytes: `Drot` and 8 zero bytes |
| Signature | 5,646 bytes | 6,772 bytes |
| Limit per key (standard profile) | 340,000 signatures | 130,687 signing requests |
| Account runtime it accepts | `frame/out/PqaaLeanAccount.hex`: 533 bytes | `frame/out/PqaaLeanAccountWide.hex`: 571 bytes (`frame/lean_wide.py`) |

Everything follows from the store's revision: the key length at `init` and when the store is opened, the limit, the account code it
accepts, the new key's length if it is a leanSPHINCS key, the message signed and checked, and the claim printed. A store written before
revisions were recorded has no `leanSphincs` and is `e03316df`. An older `pqaa-lean` refuses a store that has the field.

`Drot` is the same under both: the account pads it, the signer pads it the same way, and `rust/tests/lean_recovery.rs` checks `Drot`
against the account's vectors once. The default stays `e03316df` because that is what the running clients implement.

