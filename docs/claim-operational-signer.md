# The operational signer of PqaaClaimAccountR

**Built 2026-12-22, for test keys only.** The account's LMS tree signs the account's own transactions, in a proof frame at
`LmsClaimVerifierD` ([the account's design](sponsor-sent-rotation-lms-alternative.md) §3.2). Its recovery key has
[its own signer](claim-recovery-signer.md). Research, not audited.

Code:
- `rust/src/claim_operational.rs`: the checks and the gas fit;
- `rust/src/claim_tx.rs`: the transaction and both signature hashes;
- `pqaa claim-sign` (`rust/src/main.rs`).

It uses the existing LMS key store of `pqaa`. That store keeps the window of `K = 4` leaves per nonce, the count of used leaves, and
`n0`. A new method, `frame_sign_fitted`, lets the digest depend on the leaf.

## 1. Use

| Step | Where | Command |
|---|---|---|
| 1. Make the tree | device for the operational key | The tree the account is deployed with (`n0` = 0): `pqaa keygen --lms H10 --ots W4 --frame-k 4 --frame-n0 0 ...`. A tree a rotation will install: `--frame-n0-at-first-signature` |
| 2. Build the transaction | any computer | a frame transaction from the account: a proof frame at the account's LMS verifier with the claim `64 \|\| 32 \|\| k0[:24] \|\| T1 \|\| u64 (n - n0) \|\| 32 zero bytes` and no proof, a VERIFY frame on the account with empty data, then its calls. Write its raw bytes, `0x06...`, to a file |
| 3. Fetch the account's state | any computer | `frame/claim_state.py --rpc URL --account 0xA --new-tree pubkey.json > state.json`, with this tree's `pqaa pubkey` |
| 4. Sign | device for the operational key | `pqaa claim-sign --dir D --tx tx.hex --state state.json [--rules c1f411a6\|1d62dd5e] [--skip-windows N]` prints the signed transaction (`raw`), its hash, the leaf, the window and the proof frame's limit |

`--rules` selects the signature hash:
- **c1f411a6**, EIP-8141 master from 2026-12-19 to 2026-12-30, which the EELS and Nethermind builds we test on run. This is still the default.
- **1d62dd5e**, the SSZ tree hash of EIPs #12845, merged into master on 2026-12-30 (`b02c5f5f`) with the same hash. The #12845 devnet
  builds of Nethermind, nimbus-eth1 and ethrex run it. Here every frame target must be explicit.

**The default is behind master.** A signature made without `--rules 1d62dd5e` is not valid on a chain that follows `b02c5f5f`: the
transaction is refused, but the leaf is used. Pass the rules of the chain you sign for. The default will change
when Nethermind or EELS merges the new hash.

`--skip-windows N` allows a signature that burns `N` whole unused windows (§2, "Skipped windows"). The tree an account is deployed
with needs it once: a new contract's nonce is 1 (EIP-161), so with `n0` = 0 window 0 is never used, and the first signature, at nonce
1, takes `--skip-windows 1`.

Another proof frame, such as a sponsor's, must already carry a proof of its final length when this signer signs. The signature hash
covers each proof's length, though not its bytes. Proofs over the signature hash are made afterwards, over the printed `sigHash`.

## 2. What it checks before it uses a leaf

**The key:** a frame key with 4 leaves per nonce (`keygen --frame-k 4`), of height H5 or H10. The verifier's gas was measured only
at those heights (§3). Other heights are refused.

**The state,** as `frame/claim_state.py` writes it for this tree:
- the account's code is `PqaaClaimAccountR`'s runtime, and its tail names the LMS verifier;
- the state was fetched for this tree;
- at the head, the account holds this tree in slots 0 and 1, and has not recorded it as retired;
- the state is at most an hour old by this computer's clock;
- the final block is not after the head, and the account's nonce there is no higher than at the head.

**`n0`:**
- A key whose `n0` is bound refuses an account whose slot 2 differs.
- A key made with `--frame-n0-at-first-signature` binds `n0` from the final block, with its first leaf. The final block must then hold
  the same slots 0 to 2 as the head: the rotation that installed the tree is final.
- Once bound, `n0` never changes.

**The transaction:**
- **chain and sender:** the state's chain and account;
- **nonce:** at least the account's nonce at the head (a lower nonce is used, and its window is dead), and at least `n0`;
- **VERIFY frame:** one on the account with empty data, without which the account does not approve;
- **proof frame:** exactly one at the account's LMS verifier. Its claim is this tree's for window `n - n0` with a zero msg, and its
  proof is empty or as long as the signature;
- **no proof frame already elided** (`ELIDED_FLAG`);
- **only what EIP-8141 defines** (since 2026-12-24): no `nonce_keys`, at most 64 frames, modes 0 to 3, and only the flag bits defined
  for the frame's mode (0 to 2, and none on a proof frame). The EIP's "Forward Compatibility" section (`3c628d52`, #12984) says a
  later fork may give the rest a meaning. Before this check, the signer signed all four. Today such a transaction is invalid and
  wasted a leaf; after a fork it could be valid, with a meaning the signer never checked. A fork that defines one of them needs a
  new version of this signer;
- under 1d62dd5e, no implicit target.

A refused request writes nothing and uses no leaf: `rust/tests/claim_operational.rs` checks this for each refusal.

**Leaves:** those of window `n - n0`, `[4 (n - n0), 4 (n - n0) + 4)`, as `PqaaFrameAccountR`'s key uses them
(`rust/src/keystore.rs`, `frame_sign`).
- The same request again signs the same leaf, and returns the same bytes.
- A variant, such as another fee, takes the next leaf of the window. After four, the window is exhausted.
- The leaf is bound to its digest on every replica before anything is signed, and the signature is verified before it is released.

**Skipped windows** (since 2026-12-24). A new leaf burns every free leaf before its window, for good. Before this check, one signature
at a nonce far ahead burnt nearly the whole key: on H10, nonce 255 burnt 1,020 of 1,024 leaves, and nonce 0 was then refused. Now:
- If the signature would skip one or more whole windows in which no leaf is used, it is refused. The error gives the number of windows
  and leaves that would burn.
- `--skip-windows N` allows it, if `N` is exactly the number of windows skipped. Any other number is refused, also when none is skipped.
- Windows below the account's nonce are not exempt: that nonce comes from a node, and may be wrong (§4).
- The check runs inside the key store's transaction, under its lock, before any write. A refusal leaves `next`, the bindings and an
  unbound `n0` as they were.
- Consecutive nonces, pending ones included, skip nothing. The unused rest of a window that has a used leaf is not a whole window.
- A digest already bound signs again whatever `N` is, and uses no leaf. So the same command can be repeated.

A skip is right when nonces were used without this key, or will never be. The usual case is a first signature with `n0` below the
account's nonce.

## 3. The proof frame's gas limit

A proof frame is charged its whole limit, and a limit below what the verifier needs makes the transaction invalid and wastes the
leaf. The need depends on the signature, so on the leaf and on the signature hash, which covers the limit. **Decided 2026-12-22: the
signer fits the limit itself.** It never lowers a limit it is given.

**The gas schedule is assumed** (A-GAS, [threat-model.md](threat-model.md)). The figures below are EELS `c1f411a6`'s, and are constants
in the signer. If a fork makes the verifier dearer, the fitted limit is too low: the transaction is invalid and its leaf is wasted.
After four, the window is exhausted and the account's nonce cannot advance until a recovery rotation installs a new tree. Until the
signer is fitted again, give the proof frame a limit that covers the new cost: it is kept.

**The need** of `LmsClaimVerifierD` for leaf `q` is

```
base(h, w) + 15 · popcount(q) + 267 · chain hashes
```

where `base` is per LMS and LM-OTS type:

| | W1 | W2 | W4 | W8 |
|---|---|---|---|---|
| H5 | 63,139 | 35,791 | 22,157 | 15,287 |
| H10 | 65,400 | 38,047 | 24,410 | 17,538 |

This gives all 180 design D, m = 32 rows of `frame/results/eels-claim-z-c1f411a6/claim-key-frames.csv` exactly. The 15 per set bit of
`q` are the path's right turns. The signer knows the chain hashes before it signs, because the randomiser C is deterministic
(spec §3.3).

**The fit:**
1. Raise the limit to the need until it covers it. This ends, because the limit only rises.
2. That can end several thousand gas higher than needed. So the signer then takes the first limit, counting up from the lowest need
   seen, that covers its own need.

**Measured, not designed:** with LM-OTS parameter w, the chain hashes of a signature are always a multiple of 2^w − 1. The checksum
makes them so: in base 2^w, a number and its digit sum agree modulo 2^w − 1. So a leaf's needs are 267 · (2^w − 1) gas apart: 4,005
at W4. All 720 rows of the CSV agree.

## 4. What it trusts

**The state file.** It comes from a node, and the signer cannot check it. A false one can:
- claim the rotation that installed the tree is final when it is not, and bind a wrong `n0` for good. The account then refuses every
  signature of this tree until another recovery. The other account's signer has the same exposure with its `--rotated-log`
  (`docs/phase8-r3-design.md`): a log and a final block both come from a node.
- give a nonce or tree that makes it refuse. A refusal costs no leaf.
- give a nonce too low. The signature is for a nonce already used, and it wastes a leaf of a dead window.

It cannot make the signer burn unused windows unasked: the number of windows skipped does not depend on the account's nonce in the
file, and must be stated (§2, "Skipped windows"). For a key whose `n0` is not bound yet it does depend on the file's `n0`. Check the
nonce with another source before stating a skip: the option then burns what it says.

`pqaa frame-sign` and `pqaa frame-sync` accept the same key and have the same guard.

It cannot make the key sign two digests with one leaf: the key store refuses that whatever the state says. Ask a node you run. The
key store and this computer's clock are trusted as for `pqaa frame-sign`.

**`n0` comes from the final block's storage, not from the `Rotated` log** that the recovery signer's doc foresaw. Both come from a node,
and slot 2 in a final block that also holds this tree is the record the log describes. One file, from `claim_state.py`, then serves
both signers. `n0` = 0 is possible, and needs no special case: the tree the account is deployed with is made with `--frame-n0 0`
(its first signature states a skip, §1).

## 5. Tests

**Rust** (`rust/tests/claim_operational.rs`, in CI): 15 tests.
- **Signature hashes:** both match `frame/txid.py` on 60 transactions (`frame/claim_tx_vectors.py`; 30 with explicit targets for
  1d62dd5e). The wire form round-trips, and non-canonical RLP is refused.
- **Gas:** the need gives every EELS row, and the hashes are multiples of 2^w − 1.
- **The fit:** checked against its definition over 2,000 random randomisers.
- **Signing:**
  - with real keys: the window, reuse, four variants then exhaustion, a limit kept, both rules;
  - each refusal, using no leaf;
  - what EIP-8141 does not define refused under both rules, and 64 frames and each defined mode and flag bit still signed;
  - an unbound key binding `n0` only from a final rotation;
  - keys that are not operational, and a height not measured.
- **Skipped windows:** on H10 and H5, an unstated or wrongly stated skip refused with every key store file unchanged, whatever nonce
  the state gives; the exact number accepted; consecutive pending nonces; signing again; an unbound key staying unbound; the CLI
  option and its error.

**Weakened versions:** 37, each with one check or step removed or altered. The tests failed for 36.
- Two survived at first, as altered: accepting a limit 300 gas short, in the fit or in the scan. Both are effectively equivalent,
  because needs are 4,005 apart (§3). Altered to one step short, 4,005 gas, both are caught, by the fit's test against its definition.
- One survives: removing the check that the signed transaction's signature hash is the one fitted. It cannot fail unless the encoder
  is wrong, which the vectors test.
- The checks added on 2026-12-24 have 10 more weakened versions, and the tests failed for all 10.
- The skip check has 7 more, and the tests failed for all 7.

**With real keys** (`frame/claim_op_signer_eels.py`): the life of one account, with both signers.
1. Tree A signs two transfers.
2. `pqaa-lean sign-claim-r` rotates the account to tree B from the final block, and a sponsor submits it.
3. Tree A's signer then refuses, and tree B's refuses until the rotation is final, using no leaf.
4. Tree B binds `n0` = 3 and signs two transfers, one with a limit above its need, which is kept.

For every transaction, the checks are:
- only the proof frame's limit and proof changed;
- both hashes are `txid.py`'s;
- the proof verifies with `frame/lms.py`;
- asking again returns the same bytes.

| Rules | Result |
|---|---|
| c1f411a6, on EELS | **32/32**. All five transactions land. Each proof frame used exactly the gas the signer said it needs: the limit minus the gas the verifier had left when it stopped, traced. The transfers cost 211,197 to 219,173 gas with fitted limits, and 464,863 with the limit of 400,000 kept |
| 1d62dd5e, not run on a client | **28/28**. The transactions are checked against #12845's reference (`treehash_builder.verify_tx`), and the LMS proofs with `frame/lms.py` |

Results: `frame/results/claim-op-signer/`. Run again on 2026-12-24 with `--skip-windows 1` on the first transfer, with the same counts;
the committed files are the first run's.

**Not covered:**
- a node: `claim_state.py` has still not been run against one;
- a chain that finalises, and a reorg;
- Nethermind, which charges the same EVM gas, as the account's own runs show
  (`frame/results/claim-account-r/`);
- go-ethereum #36447, whose older claims need the test-only variant `LmsClaimVerifierDGeth`. It charges 5,000 more, and this signer
  does not support it.

## 6. Not built

- **Heights H15 to H25.** Their verifier gas was not measured, so the signer refuses them.
- **A pool.** Under #12991 (merged), the public mempool refuses contract-verifier proofs. These transactions need a builder that takes
  them directly; only the recovery is public.
- **Sponsored operational transactions.** The signer accepts a transaction with a sponsor's proof frame, but no test has one.
