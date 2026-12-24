# Rotation: a PQAA frame account that replaces its tree

`PqaaFrameAccount` has one LMS tree, fixed at deployment. It is exhausted after `2^h / K`
nonces (8 at H5), and a compromised tree cannot be replaced (M2 in
`docs/stateful-signer-security.md`). `yul/PqaaFrameAccountR.yul` adds a **recovery tree** that
can install a new operational tree.

The design follows the rotation model of `tla/FrameSigner.tla`:
- a separate recovery key authorises rotations (C3);
- the verifier accepts the active tree only (`FS_Bug_RotKeepsOld` shows what happens if it
  does not);
- the new tree starts at the nonce after the rotation;
- a rotation counts only once it is final (`FS_Bug_LeakBeforeFinal`).

This is a research artifact: not audited, and not part of any standard.

## Storage

| Slot | Content |
|---|---|
| 0 | operational key: `u32 lmsType ‖ u32 otsType ‖ I ‖ 0⁸` (as `PqaaFrameAccount`) |
| 1 | operational root `T1` |
| 2 | `n₀`: the first nonce of the operational tree |
| 3, 4 | recovery key and root, same layout |
| 5 | the **recovery floor**: the lowest recovery leaf the account still admits |
| `keccak256(uint256(I) ‖ uint256(6))` (two 32-byte words: `I` right-aligned, then 6) | 1 once the operational tree with identifier `I` has been retired |

The recovery key and its root never change. Slots 0–5 are set at deployment (genesis storage in
the tests). Nothing on chain checks the initial state, so the deployer must ensure that the
recovery `I` differs from the operational `I`, and that `n₀` and the floor start at 0.

## Rules

A **VERIFY frame** on the account (caller = entry point, mode VERIFY, the account is the
sender) verifies signature entry 0, an `ARBITRARY` entry. It takes one of two paths, chosen by
the frame's data:

| VERIFY data | Path | Key | Signed message | Admissible leaves | Also required |
|---|---|---|---|---|---|
| empty | operational | slots 0, 1 | the canonical signature hash | `[K(n − n₀), K(n − n₀) + K)`, `n` the transaction nonce | `n ≥ n₀`; no empty-msg `ARBITRARY` entry after entry 0 (S1) |
| `RECOVERY_TAG ‖ cap` (64 bytes) | recovery | slots 3, 4 | `Drec` (below) | `q ≥ floor` | `max_fee ≤ cap`; this is frame 0; the last frame is a SENDER frame calling the account with 68 bytes, the `rotate` selector and value 0; between them at most one VERIFY frame on **another** account (a sponsor); no `ARBITRARY` entry after entry 0 (S1b) |
| anything else, including `RECOVERY_TAG` alone (32 bytes, the recovery frame before G5 option 3) | — | — | — | — | reverts |

`RECOVERY_TAG = keccak256("PQAA frame account: recovery approval, v1")`. `K = 4`.

**`Drec`** (Phase 8, G5 option 3: `docs/phase8-g5-option3-design.md`, `frame/recovery_digest.py`,
`yul/recovery_digest.yul`) is strategy B's `D` (`STRATEGY_B.md`) with its own tag and the
account's slot 0 in place of the nonce:

```
Drec = keccak256(TAG_REC, chainid, sender, slot0,
                 F, F × [mode, flags, resolvedTarget, executionGas, stateGas, value, keccak256(data)],
                 S, S × [scheme, resolvedSigner, msg, signatureLength],
                 B, B × blobVersionedHash)
TAG_REC = keccak256("PQAA frame transaction, recovery digest, v1")
```

It commits every frame (so the cap, the new key, the sponsor and every gas limit) and the
operational key being retired, but not the nonce or the fees. One recovery signature is
therefore valid at every nonce and every fee up to the cap while slot 0 holds that key: a lost
race (Phase 5 review G5) or a fee re-bid re-sends the same bytes and costs no further recovery
leaf, and the key store returns the leaf it already bound (`reused`). A rotation that lands
changes slot 0, which ends that epoch: every other rotation signed for it is refused. `Drec`
does not commit an `ARBITRARY` entry's bytes, so the recovery path refuses every `ARBITRARY`
entry after entry 0, as B and RB's operational paths do (S1b).

A **SENDER frame calling the account** (caller = the account itself) accepts only
`rotate(bytes32 key, bytes32 root)`, exactly 68 bytes, only as the last frame, and only if
frame 0 is a VERIFY frame on the account whose data is 64 bytes starting with `RECOVERY_TAG`. A
VERIFY frame that fails invalidates the whole transaction (EELS `process_frames`), so frame 0
ran the recovery path: the recovery tree signed this transaction's `Drec`, which commits `key`
and `root`. `rotate` then:
1. checks the new key: `lmsType` 5–9, `otsType` 1–4, the low 8 bytes zero, `root ≠ 0`;
2. checks that the new `I` differs from the current operational `I` and the recovery `I`, and
   that it was never retired;
3. records the current `I` as retired;
4. writes the new key and root, `n₀ := n + 1` (`n` is the rotation's own nonce), and
   `floor := q + 1`, where `q` is the recovery leaf of signature entry 0 (read with
   `SIGDATACOPY`; frame 0 verified it);
5. emits `Rotated(uint256 indexed n0, uint256 indexed recoveryFloor, bytes32 key, bytes32 root)`.

Everything else reverts: other callers, other functions, DEFAULT-mode frames, and a second
`rotate` in the same transaction.

A rotation transaction is therefore exactly one of:

```
frame 0  VERIFY  target = sender, flags = 3, data = RECOVERY_TAG ‖ cap   (a recovery leaf >= floor)
frame 1  SENDER  target = sender, data = rotate(newKey, newRoot)          (state gas: see Cost)

frame 0  VERIFY  target = sender, flags = 2, data = RECOVERY_TAG ‖ cap   (approves execution only)
frame 1  VERIFY  target = a sponsor, flags = 1                      (the sponsor pays)
frame 2  SENDER  target = sender, data = rotate(newKey, newRoot)
```

A sponsor's VERIFY frame runs with the entry point as caller and can approve only payment:
execution approval requires the frame's target to be the sender (EELS `attempt_approval`). It
carries no authority over the account. `Drec` commits its frame and the sponsor's entry by its
resolved signer, so the recovery key signs which sponsor pays. The sponsor's own entry is
protocol-validated over the canonical hash, so the sponsor signs again at each nonce or fee;
the recovery signature does not change.

**Node limits.** Nethermind's mempool refuses a frame transaction whose VERIFY frames together
budget more than `FrameTxMaxVerifyGas`, 300,000 gas by default (a propagation rule, not
validity). That default is Nethermind's: EIP-8141 sets `MAX_VERIFY_GAS` to 100,000, which geth,
Reth and Ethrex enforce (description of Nethermind PR #15762; for geth, also ethereum-magicians
#204), so these sponsored rotations would not propagate through them. A sponsored rotation must split that budget; the tests use 280,000 for the recovery
VERIFY and 10,000 for the sponsor. The recovery VERIFY uses about 91,000 gas at H5/W2 and
180,000 at H10/W4. An earlier run that budgeted 290,000 + 50,000 was refused by the pool while
EELS included it.

**Choosing a sponsor** (from the third review, against Nethermind `master-71667a0`):
- Nethermind treats every paymaster that has code as non-canonical and holds at most **one**
  pending transaction per such paymaster (`MaxPendingTxsUsingNonCanonicalPaymaster = 1`). A
  contract sponsor that pays for anyone, like the test sponsor, can therefore be blocked by
  anyone: they keep one transaction of their own pending through it, or drain its balance.
  [TEST] `nethermind_run.py sponsor-cap`, on a node that does not produce blocks: one pending
  transaction from one account through the contract sponsor, and Nethermind refuses a second
  account's sponsored transaction *and* its sponsored rotation ("non-canonical paymaster
  already sponsors the maximum number of pending frame transactions"), though EELS includes
  each of them run alone. Through the EOA sponsor, both are admitted
  (`results/nethermind/sponsor-cap.json`).
  Re-broadcasting the same rotation costs nothing (the signer returns the same leaf and bytes,
  `reused`). A new recovery leaf is spent only when the rotation's digest changes, for example to
  try another sponsor (Phase 5 review, G6).
- A contract sponsor cannot read its own storage or balance during mempool validation (the
  pool bans `SLOAD` outside the sender's storage, `BALANCE`, `SELFBALANCE`, `TIMESTAMP` and
  `NUMBER` in the validation prefix). A contract that "decides whom to pay for" must decide
  without state, for example by checking a signature. [TEST] `nethermind_run.py
  sponsor-state`: sponsors that read their own storage slot (an on/off flag), `SELFBALANCE`,
  `NUMBER` or `TIMESTAMP` before approving payment are each refused by the pool with the
  matching rule ("SLOAD outside tx.sender storage", "banned opcode SELFBALANCE / NUMBER /
  TIMESTAMP in validation prefix"), including a sponsored rotation through the storage-reading
  sponsor. EELS includes every one of them run alone. The stateless test sponsor, as a
  control, is admitted and included (`results/nethermind/sponsor-state.json`).
- **A contract sponsor that decides by signature works.** `yul/SigSponsor.yul` (75 bytes) pays
  only if signature entry 1 is its authoriser's secp256k1 signature over the canonical hash.
  The protocol validates that entry before any frame runs, and the sponsor reads only
  `SIGPARAM` (scheme, `msg`, resolved signer): no state. Because the canonical hash covers every
  frame and the fees, the authoriser approves this exact transaction. [TEST] `nethermind_run.py
  sponsor-sig`: an authorised sponsored transaction and an authorised sponsored rotation are
  admitted and included on Nethermind, as in EELS. Entry 1 by another key, no entry 1, or the
  authoriser's signature over an explicit digest instead of the canonical hash are rejected by
  EELS and Nethermind (`results/nethermind/sponsor-sig.json`). On a node that does not produce blocks
  (`sponsor-cap`), a third party without the authoriser's signature cannot occupy the sponsor's
  one pending slot (its transaction is refused), so the authorised rotation is admitted. The
  slot limit still applies to the authoriser's own transactions: a second authorised
  transaction from another account is refused while the rotation is pending. The griefing
  above therefore needs the authoriser's cooperation.
- **The same for a P256 key.** The protocol's default code accepts only secp256k1, so a P256
  key (a passkey, a secure enclave) pays through code. `yul/P256Sponsor.yul` (76 bytes) is
  `SigSponsor` checking for a P256 entry 1 (scheme 2) by its authoriser, whose address is
  `keccak256(qx ‖ qy)[12:]`. On EELS and Nethermind, identically (`eels_rotation_b.py`): it
  pays for a drained account's rotation and for its strategy-B transactions at two fees, and
  refuses another P256 key and a secp256k1 entry.
- **Use a plain EOA as the sponsor** (no code): the protocol's default VERIFY code approves
  payment if signature entry 1 is the EOA's secp256k1 signature over the canonical hash. It is
  not capped, and nobody else can spend its balance. Its frame costs 3,000 gas.
  [TEST] EELS and Nethermind (`drained_rotation_eoa_sponsored`): a drained account's rotation
  and the new tree's first transaction, both paid by an EOA sponsor, are included on both
  clients with identical gas and state; entry 1 signed by another key, or missing, is
  rejected. Or send the rotation privately to a builder, which avoids the mempool entirely.
- Requiring the recovery VERIFY at frame 0 rules out an expiry frame, which the EIP's mempool
  rules and Nethermind accept only at the front. A public-mempool rotation cannot carry an expiry. The account
  would accept one at frame 1, in the sponsor's place; the signer refuses it (review finding R19).

### Why each rule

| Rule | Without it |
|---|---|
| A separate recovery tree | A compromised operational tree could rotate to the attacker's tree; an exhausted one could not rotate at all |
| `rotate` reads frame 0 | The SENDER frame cannot tell which key approved execution, because VERIFY frames cannot write. Any operational transaction could call `rotate` (`rotate_authorised_by_operational_key`) |
| The recovery path fixes the shape: frame 0, an optional sponsor VERIFY, then `rotate` as the last frame | The recovery approval holds for every later frame. Without the restriction, a recovery signature over `[VERIFY+tag, rotate, transfer]` or `[VERIFY+tag, failing call, transfer]` would let the recovery tree spend like the operational tree, with no rotation (found in review; `recovery_then_rotate_then_payment`, `recovery_then_payment`, `recovery_middle_frame_is_a_payment`). Frame 0, because frames before the recovery VERIFY would run at the account's cost (`recovery_not_frame_0`) |
| A sponsor may pay | A compromised operational key can empty the account in one transaction, and the account cannot receive plain transfers (every call that is not from the entry point or itself reverts). The account could then never pay for its own rotation, so recovery would be blocked (found in the second review; `drained_rotation_unsponsored` rejected, `drained_rotation_sponsored` included) |
| Recovery leaves above a **floor**, not in a fixed window | A compromised operational key can take the nonce of every pending rotation by getting its own transaction included first. Each lost race publishes, and so spends, a recovery leaf. With a fixed number of recovery leaves per rotation, the attacker could exhaust them and lock recovery out for good (found in review). With a floor, each lost race cost one leaf of the recovery tree; since G5 option 3 (`Drec`) it costs none, and the same signature lands at the next nonce (`rotation_after_four_lost_races`, `eels_phase8_g5.py`) |
| The recovery message is `Drec`: no nonce, no fees, slot 0 | Over the canonical hash, every lost race and every fee re-bid was a new message and spent a recovery leaf, so an attacker with more nonces than the recovery tree has leaves could exhaust recovery (Phase 5 review G5). Without slot 0 in it, a rotation signed in one epoch would still be valid after another rotation landed (`NEG_stale_rotation_names_the_retired_tree`, mutant M2). Without the cap, anyone holding the signed rotation could submit it at any fee (`NEG_max_fee_over_the_cap`, mutant M3) |
| The floor rises past the leaf a rotation used | Every recovery leaf signed before a successful rotation (lost races, fee variants) becomes inadmissible, so a leaked or double-signed one cannot rotate again later (`recovery_leaf_reused_after_rotation`) |
| Only the active tree verifies | `FS_Bug_RotKeepsOld`: a leaked retired tree forges transactions |
| `n₀ = n + 1`, and `n ≥ n₀` checked | The new tree's windows must start at its first nonce. The EVM's `sub` wraps, so `n < n₀` must be refused explicitly |
| Retired trees cannot return | A retired tree installed again would reopen, at new windows, leaves it already signed with: a second message on a one-time key |
| The recovery tree cannot be the operational tree | Its leaves would serve both the operational windows and the floor |

### The race, and what it costs

An attacker who holds the operational key and can get transactions included before the
recovery holder's rotation can delay recovery: each time, the rotation's nonce is taken. Since G5
option 3 the owner (or anyone) re-sends the same signed rotation at the next nonce, so no
recovery leaf is spent; each attempt costs the attacker a transaction, and the delay is bounded
by the attacker's remaining nonces. The recovery holder can make the race harder by sending the rotation
privately to a builder. Between the floor and the end of the recovery tree, `2^h_R − floor`
leaves remain: 1,024 at H10.

Before G5 option 3, an attacker with more operational nonces than the recovery tree had leaves
could win every race and exhaust recovery (Phase 5 review, G5): an H10 operational tree serves
256 nonces at `K = 4`, and next to an H5 recovery tree (32 leaves) 32 lost races left recovery
with no leaf and the attacker with 222 nonces. Re-bidding made it worse, because the canonical
hash covered the fees. Now [TEST] EELS (`eels_phase8_g5.py`) and Nethermind (`nethermind_g5.py
cases`): the same 32 lost races cost one recovery leaf, and the rotation lands at nonce 33 with
leaf 0; a re-bid keeps the leaf and the bytes. On Nethermind's pool the owner's re-bids, all with
leaf 0 and identical bytes, replace the attacker's pending transaction and are replaced by it in
turn (`nethermind_g5.py race`). [MC] at small bounds: `tla/RecoveryDrec.tla` (`RD_NonceFree*`).
`pqaa keygen --frame-k 1` is accepted, but a K = 1 key signs outside this account's windows
(case `K1_key_leaf_outside_the_K4_window`).

**The recovery VERIFY refuses a rotation whose `rotate` would fail** (finding G5-R, fixed by
option 1, `docs/phase8-g5r-design.md`). Under `Drec` a rotation ends its epoch only by changing
slot 0, so a rotation included with a failing `rotate` frame could be replayed at every later
nonce, each copy taking a nonce and the fee. The recovery VERIFY therefore makes `rotate`'s
checks in advance, through the one function both use (`check_new_key`): the key format, and an
`I` that is not the current, the recovery or a retired tree's. It also requires the `rotate`
frame's limits to cover `rotate`:

| Limit | Required | Measured [TEST] EELS `52ca492` |
|---|---|---|
| execution gas (`FRAMEPARAM 0x01`) | ≥ 58,000 (`rotate_exec_min()`) | `rotate` uses 57,926, R and RB, first or later rotation |
| state gas (`FRAMEPARAM 0x09`) | ≥ 97,920 × (1 + [n₀ = 0] + [floor = 0]) | 293,760 first rotation, 195,840 with n₀ set at deployment, 97,920 later |

Such a rotation is not included: it takes no nonce and no fee, and an owner error costs only
the recovery leaf it was signed with. `frame/eels_phase8_g5r.py` (38 cases) has each refusal at
its boundary with a control; `frame/eels_phase8_g5_replay.py` the G5-R reproduction, now
refused at every nonce. **Assumption A-GAS:** the two constants match the fork's gas schedule.
The accounts cannot be upgraded; a repricing that raised `rotate`'s cost above them would let
VERIFY accept a rotation whose `rotate` then runs out of gas, and G5-R would reopen. The 58,000
also relies on the transaction-wide warm set (EIP-2929): the recovery VERIFY reads slots 0, 2,
3, 5 and the new key's retired-tree slot, so `rotate` finds them warm. [TEST] EELS: mutants that
drop a precheck, and with it one of those reads, run `rotate` out of gas at 58,000; Nethermind
must agree (`rotate_frame_at_exact_limits` and `later_rotation_at_exact_limits` are sent to it
by `nethermind_run.py rotation`).

**Contract deployment only.** A-GAS also assumes R and RB are deployed as contracts. As the target
of an EIP-7702 delegation, an account's calls cost 100 more gas, so `rotate` needs 58,026 and the
precheck at 58,000 would let G5-R back in (independent review finding R4). Delegated deployment is
out of scope (decided 2026-12-07). The margin over the measured 57,926 is 74 gas: any repricing
above it reopens G5-R as well.

Leaves below the floor are dead on chain, so the recovery key store raises its `next` to the
floor before signing (`frame-sign --recovery-floor F`), and burns them with `frame-sync
--recovery-floor F`. Both refuse to burn unused leaves unless `--skip-leaves N` gives their exact
number. A store that signed every rotation is already at or above the floor, and burns none.

## What only the signer and the wallet can do

- **Finality.** A rotation that a reorg removes leaves the old tree active on that fork. Do not
  discard, publish or stop protecting the old tree's secret until the rotation is final
  (`FS_Bug_LeakBeforeFinal`). After the rotation is final, the old tree authorises nothing.
- **Fresh trees.** The account refuses the current, the recovery and every retired operational
  tree. Fresh trees from `pqaa keygen` have random `I`.
- **Durable recovery state.** The recovery key is a stateful signer like any other. `pqaa` keeps
  it in the key store with `keygen --recovery` (below). A recovery leaf signed for a rotation
  that never lands is spent, just like an operational leaf.
- **Capacity.** The recovery tree serves at most `2^h_R` rotations, fewer if races or fee
  variants spend leaves. The recovery tree itself cannot be replaced in this version.

## Evidence

| Claim | Evidence |
|---|---|
| Operate, rotate, operate with the new tree, refuse the old one, rotate again with the next recovery leaf | [TEST] EELS `lifecycle`: 10 transactions in one block, including the retired tree at its own window and in the new tree's window, and the rotation replayed |
| Only the recovery tree rotates | [TEST] EELS: the operational key calling `rotate` (frame fails, state unchanged), the tag signed by the operational or an unrelated tree (rejected), the recovery tree on the operational path (rejected), a DEFAULT-mode frame calling `rotate` (fails) |
| The recovery path authorises a rotation and nothing else | [TEST] EELS: value on the `rotate` frame, a payment frame after `rotate`, a second `rotate`, a payment instead of `rotate`, the recovery VERIFY as the last frame or after a DEFAULT frame, a payment or a VERIFY on the account itself between the recovery VERIFY and `rotate`, two sponsor frames, `rotate` data of 67 or 69 bytes, a wrong selector, wrong or 1-byte VERIFY data: all rejected (VERIFY reverts, so the transaction is invalid) |
| A drained account can still recover | [TEST] EELS, balance 0: the unsponsored rotation rejected; the sponsored rotation included and installs T1; T1's unsponsored transaction rejected and its sponsored one included. End to end: `pqaa` signs a sponsored rotation T1 → T2 for the drained account, and EELS includes it |
| Recovery leaves: any leaf at or above the floor; a rotation raises the floor past its leaf | [TEST] EELS: leaf 20 at floor 0 (floor becomes 21), leaf 5 at floor 5 included; leaf 4 at floor 5 rejected; leaf 0 reused after the rotation that used it rejected |
| A compromised operational key cannot lock recovery out (G5, fixed by option 3) | [TEST] EELS `rotation_after_four_lost_races`: four times, an operational transaction takes the nonce of a pending rotation; the same rotation signature, recovery leaf 0, is included at the fifth nonce. G5: `eels_phase8_g5.py` and `nethermind_g5.py` (above): 32 lost races, one leaf. G5-R (fixed by option 1, above): `eels_phase8_g5_replay.py`, `eels_phase8_g5r.py` |
| `rotate` accepts only valid, fresh keys | [TEST] EELS: the recovery tree, the current tree, a retired tree (T0 → T1 → T0), `lmsType` 4 and 10, `otsType` 5, low bytes set, zero root: refused by the recovery VERIFY (not included, no nonce taken); `rotate` keeps the same checks |
| The new tree's windows start at `n₀`; `n ≥ n₀` | [TEST] EELS: the new tree before its rotation and above its first window rejected; `n < n₀` (tampered storage) rejected |
| Cross-client | [TEST] Nethermind `master-71667a0`: all 45 cases (68 transactions, 31 included), each from its own account. Every transaction's outcome, every frame's status, execution gas and state gas, the `Rotated` events, and the account's storage and nonce afterwards equal EELS (`nethermind_run.py rotation`) |
| Rust signer | [TEST] `rust/tests/frame_rotation.rs` (6 tests: leaves from the floor, one purpose per key, persistence, a tampered purpose never reuses a leaf, `rotate` data layout, rotation shape). End to end on EELS (`rust_signer_e2e.py` §8): the three keys, the rotation and the first transaction of the new tree, all from `pqaa`; the signer refusing a rotation with a frame after it; a sponsored rotation of the drained account; an EOA-sponsored rotation and the new tree's first transaction, with `pqaa frame-hash` equal to EELS over the EOA's secp256k1 entry (also an EELS hash vector, `rotation_eoa_sponsor_elided_secp`) |
| Independent review | Two adversarial reviews. The first found lockout by racing and recovery approving more than a rotation; the second, of the fixed version, confirmed both fixes against EELS and found that draining the account blocked recovery (fixed by the sponsor slot), and that frames before the recovery VERIFY ran at the account's cost (fixed by requiring frame 0). A third review, of the sponsor slot and the frame-0 rule, found that the sponsor gains no authority (its frame is static; it cannot approve execution; it cannot alter what `rotate` writes), that the sponsor is bound by the signature hash, and that every flag combination is either refused or harmless. It found mempool liveness limits that depend on the sponsor (above) and that the `rotate` frame's value was unchecked (now required to be 0). No review found a way to rotate without the recovery key, revive a retired tree, reuse a recovery leaf below the floor, or approve as another sender |
| Safety of rotation in the abstract | [MC] `tla/FrameSigner.tla`: `FS_Bug_RotKeepsOld`, `FS_Bug_LeakBeforeFinal`, `FS_Live_Rot` (`tla/README.md` §8). The model assumes the recovery key is never forged (C3) and does not model recovery leaves, the floor, or the retired-tree record |

The cases are in `eels_rotation.py` (`results/eels-rotation.csv`).

## Cost

The S1 fix (Phase 8) added **59 gas** to every VERIFY frame: with one signature entry the check is one `TXPARAM` and an empty loop; each further entry adds two `SIGPARAM`s (`results/2026-12-06-07e5da3/`). The figures below include it: the reference outputs were regenerated with G5 option 3 (`results/2026-12-06-b9d64a6/`; before: 87,642 / 89,856 / +2,214 / 63,776).

EELS, `results/eels-rotation-gas.csv`:

| | H5/W2 | H10/W4 |
|---|---|---|
| Operational VERIFY, `PqaaFrameAccount` (same signature) | 87,701 | 150,073 |
| Operational VERIFY, `PqaaFrameAccountR` | 89,941 | 152,313 |
| Overhead | **+2,240** (the cold `SLOAD` of `n₀`, the check, and the size dispatch) | **+2,240** |
| Rotate frame, execution gas | 57,926 (the recovery VERIFY reads slot 0 for `Drec`, and slot 2 and the new key's retired-tree slot for the G5-R prechecks, so `rotate`'s accesses to them are warm; 61,776 before G5-R) | 57,926 |
| Rotate frame, state gas: first rotation | 293,760 | 293,760 |
| Rotate frame, state gas: later rotations | 97,920 | 97,920 |

The recovery VERIFY row of `eels-rotation-gas.csv` (102,591 and 172,973) is one sample. The G5-R prechecks added
4,963 to it (97,628 and 168,010 before, for the same transaction and so the same message), and took 3,850 from
`rotate`: +1,113 per rotation. Like every
LMS VERIFY, its cost depends on the signed message through the Winternitz chain lengths, and a
rotation signs a different message from an operational transaction. Both paths read three
storage slots; the recovery path also reads the shape of the transaction (the frame count, and
the mode, target, length and selector of the last frame), compares the tag and the cap, reads
slot 0 and computes `Drec`.

Under EIP-8037 a new storage slot costs 97,920 state gas. A first rotation creates three: `n₀`,
the floor and one retired-tree record. Later rotations create only the record. The record is
the price of refusing retired trees on chain. Without it the account would rely on the wallet
alone for that.

## Using it

```sh
pqaa keygen --dir OP0 --lms H5 --ots W2 --frame-k 4                 # operational, n0 = 0
pqaa keygen --dir REC --lms H10 --ots W4 --recovery                 # recovery
# … operate with OP0 (frame-sign --tx) …
pqaa keygen --dir OP1 --lms H5 --ots W2 --frame-k 4 --frame-n0-at-first-signature  # n0 not known yet
pqaa frame-rotate-data --dir OP1                                    # the rotate() call data
pqaa frame-sign --dir REC --recovery-floor F --retiring-key K0 --tx rotation.json
                                                  # F = the account's slot 5, K0 = its slot 0
pqaa frame-sync --dir REC --recovery-floor F'                       # F' = slot 5 once final
# once the rotation is final: its receipt (or its Rotated log), e.g. cast receipt --json
# N = a finalized block's number at or above the receipt's; then B = the chain's block at the receipt's height,
# e.g. cast block --json HEIGHT
pqaa frame-sign --dir OP1 --rotated-log receipt.json --rotation-block B.json --finalized-block N --tx next.json
                                                  # binds OP1's n0 from the log
```

`frame-sign --recovery-floor` signs the rotation's `Drec` and refuses, before using a leaf, a
transaction that is not one of the two rotation shapes above, a recovery frame that is not
`RECOVERY_TAG ‖ cap` (so the 32-byte form of before), `maxFee` above the cap, and an `ARBITRARY`
entry after entry 0. Since review finding R1 (`docs/phase8-r1-design.md`) it also refuses what
the recovery VERIFY refuses and the signer can see: a new key `check_new_key` rejects or whose
`I` is the retiring or the recovery key's, a rotate frame below 58,000 execution gas or below
97,920 × (2 + [F = 0]) state gas (the account may need one slot less: the signer cannot see
n0), approval flags no payer can satisfy, a malformed `--retiring-key`, and `--n0`. Since R16 it also
refuses what the protocol rejects before execution (the gas cap, blob hashes, value on a VERIFY frame, a sponsor that
approves execution). Since R20 it refuses a frame 0 with
less execution gas than its VERIFY uses (table below). The same rotation sent again at another nonce or fee, after a lost race or
for a re-bid, is the same `Drec`: the store returns the same leaf and bytes (`reused`). There
is no `--sig-hash` form for a recovery key: a raw hash cannot be checked against the shape.
`Drec` holds each frame's resolved target, so a relayer can write an empty target as the sender's
address, or the reverse: the signature stays valid and the transaction hash changes. Nothing the
account or a frame sees changes; track a rotation by its `Rotated` event, not by its hash (review
finding R9, `docs/phase8-r8-r12-notes.md`). A
recovery key refuses `frame-sign` without `--recovery-floor`, and an operational key refuses
`--recovery-floor`.

**Gas for the recovery VERIFY (review finding R20).** The cost changes with every signature, and the gas limit is
signed. The signer computes it for the leaf it is about to use and refuses less. These amounts are enough for any
signature, without a sponsor; with a sponsor paying by a secp256k1 entry, add 660:

| | W1 | W2 | W4 | W8 |
|---|---|---|---|---|
| H5 | 146,049 | 153,947 | 298,912 | 2,274,517 |
| H10 | 148,444 | 156,337 | 301,300 | 2,276,904 |
| H15 | 150,840 | 158,728 | 303,688 | 2,279,290 |
| H20 | 153,236 | 161,119 | 306,076 | 2,281,677 |
| H25 | 155,632 | 163,509 | 308,464 | 2,284,064 |

W4's worst case does not fit Nethermind's default pool limit of 300,000 with a sponsor's share, but no real signature
comes near it: over 4,000 random digests H10/W4 needed at most 206,000. So 280,000 is enough in practice; if the signer
does refuse, change the gas or the cap slightly and try again. A refusal uses no leaf.

**Abandoning a signed rotation.** A rotation, once signed and broadcast, is a bearer
authorisation: anyone can submit it at any nonce and any fee up to its cap until a rotation
lands. The owner can withdraw it only by landing a different rotation, which ends the epoch.

**Where the rotation lands (Phase 5 review G4, fixed in Phase 8 by G4-a).** The new key is
inside the signed rotation, so it is generated before anyone knows the nonce the rotation lands
at, and with a lost race or a reorg that nonce changes. Generate it with
`--frame-n0-at-first-signature`: its `n₀` is then unbound. Once the rotation is final, pass its
`Rotated` log, or its receipt, to the new key's first `frame-sign --tx T --rotated-log FILE`. The
signer requires exactly one `Rotated` log that names the key's word and root and comes from `T`'s
sender, and takes `n₀` from its `n0` topic (review finding R3, `docs/phase8-r3-design.md`: a bare
number bound before, and the easy off-by-one, the rotation's own nonce, lost the key). That
signature binds `n₀`, durably and in the same write as its leaf, and the key refuses any other
value from then on. Since review finding R14 the signer also requires the chain's block at the log's height, with the
log's block hash, and a finalized block number at or above it. `--n0` never binds: an unbound key refuses it, and a bound key, like one
generated with `--frame-n0 N` (bound at keygen), checks it, or `--rotated-log`, against its `n₀`
and refuses a mismatch before using a leaf. Binding before the rotation
is final risks a reorg that moves it, after which the key is in today's G4 state: its signatures
fall outside the account's window and are rejected (no leaf is reused) and the way out is another
rotation (`frame/results/nethermind-engine/rust-signer.json`, C4). Design and model:
`docs/phase8-g1-g4-design.md` §2, `tla/RotationBind.tla` (PR #58).

## Strategy B: `PqaaFrameAccountRB`

`yul/PqaaFrameAccountRB.yul` is this account with strategy B (`STRATEGY_B.md`) on the
**operational** path. The recovery path and `rotate` are R's.

| VERIFY data | Path | Signed message | Leaves |
|---|---|---|---|
| `RECOVERY_TAG ‖ cap` (64 bytes) | recovery, exactly as above; `max_fee ≤ cap` | `Drec` | `q ≥ floor` |
| 32 bytes | operational; the data is the fee cap, `max_fee ≤ cap` | `D`, the fee-agnostic digest | `[K(n − n₀), K(n − n₀) + K)` |
| anything else | — | — | reverts |

The paths are told apart by the data's size, so every 32-byte cap is usable, including one equal
to `RECOVERY_TAG` (before G5 option 3 such a cap was routed to recovery, and the Rust signer
refused it). A sponsored operational transaction from a zero-balance account must carry
no value: Nethermind's pool refuses one whose value exceeds the sender's balance, though EELS
includes it with that frame failing (found while testing).

**Evidence.**
- [TEST] EELS, `eels_rotation_b.py`, 43 cases (`results/eels-rotation-b.csv`):
  - a lifecycle under B with two rotations;
  - fee variants that share a leaf and a signature (identical bytes), and a fee over the cap;
  - the two messages not mixing (a canonical-hash signature on the operational path, a `D`
    signature on the recovery path, which verifies `Drec`);
  - empty data, a cap equal to the tag (an ordinary cap), the old 32-byte recovery frame
    refused, and the inherited recovery rules;
  - a drained account recovered through an EOA sponsor, `SigSponsor` and `P256Sponsor`, then
    operated through an EOA sponsor;
  - `D` v2 on RB and on `PqaaFrameAccountB`: operational transactions of a drained account paid
    by an EOA sponsor, `SigSponsor` and `P256Sponsor`, at two fees with the same LMS bytes; an
    unused secp256k1 or P256 entry's signer swapped after signing (rejected) and its control;
  - `P256Sponsor` refusing another P256 key and a secp256k1 entry.
- [TEST] Nethermind: the same 43 cases (55 transactions, 38 included) agree with EELS on every
  outcome, frame status, gas, event and final state (`nethermind_run.py rotation --strategy b`).
  On one earlier run the node's first transaction after start-up was refused with
  "validation-prefix simulation timed out", and the rest of that case followed from it; a
  rerun on a fresh node agreed throughout. The time limit is a pool setting, not a rule of the
  transaction.
- [TEST] Rust end to end (`rust_signer_e2e.py` §10): in one block, `frame-sign --strategy b`
  for T0, a `--recovery-floor` rotation, `--strategy b` for T1, and an EOA-sponsored
  `--strategy b` for T1; fee variants re-sign their leaf; a cap equal to the tag is an ordinary
  cap since G5 option 3, and the signer signs it.
- **Cost.** An operational VERIFY costs 2,230 gas more than on `PqaaFrameAccountB` (93,844 →
  96,074 at H5/W2, 179,445 → 181,675 at H10/W4, same `D` and leaf;
  `results/eels-rotation-b-gas.csv`): the `n₀` read and the size dispatch. Before G5 option 3
  it was 2,309 (a tag comparison); both accounts also carry S1's 59 gas.
- **Independent review** (of the combination; the parts were reviewed before). It found no
  Critical, High or Medium issue, and recompiled the account to the committed bytecode. It
  checked that:
  - a signature for one path is never accepted on the other (different keys, and messages
    with distinct, injective preimages);
  - the operational key cannot pass `rotate`'s frame-0 check (the routing depends only on
    frame 0's data, and a failing VERIFY invalidates the transaction);
  - every self-call still ends in `rotate`;
  - `D`'s words, the frame-data hashing area, the signature and the verifier's scratch do not
    overlap;
  - the recovery path enforces everything R's does;
  - the window and the floor behave as in R.

  Its informational notes are inherited from R or B:
  - **Deployment must keep the recovery `I` different from the initial operational `I`.**
    Nothing on chain checks the initial state. Under RB the two paths sign *different
    messages*, so a shared tree would sign `D` and the canonical hash with the same leaf:
    one-time-key reuse.
  - A tree must back one account only. `D` binds the sender, so a signature is never accepted
    by another account, but the accounts' windows would overlap in the signer.
  - Others can set what `D` leaves out: the priority fee up to the cap, and an empty versus an
    explicit sender target (`STRATEGY_B.md`). `ARBITRARY` entries after entry 0, whose bytes
    `D` also leaves out, are refused on the operational path (Phase 8, S1 and S1b).
  - Large frame data raises the operational VERIFY's gas: `D` hashes every frame's data
    inside VERIFY. The VERIFY gas limit is in `D`, so the signer must budget for it.

## Open

- Not audited. Three independent reviews; the value-0 check added after the third has not been
  reviewed.
- The recovery tree cannot itself be rotated. Its capacity bounds the number of rotations.
- An attacker with the operational key can delay recovery by racing it (above), at the cost of
  one recovery leaf per attempt. A rotation sent privately to a builder avoids the race.
- A drained account needs a sponsor that will pay for its rotation. The test sponsor approves
  payment for anyone, which is fine in EELS but blockable in Nethermind's public mempool (see
  "Choosing a sponsor"). An EOA sponsor is not capped and works on EELS and Nethermind; a contract
  sponsor that checks its authoriser's signature works too, but holds one pending transaction
  at a time. `SigSponsor` and `P256Sponsor` are test contracts: they have no spending limit,
  no key rotation of their own and no replay protection beyond the sponsored transaction's
  nonce.
- `PqaaFrameAccountRB` (above) has had one independent review, of the account with `D` v1.
  `D` v2 has had its own review (`STRATEGY_B.md`, "Open").
- Recovery leaves and the floor are not in the TLA+ model. The model assumes the recovery key is
  safe (C3).
- **Later EIP-8141 revisions** (update, 2026-12-08). The account is built for EIP-8141 at
  `dc5d5fa6`.
  - It verifies signature entry 0 with `SIGDATACOPY`, which `7188434f` removes along with the
    signature list. It does not run on later revisions as written.
  - **Keyed nonces (EIP-8250; `nonce_keys` reserved at `d44d2fd4`).** The operational window
    `[K(n − n₀), K(n − n₀) + K)` assumes each nonce value is consumed once. On RB, so does
    strategy B's `D`. Both would need the account to refuse non-empty `nonce_keys`, a check
    that needs EIP-8250's `TXPARAM(0x0D)` and so belongs in an EIP-8250 version of the account
    (`README.md` Caveats, `docs/threat-model.md` T16).
  - `Drec` already omits the nonce. It is bound to slot 0, which the first included rotation
    changes, so its recovery path does not depend on the nonce.
