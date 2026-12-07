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
sender) verifies signature entry 0, an `ARBITRARY` entry over the canonical signature hash. It
takes one of two paths, chosen by the frame's data:

| VERIFY data | Path | Key | Admissible leaves | Also required |
|---|---|---|---|---|
| empty | operational | slots 0, 1 | `[K(n − n₀), K(n − n₀) + K)`, `n` the transaction nonce | `n ≥ n₀` |
| `RECOVERY_TAG` (32 bytes) | recovery | slots 3, 4 | `q ≥ floor` | this is frame 0; the last frame is a SENDER frame calling the account with 68 bytes, the `rotate` selector and value 0; between them at most one VERIFY frame on **another** account (a sponsor) |
| anything else | — | — | — | reverts |

`RECOVERY_TAG = keccak256("PQAA frame account: recovery approval, v1")`. The canonical signature
hash covers every frame's data, so the tag and the rotation's arguments are signed. `K = 4`.

A **SENDER frame calling the account** (caller = the account itself) accepts only
`rotate(bytes32 key, bytes32 root)`, exactly 68 bytes, only as the last frame, and only if
frame 0 is a VERIFY frame on the account whose data is `RECOVERY_TAG`. A VERIFY frame that
fails invalidates the whole transaction (EELS `process_frames`), so frame 0 ran the recovery
path: the recovery tree signed this transaction, including `key` and `root`. `rotate` then:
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
frame 0  VERIFY  target = sender, flags = 3, data = RECOVERY_TAG    (a recovery leaf >= floor)
frame 1  SENDER  target = sender, data = rotate(newKey, newRoot)    (state gas: see Cost)

frame 0  VERIFY  target = sender, flags = 2, data = RECOVERY_TAG    (approves execution only)
frame 1  VERIFY  target = a sponsor, flags = 1                      (the sponsor pays)
frame 2  SENDER  target = sender, data = rotate(newKey, newRoot)
```

A sponsor's VERIFY frame runs with the entry point as caller and can approve only payment:
execution approval requires the frame's target to be the sender (EELS `attempt_approval`). It
carries no authority over the account. The canonical hash covers it, so the recovery key signs
which sponsor pays.

**Node limits.** Nethermind's mempool refuses a frame transaction whose VERIFY frames together
budget more than `FrameTxMaxVerifyGas`, 300,000 gas by default (a propagation rule, not
validity). A sponsored rotation must split that budget; the tests use 280,000 for the recovery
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
- Requiring the recovery VERIFY at frame 0 rules out an expiry frame, which Nethermind accepts
  only at index 0. A public-mempool rotation cannot carry an expiry.

### Why each rule

| Rule | Without it |
|---|---|
| A separate recovery tree | A compromised operational tree could rotate to the attacker's tree; an exhausted one could not rotate at all |
| `rotate` reads frame 0 | The SENDER frame cannot tell which key approved execution, because VERIFY frames cannot write. Any operational transaction could call `rotate` (`rotate_authorised_by_operational_key`) |
| The recovery path fixes the shape: frame 0, an optional sponsor VERIFY, then `rotate` as the last frame | The recovery approval holds for every later frame. Without the restriction, a recovery signature over `[VERIFY+tag, rotate, transfer]` or `[VERIFY+tag, failing call, transfer]` would let the recovery tree spend like the operational tree, with no rotation (found in review; `recovery_then_rotate_then_payment`, `recovery_then_payment`, `recovery_middle_frame_is_a_payment`). Frame 0, because frames before the recovery VERIFY would run at the account's cost (`recovery_not_frame_0`) |
| A sponsor may pay | A compromised operational key can empty the account in one transaction, and the account cannot receive plain transfers (every call that is not from the entry point or itself reverts). The account could then never pay for its own rotation, so recovery would be blocked (found in the second review; `drained_rotation_unsponsored` rejected, `drained_rotation_sponsored` included) |
| Recovery leaves above a **floor**, not in a fixed window | A compromised operational key can take the nonce of every pending rotation by getting its own transaction included first. Each lost race publishes, and so spends, a recovery leaf. With a fixed number of recovery leaves per rotation, the attacker could exhaust them and lock recovery out for good (found in review). With a floor, each lost race costs one leaf of the recovery tree, and the next rotation simply uses the next leaf (`rotation_after_four_lost_races`) |
| The floor rises past the leaf a rotation used | Every recovery leaf signed before a successful rotation (lost races, fee variants) becomes inadmissible, so a leaked or double-signed one cannot rotate again later (`recovery_leaf_reused_after_rotation`) |
| Only the active tree verifies | `FS_Bug_RotKeepsOld`: a leaked retired tree forges transactions |
| `n₀ = n + 1`, and `n ≥ n₀` checked | The new tree's windows must start at its first nonce. The EVM's `sub` wraps, so `n < n₀` must be refused explicitly |
| Retired trees cannot return | A retired tree installed again would reopen, at new windows, leaves it already signed with: a second message on a one-time key |
| The recovery tree cannot be the operational tree | Its leaves would serve both the operational windows and the floor |

### The race, and what it costs

An attacker who holds the operational key and can get transactions included before the
recovery holder's rotation can delay recovery: each time, the rotation's nonce is taken and its
recovery leaf is spent. It cannot stop recovery while recovery leaves remain, and each attempt
costs it a transaction. The recovery holder can make the race harder by sending the rotation
privately to a builder. Between the floor and the end of the recovery tree, `2^h_R − floor`
leaves remain: 1,024 at H10.

An attacker with more operational nonces than the recovery tree has leaves can win every race and
exhaust recovery (Phase 5 review, G5). This account fixes `K = 4`, so an H10 operational tree
serves 256 nonces; next to an H5 recovery tree (32 leaves), 32 lost races leave recovery with no
leaf and the attacker with 222 nonces [TEST] EELS and Nethermind (`eels_phase8_g5.py`,
`nethermind_g5.py cases`). `pqaa keygen --frame-k 1` is accepted, but a K = 1 key signs outside
this account's windows (case `K1_key_leaf_outside_the_K4_window`).

Re-bidding makes it worse. The canonical hash covers the fees, so every fee bump of a pending
rotation is a new message and needs a new recovery leaf, while the attacker re-bids with the
leaf it already used. On Nethermind's pool, each higher bid replaces the pending one, both ways
[TEST] (`nethermind_g5.py race`). The sizing rule `2^h_R − floor > 2^h_op / K` therefore holds
only if the owner never re-bids; with up to `B` bids per nonce it becomes
`2^h_R − floor > B · 2^h_op / K` ([MC] at small bounds, `tla/RecoveryRace.tla`). Nothing
enforces either yet.

A rotation whose `rotate` frame fails (an invalid or retired key, out of gas) is still included:
the payment approval in a VERIFY frame takes the nonce and the fee. The floor does not move, so
its recovery leaf stays above the floor until the next successful rotation retires it. That leaf
cannot be used again: its signature commits to the nonce the failed rotation consumed, and the
key store never signs a leaf twice.

Leaves below the floor are dead on chain, so the recovery key store raises its `next` to the
floor before signing (`frame-sign --recovery-floor F`), and burns them with `frame-sync
--recovery-floor F`.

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
| A compromised operational key cannot lock recovery out **while recovery leaves remain**. With more operational nonces than recovery leaves, it can (G5) | [TEST] EELS `rotation_after_four_lost_races`: four times, an operational transaction takes the nonce of a pending rotation signed with recovery leaves 0–3; the fifth rotation, with leaf 4, is included. G5: `eels_phase8_g5.py` and `nethermind_g5.py` (above) |
| `rotate` accepts only valid, fresh keys | [TEST] EELS: the recovery tree, the current tree, a retired tree (T0 → T1 → T0), `lmsType` 4 and 10, `otsType` 5, low bytes set, zero root: the frame fails and nothing changes |
| The new tree's windows start at `n₀`; `n ≥ n₀` | [TEST] EELS: the new tree before its rotation and above its first window rejected; `n < n₀` (tampered storage) rejected |
| Cross-client | [TEST] Nethermind `master-71667a0`: all 43 cases (66 transactions, 31 included), each from its own account. Every transaction's outcome, every frame's status, execution gas and state gas, the `Rotated` events, and the account's storage and nonce afterwards equal EELS (`nethermind_run.py rotation`) |
| Rust signer | [TEST] `rust/tests/frame_rotation.rs` (6 tests: leaves from the floor, one purpose per key, persistence, a tampered purpose never reuses a leaf, `rotate` data layout, rotation shape). End to end on EELS (`rust_signer_e2e.py` §8): the three keys, the rotation and the first transaction of the new tree, all from `pqaa`; the signer refusing a rotation with a frame after it; a sponsored rotation of the drained account; an EOA-sponsored rotation and the new tree's first transaction, with `pqaa frame-hash` equal to EELS over the EOA's secp256k1 entry (also an EELS hash vector, `rotation_eoa_sponsor_elided_secp`) |
| Independent review | Two adversarial reviews. The first found lockout by racing and recovery approving more than a rotation; the second, of the fixed version, confirmed both fixes against EELS and found that draining the account blocked recovery (fixed by the sponsor slot), and that frames before the recovery VERIFY ran at the account's cost (fixed by requiring frame 0). A third review, of the sponsor slot and the frame-0 rule, found that the sponsor gains no authority (its frame is static; it cannot approve execution; it cannot alter what `rotate` writes), that the sponsor is bound by the signature hash, and that every flag combination is either refused or harmless. It found mempool liveness limits that depend on the sponsor (above) and that the `rotate` frame's value was unchecked (now required to be 0). No review found a way to rotate without the recovery key, revive a retired tree, reuse a recovery leaf below the floor, or approve as another sender |
| Safety of rotation in the abstract | [MC] `tla/FrameSigner.tla`: `FS_Bug_RotKeepsOld`, `FS_Bug_LeakBeforeFinal`, `FS_Live_Rot` (`tla/README.md` §8). The model assumes the recovery key is never forged (C3) and does not model recovery leaves, the floor, or the retired-tree record |

The cases are in `eels_rotation.py` (`results/eels-rotation.csv`).

## Cost

**Since the S1 fix (Phase 8)** every VERIFY frame costs **59 gas more** than the figures below, which were measured before it and are kept as the reference output. With one signature entry the check is one `TXPARAM` and an empty loop; each further entry adds two `SIGPARAM`s. Measured: `results/2026-12-06-07e5da3/`.

EELS, `results/eels-rotation-gas.csv`:

| | H5/W2 | H10/W4 |
|---|---|---|
| Operational VERIFY, `PqaaFrameAccount` (same signature) | 87,642 | 150,014 |
| Operational VERIFY, `PqaaFrameAccountR` | 89,856 | 152,228 |
| Overhead | **+2,214** (the cold `SLOAD` of `n₀` and the check) | **+2,214** |
| Rotate frame, execution gas | 63,776 | 63,776 |
| Rotate frame, state gas: first rotation | 293,760 | 293,760 |
| Rotate frame, state gas: later rotations | 97,920 | 97,920 |

The recovery VERIFY row of `eels-rotation-gas.csv` (90,859 and 180,465) is one sample. Like every
LMS VERIFY, its cost depends on the signed message through the Winternitz chain lengths, and a
rotation signs a different message from an operational transaction. Both paths read three
storage slots; the recovery path also reads the shape of the transaction (the frame count, and
the mode, target, length and selector of the last frame) and compares the tag.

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
pqaa frame-sign --dir REC --recovery-floor F --tx rotation.json     # F = the account's slot 5
pqaa frame-sync --dir REC --recovery-floor F'                       # F' = slot 5 once final
# once the rotation is final: n0 = slot 2 (or the Rotated event's n0)
pqaa frame-sign --dir OP1 --n0 N0 --tx next.json                    # binds OP1's n0 to N0
```

`frame-sign --recovery-floor` refuses a transaction that is not one of the two rotation shapes
above. A recovery key refuses `frame-sign`
without `--recovery-floor`, and an operational key refuses `--recovery-floor`.

**Where the rotation lands (Phase 5 review G4, fixed in Phase 8 by G4-a).** The new key is
inside the signed rotation, so it is generated before anyone knows the nonce the rotation lands
at, and with a lost race or a reorg that nonce changes. Generate it with
`--frame-n0-at-first-signature`: its `n₀` is then unbound. Once the rotation is final, read the
account's `n₀` (storage slot 2, or the `Rotated` event) and pass it to the new key's first
`frame-sign --n0`. That signature binds `n₀`, durably and in the same write as its leaf, and the
key refuses any other value from then on. A key generated with `--frame-n0 N` (bound at keygen)
checks `--n0` against `N` and refuses a mismatch before using a leaf. Binding before the rotation
is final risks a reorg that moves it, after which the key is in today's G4 state: its signatures
fall outside the account's window and are rejected (no leaf is reused) and the way out is another
rotation (`frame/results/nethermind-engine/rust-signer.json`, C4). Design and model:
`docs/phase8-g1-g4-design.md` §2, `tla/RotationBind.tla` (PR #58).

## Strategy B: `PqaaFrameAccountRB`

`yul/PqaaFrameAccountRB.yul` is this account with strategy B (`STRATEGY_B.md`) on the
**operational** path. The recovery path and `rotate` are unchanged.

| VERIFY data | Path | Signed message | Leaves |
|---|---|---|---|
| `RECOVERY_TAG` | recovery, exactly as above | the canonical signature hash | `q ≥ floor` |
| any other 32 bytes | operational; the data is the fee cap, `max_fee ≤ cap` | `D`, the fee-agnostic digest | `[K(n − n₀), K(n − n₀) + K)` |
| anything else | — | — | reverts |

**Why the recovery path stays on the canonical hash.** Rotations are rare, so fee bumps costing
recovery leaves matter little, and keeping the recovery path byte-for-byte R's keeps its
review. (`D` v1 refused protocol-validated entries, which would also have shut out the EOA
sponsor and `SigSponsor`; `D` v2 accepts them on the operational path.)

**What that costs.** A cap equal to
`RECOVERY_TAG` (about 1.1 × 10⁷⁷ wei) is routed to recovery and is therefore unusable; the Rust
signer refuses it. A sponsored operational transaction from a zero-balance account must carry
no value: Nethermind's pool refuses one whose value exceeds the sender's balance, though EELS
includes it with that frame failing (found while testing).

**Evidence.**
- [TEST] EELS, `eels_rotation_b.py`, 42 cases (`results/eels-rotation-b.csv`):
  - a lifecycle under B with two rotations;
  - fee variants that share a leaf and a signature (identical bytes), and a fee over the cap;
  - the two messages not mixing (a canonical-hash signature on the operational path, a `D`
    signature on the recovery path);
  - empty data, a cap equal to the tag, and the inherited recovery rules;
  - a drained account recovered through an EOA sponsor, `SigSponsor` and `P256Sponsor`, then
    operated through an EOA sponsor;
  - `D` v2 on RB and on `PqaaFrameAccountB`: operational transactions of a drained account paid
    by an EOA sponsor, `SigSponsor` and `P256Sponsor`, at two fees with the same LMS bytes; an
    unused secp256k1 or P256 entry's signer swapped after signing (rejected) and its control;
  - `P256Sponsor` refusing another P256 key and a secp256k1 entry.
- [TEST] Nethermind: the same 42 cases (54 transactions, 37 included) agree with EELS on every
  outcome, frame status, gas, event and final state (`nethermind_run.py rotation --strategy b`).
  On one earlier run the node's first transaction after start-up was refused with
  "validation-prefix simulation timed out", and the rest of that case followed from it; a
  rerun on a fresh node agreed throughout. The time limit is a pool setting, not a rule of the
  transaction.
- [TEST] Rust end to end (`rust_signer_e2e.py` §10): in one block, `frame-sign --strategy b`
  for T0, a `--recovery-floor` rotation, `--strategy b` for T1, and an EOA-sponsored
  `--strategy b` for T1; fee variants re-sign their leaf; a cap equal to the tag is refused by
  the signer.
- **Cost.** An operational VERIFY costs 2,309 gas more than on `PqaaFrameAccountB` (93,785 →
  96,094 at H5/W2, 179,386 → 181,695 at H10/W4, same `D` and leaf;
  `results/eels-rotation-b-gas.csv`): the `n₀` read and the tag comparison.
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
