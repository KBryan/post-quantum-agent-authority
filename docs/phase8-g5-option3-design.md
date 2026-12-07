# Phase 8: design of G5 option 3, a nonce-free recovery message

Design only, for approval. Nothing in `frame/yul/`, `rust/` or `contracts/` changes in this PR. Baseline B =
`b16c05d`. This PR is stacked on PR #56, which has the G5 finding, its reproduction and options 1 to 5
(`docs/phase5-review-findings.md` G5). Related:
- PR #57: S1 and S1b, the unbound signature entries.
- PR #58: G4-a's design and `tla/RotationBind.tla`, which already checks the nonce-free message with a single rotation.
- PR #60: G4-a, implemented.

EIP-8141 is cited only through the repository's sources, never from memory. These are the EELS branch
`eips/bogota/eip-8141` @ `52ca492` and the accounts and harnesses built on it (`frame/README.md`), plus the
field-by-field analysis of the canonical hash and of strategy B's digest `D` in `frame/STRATEGY_B.md`. The `TXPARAM`,
`FRAMEPARAM` and `SIGPARAM` indexes below are the ones the accounts already use.

**Owner decision (2026-12-06):** option 3 is the direction, and option 1 is the interim measure.

## 1. The problem in one paragraph

The recovery path of `PqaaFrameAccountR` and `PqaaFrameAccountRB` verifies the recovery signature over the canonical
signature hash (`TXPARAM 0x08`). That hash commits to the nonce and the fees. An attacker holding the operational key
can take the nonce of a pending rotation, or outbid it, using one operational nonce each time. Each time, the owner
needs a new recovery signature, and so a new recovery leaf. With more attacker nonces than recovery leaves (256 against
32 in `frame/eels_phase8_g5.py`), recovery runs out [TEST, PR #56]. Re-bids at a single nonce cost the owner a leaf
each and the attacker nothing [TEST Nethermind; MC `RR_Rebid`].

## 2. The design

### 2.1 What the recovery signature covers: `Drec`

The recovery path verifies entry 0's LMS signature over

```
Drec = keccak256(TAG_REC, chainid, sender, retiring,
                 F, F × [mode, flags, resolvedTarget, executionGasLimit, stateGasLimit, value, keccak256(data)],
                 S, S × [scheme, resolvedSigner, msg, signatureLength],
                 B, B × blobVersionedHash)
```

Each item is one 32-byte word. This is exactly strategy B's `D` (`frame/STRATEGY_B.md`, `frame/yul/fee_agnostic_digest.yul`)
with two words changed:

| Word | `D` | `Drec` |
|---|---|---|
| 1, the tag | `keccak256("PQAA frame transaction, fee-agnostic digest, v2")` = `0x95ca…4d12` | `TAG_REC = keccak256("PQAA frame transaction, recovery digest, v1")` = `0x6dfd765b925805b878d13e1d906fea08906eb28a4f4540b59761182b8c655c07` |
| 4 | the nonce (`TXPARAM 0x01`) | `retiring`: the account's slot 0, the operational key being retired (types and identifier `I`) |

Everything else is `D`'s, field for field and in the same order. That includes every frame's data hash, so the
recovery frame's own data, which carries the cap, is in `Drec`. So are the sponsor frame's target, mode and data, and
each signature entry's scheme, resolved signer, `msg` and length.

The implementation shares one function, `digest(p, tag, word4)`, with `D`. The tags differ, so a `Drec` can never be
mistaken for a `D` or the other way round. The two are also verified under different trees (slots 3/4 against
slots 0/1). [INSP]

### 2.2 The recovery frame

The recovery `VERIFY` frame's data becomes 64 bytes: `RECOVERY_TAG ‖ cap`. The account requires:
- `TXPARAM 0x04` (`max_fee`, a total in wei) ≤ `cap`, as strategy B does;
- signature entry 0 ARBITRARY with an empty `msg`, as today;
- every entry j ≥ 1 non-ARBITRARY (`refuse_arbitrary_entries`, the S1b rule of PR #57; see §3);
- the rotation shape, unchanged: frame 0, an optional sponsor `VERIFY` on another account, and a last `SENDER` frame
  calling `rotate` with 68 bytes and value 0;
- `q ≥ floor`, unchanged;
- the signature verifying under slots 3/4 over `Drec`.

`rotate()` checks frame 0 as today, except that the data is 64 bytes with `RECOVERY_TAG` in its first word. Its
effects do not change: it installs the new tree with `n0 = nonce + 1`, retires the old identifier and sets
`floor = q + 1`.

The old 32-byte recovery frame is refused. Keeping both formats would keep G5 within reach, and nothing is deployed
that uses the old one: the Sepolia deployment, PR #53, is the ERC-1271 account, not a frame account.

Operational paths are unchanged:
- **R:** empty data, canonical hash.
- **RB:** 32-byte cap, `D`.

RB now tells its paths apart by data size: 32 bytes is operational, 64 bytes starting with `RECOVERY_TAG` is
recovery. Today's caveat that a cap equal to `RECOVERY_TAG` is unusable therefore goes away.

### 2.3 Why each part is there

Every row below is a rule this design relies on. A missing piece lets the "breaks" column happen. Rows taken over from
`D` cite `frame/STRATEGY_B.md`'s table.

| Part | Breaks without it |
|---|---|
| nonce **left out** | G5: one leaf per nonce the attacker takes (the purpose of option 3) |
| fees **left out**, `max_fee ≤ cap` with the cap signed (frame 0's data hash) | without the cap: anyone holding the signed rotation submits it at any fee, which the payer pays. Without leaving fees out: one leaf per re-bid (`RR_Rebid`) |
| `retiring` (slot 0) | a second rotation the owner signed in the same epoch, with a higher leaf, lands later and rotates again to a key the owner abandoned. **[MC] `RD_Bug_NoEpoch`**. The floor alone does not stop it, because its leaf is above the floor |
| `q ≥ floor`, `floor := q + 1` | the landed rotation replays at a later nonce |
| chainid, sender | the rotation replays on another chain or account using the same recovery tree |
| frames: modes, targets, gas limits, values, data hashes | as for `D` (`STRATEGY_B.md`): swap the sponsor, starve the `SENDER` frame (the nonce is used, the rotation does not happen), change the new key |
| signature entries: scheme, resolved signer, `msg`, length | as for `D` v2: swap a sponsor's signer |
| blob hashes | attach blobs the payer pays for |
| refuse ARBITRARY entries j ≥ 1 | S1b: `Drec`, like `D`, does not commit an ARBITRARY entry's bytes (§3) |
| the existing `rotate` checks (a new `I`, not retired, not the recovery tree's) | a retired tree re-installed reopens its leaves (`frame/ROTATION.md`, "Retired trees cannot return"; EELS T0 → T1 → T0 refused) |

### 2.4 Replay, stated as the claim the implementation must meet

A recovery signature over `Drec` is valid at **every** nonce and **every** fee up to its cap, in **one** epoch (one
value of slot 0). The first rotation that lands ends that epoch:
- it changes slot 0, so every other rotation signed in that epoch is refused;
- it raises the floor past its own leaf, so it cannot land twice;
- a retired tree cannot be re-installed, so slot 0 never takes an old value again.

So at most one rotation lands per signed epoch, and each costs the owner one leaf, however many nonces or bids the
attacker spends. [INSP; MC §6 at small bounds]

**Gap found during implementation (G5-R, open).** "Lands" above must mean "its `rotate` frame succeeds". A rotation
whose `rotate` frame fails is still included (the recovery VERIFY approved payment) but changes neither slot 0 nor the
floor, so its epoch does not end and the same signature is valid again at every later nonce: anyone can replay it,
burning a nonce and up to gas × cap each time [TEST `frame/eels_phase8_g5_replay.py`]. The model treats a rotation as
atomic and does not have this case. Fixed by option 1 (`docs/phase8-g5r-design.md`): the recovery VERIFY refuses a
rotation whose `rotate` would fail, so every rotation included changes slot 0.

### 2.5 The signed rotation is a bearer authorisation

Once broadcast, anyone can submit the signed rotation at any nonce and any fee up to the cap until it lands. Third
parties cannot change what it does: every frame, the new key and the sponsor are in `Drec`.
- **Fees:** the cap bounds what the payer can be charged. Choose the cap accordingly; `STRATEGY_B.md` gives the same
  advice for `D`.
- **Abandoning a signed rotation:** the owner can do it only by landing a different rotation, which ends the epoch.
  The design doc for the CLI must say so.
- **A sponsored rotation** needs the sponsor's entry again at each new nonce. Sponsors sign the canonical hash with a
  protocol-validated entry (`SigSponsor.yul`, `P256Sponsor.yul`), whose bytes are not in `Drec`. So the sponsor
  re-signs, but no recovery leaf is used.

### 2.6 What remains (liveness, not safety)

- **Delay:** the attacker can still take each nonce its tree serves, or outbid the rotation at it. That delays recovery
  by at most the attacker's remaining nonces, at the attacker's own cost (one operational transaction each). It no
  longer costs recovery leaves. [MC `RD_NonceFree*`, `RD_Can_LateRotation`]
- **Fee war:** at one nonce the owner's bids are free up to the cap, and the attacker's are not bounded by it. The
  attacker wins each nonce it is willing to pay more for. That still ends when its tree is exhausted.
- **Adversarial builders:** a builder can exclude the rotation for as long as it likes (option 5, the feedback brief's
  question 5). Unchanged.
- **G4:** the landing nonce is unknown when the rotation is signed, so the new operational key must bind `n0` after
  landing. That is G4-a (`keygen --frame-n0-at-first-signature`, `frame-sign --n0`, PR #60), which is required with
  option 3.

## 3. Interaction with S1 and S1b

Under the canonical hash, an empty-`msg` ARBITRARY entry j ≥ 1 is unbound (S1). R refuses those on both paths today
(`refuse_unbound_entries`, PR #57).

`Drec` holds only an ARBITRARY entry's scheme, `msg` and length, not its bytes, whatever its `msg` (S1b). So on the
recovery path:
- R must use `refuse_arbitrary_entries`, as B and RB already do on every path;
- R's operational path keeps `refuse_unbound_entries`.

The implementation must carry S1b's EELS cases over to the new recovery path, with a mutation control that uses the
weaker check.

## 4. Gas [ASSUMED until measured]

Recovery `VERIFY` adds:
- **The digest:** like strategy B's `D`, about +1,340 gas over the canonical hash for two frames and +340 per further
  frame, measured for `D` (`frame/STRATEGY_B.md`, EELS). With a sponsor, a rotation has three frames, so about +1,700.
- **One `SLOAD` of slot 0**, not read on today's recovery path.
- **32 more bytes of frame data** (the cap).
- **The stricter entry check:** unchanged for a single entry.

Rotations are rare. EELS and Nethermind will measure all of this in the implementation PR.

## 5. Implementation plan (needs approval; one PR, stacked on #56, #57, #58 and #60)

1. **Python reference** `frame/recovery_digest.py` (`Drec` from a frame transaction and `retiring`), with vectors
   `frame/recovery_digest_vectors.py`, as `strategy_b.py` and its vectors do for `D`.
2. **Yul:**
   - **Implemented differently (deviation, PR for this implementation):** `recovery_digest.yul` is a separate copy of
     `fee_agnostic_digest.yul` with `TAG_REC` and `sload(0)`, not a shared `digest(p, tag, word4)`. Sharing the function
     changed `PqaaFrameAccountB`'s bytecode (1,470 → 1,483 bytes) and so its measured gas; the copy keeps B
     byte-identical. Python (`strategy_b.digest_with`) and Rust (`FrameTx::digest_with`) do share one encoder, and both
     Yul copies are checked against it on EELS.
   - (as designed) `fee_agnostic_digest.yul` becomes `digest(p, tag, word4)`, called by B and RB's operational paths with the nonce
     and by the recovery paths with slot 0;
   - R and RB recovery paths as §2.2; `rotate()` frame-0 check as §2.2; R's recovery path uses
     `refuse_arbitrary_entries`;
   - headers and `frame/ROTATION.md` updated.
3. **Rust signer:**
   - `FrameTx::recovery_digest(retiring)` in `rust/src/frame.rs`, checked against the Python vectors;
   - `frame-sign --recovery-floor F --retiring-key 0x<slot 0> --tx FILE` signs `Drec`;
   - it refuses before using a leaf when `max_fee > cap`, when an ARBITRARY entry j ≥ 1 is present, or when the shape
     is not a rotation;
   - the same rotation at a new nonce or fee gives the same `Drec`, so the store re-signs the same leaf (`reused`),
     which `window_sign` already does at or above the floor. No store change;
   - the `--sig-hash` form is removed for recovery keys, because a raw hash cannot be checked against the shape.
4. **EELS** (`frame/eels_phase8_g5.py`): the G5 cases flip.
   - The 32 lost races now cost one recovery leaf, and the rotation lands at nonce 32 with leaf 0.
   - A re-bid at the same nonce reuses the leaf.
   - New negative cases, each with its re-signed control:
     - each `Drec` field changed after signing (as `STRATEGY_B.md`'s ten-change test);
     - a stale rotation from the previous epoch;
     - `max_fee > cap`;
     - an ARBITRARY entry j ≥ 1 on R's recovery path;
     - the old 32-byte recovery frame.
   - The existing rotation suites (`eels_rotation*.py`) are moved to the new frame.
5. **Nethermind** (`frame/nethermind_g5.py`, `nethermind_run.py`): the same cases, compared with EELS. Also the
   pool-level re-bid: the same LMS bytes replace an attacker's transaction at the next nonce.
6. **Negative controls** (findings with committed reproductions):
   - the G5 reproduction at B's bytecode still violates (recorded at `9715ff3`, PR #56);
   - mutations, each expected to make a named case fail:
     - recovery over the canonical hash: the G5 cases;
     - `Drec` without `retiring`: the stale-rotation case;
     - no cap check: the over-cap case;
     - `refuse_unbound_entries` on R's recovery path: the S1b case.
7. **Reference outputs:** the R and RB results under `frame/results/` change, including gas and the rotation runs.
   Following mandate §2.3, the new outputs are committed there and named in the PR, and the raw runs go to
   `results/<date>-<commit>/`. The old figures stay in history. See question 2.

## 6. Model: `tla/RecoveryDrec.tla` [MC]

`RecoveryRace.tla` (PR #56) models today's message only. `RotationBind.tla` (PR #58) has the nonce-free message but
no fee re-bids, no third-party replay and a single rotation. This new module adds:
- bids per nonce (`MaxBids`; for `Drec`, the bids up to the cap);
- anyone submitting any signed rotation that is valid at that moment;
- the owner signing more than one rotation in an epoch;
- rotations after the first, with the owner operating the new tree.

The account's check is `Valid`: `q ≥ floor`; today's message only at its nonce and bid; with `EpochBound`, only in the
epoch it names. TLC `2026.12.06.191047` (rev `5073dc5`), run with `tla/run.sh` under a 30-minute cap.

| Config | Setting | Result |
|---|---|---|
| `RD_NonceFree` | `Drec`, 1 recovery leaf, 3 attacker nonces, 2 bids per nonce | **holds**: `RecoveryUsable`, `OneRecoveryLeaf`, `NoStaleRotation`, `Progress`; 36 distinct states, depth 12 |
| `RD_NonceFree_L` | 1 leaf, 6 attacker nonces, 3 bids per nonce | **holds**; 78 distinct states, depth 18 |
| `RD_NonceFree_TwoSigs` | the owner signs two different rotations; one lands | **holds**, including `NoStaleRotation`; 87 distinct states, depth 15 |
| `RD_Can_LateRotation` | canary | **violated as intended**, trace 10: the attacker takes nonces 0 to 2, and the rotation signed once with leaf 0 lands at nonce 3 |
| `RD_Bug_NoEpoch` | control: `Drec` without `retiring` | **`NoStaleRotation` violated**, trace 8: the attacker takes nonce 0; rotations with leaves 0 and 1 are signed; leaf 0 lands (floor 1), then leaf 1 lands at the next nonce and rotates again |
| `RD_Canonical` | control: today's message, 1 leaf | **`RecoveryUsable` violated**, trace 4: the owner signs nonce 0 with its only leaf, and the attacker outbids it (G5) |
| `RD_Canonical_Rebid` | control: today's message, 4 leaves > 3 attacker nonces, 2 bids per nonce | **`RecoveryUsable` violated**, trace 7: fee re-bids spend the leaves (as `RR_Rebid`) |

Raw output and commands: `results/2026-12-06-111b8d7/`. Violation traces can differ between runs with two workers;
`tla/README.md` §18 records the difference seen.

`OneRecoveryLeaf` (`recNext ≤ MaxSigs`) is enforced by the model's honest signer for `Drec`, which signs only when it
holds no usable rotation. The evidence for it is therefore that `RecoveryUsable` and `Progress` hold with **one** leaf
against more attacker nonces and bids, while the canonical controls fail with as many leaves as the attacker has nonces.

**Not modelled:**
- fees above the cap (a new signature, as today);
- reorgs;
- the replicated key store (`KeyStore*.tla`);
- the binding of the new key (`RotationBind.tla`);
- builders that exclude transactions.

These are small bounds; [MC], not proofs.

## 7. Option 1, the interim measure

Option 1 needs no on-chain change:
- `pqaa` refuses to prepare an operational key whose nonces times `B` reach the recovery leaves left;
- `frame-sign --recovery-floor` signs at most `B` bids per nonce.

It is advisory: nothing on chain enforces it, and it caps the operational tree. It protects deployments of today's R
and RB until option 3 lands, and becomes unnecessary afterwards, because with `Drec` one leaf serves every nonce and
bid. See question 3.

## 8. Questions for the owner

1. **Approve §2 and §5 as the G5 fix:** `Drec` with `retiring`, a 64-byte recovery frame with a signed cap, and the
   old recovery frame refused?
2. **Change R and RB in place**, with new reference outputs committed and named per mandate §2.3 (recommended: no frame
   account is deployed anywhere public), or add new accounts beside them and keep today's R and RB and their results
   unchanged?
3. **Option 1:** build it now as a stopgap (CLI only, about one small PR), or skip it because option 3 follows?
   Recommendation: skip it unless option 3's implementation is deferred, because nothing outside local test chains
   runs R or RB.
