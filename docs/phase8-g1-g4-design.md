# Phase 8 stage 2, Step 3: designs for G1 and G4 (with G5 option 3)

Status: **design and model only, awaiting approval.** Nothing in `rust/src`, `frame/yul` or `contracts` changes
here. Baseline B = `b16c05d`. Findings: `docs/phase5-review-findings.md` G1, G4 and G5. G5's options 1–5 and the owner's
decision (option 3 as the direction, option 1 as the interim) are in PR #56. Models: `tla/KeyStoreG1.tla` and
`tla/RotationBind.tla` (`tla/README.md` §17). Evidence labels as in the mandate: bounded TLC is [MC], never a proof.

## 1. G1: Equivocation in a recovery store loses recovery for good

**Today** [TEST `phase5_open_findings::g1_recovery_equivocation_disables_recovery_for_good`]. When two replicas bind
one leaf to two digests, `open` fails with `Equivocation`, and the store refuses every operation from then on. Neither a
retire nor a repair option gets it out. For an operational key the documented way out is to rotate with the recovery
key. For the recovery key there is none: `PqaaFrameAccountR` has no path that replaces the recovery tree. The account
keeps its operational tree and loses recovery.

The documented cause (`rust/README.md` "Equivocation") is a primary restored to a backup that agrees with the witness
on a reserved leaf, followed by a later backup of the primary coming back. In that sequence only one signature was
generated. Equivocation from rolling back every replica, or from an edited state file, can follow two released
signatures; the store cannot tell which.

### Options

| | Design | Closes | Cost [INSP] |
|---|---|---|---|
| **G1-a** (recommended) | **Burn on Equivocation.** An open that finds two digests for a leaf burns that leaf in every replica, durably and before the store is ready, and merges everything else as today. Opt-in by the operator (`--burn-equivocating-leaves`), never automatic: the error still stops the store and names the leaf and both digests | The permanent loss: the store signs again, at leaves above the burnt one | Rust: merge rule, one open option, a sticky burnt mark (below), state-format version bump, tests. No on-chain change |
| G1-b (complementary) | **Witness-first writes** (`tla/README.md` §15, already modelled, not implemented) | Prevents the documented sequence when the witness is monotone (A-MONO). Not a rollback of every replica or an edited file | Write order in `write_all`; no format change |
| G1-c (not recommended now) | A recovery-tree rotation on chain, signed by the recovery key | Would let a recovery store that is suspect be replaced | New account path, new message, full EELS and Nethermind suites, review. Out of this stage's scope |

**G1-a in detail.**
1. **Rule 1, burn.** A leaf the replicas bind to two different digests gets a *burnt* mark in the merged state.
   The open writes the merged state to every replica (the existing write-back) before any operation. A burnt leaf is
   never reserved, bound or signed again. `next` is the maximum over replicas, as today, so the next leaf handed out is
   above every equivocating leaf.
2. **Rule 2, sticky.** In every later merge a burnt mark on any replica wins over a digest on another. The Rust state
   has no explicit burnt mark today: a leaf is "Burnt" when it is below `next`, unbound and not reserved
   (`rust/src/keystore.rs` `LeafState`), and bindings merge by union. A primary backup holding one of the two digests,
   restored after the repair, would bring that binding back. Rule 2 therefore needs a `burnt` set in the state file
   (format version bump). The model shows the rule is needed (§1.1).
3. **Preconditions.** The same as an R2 repair: every recorded replica reachable and a recorded witness with its state
   file. Otherwise refuse, as today.
4. **Report.** The open returns the burnt leaves and both digests of each. For a recovery key the operator's next step
   is a rotation that lands with a leaf above the burnt ones. That raises the on-chain recovery floor past them, so even
   a forgery from a twice-used leaf can no longer be accepted. With G5 option 3 that rotation costs one leaf.

**Residual.** If both digests of a leaf were released (rollback of every replica, an edited state file), the
one-time key of that leaf was used twice before the repair. The repair releases nothing new, so it does not add to
that exposure, but it cannot remove it either. Until the floor passes the leaf, a forger could use it. The account
code does not change. [INSP]

**Rust work (needs approval; not started).** `OpenOptions::burn_equivocating_leaves`; a `burnt` set in the state file;
merge rules 1 and 2; CLI flag. Regression: `g1_recovery_equivocation_disables_recovery_for_good` inverted. After the
repair, `recovery_sign` returns leaf 1 and never signs leaf 0 again. Negative control: the inverted test fails on the
current store.

### 1.1 Model: `tla/KeyStoreG1.tla` [MC]

`KeyStoreG1.tla` extends `KeyStoreMerge.tla` (§14, the Rust merge) and replaces only the open. Bounds:
`KSM_Can_Equivocation`'s, the smallest at which Equivocation is reachable: two leaves, two crashes, two restores, two
backups, A-MONO, one witness. `AP1Bind` ("every acknowledged binding survives") becomes `AP1BindB`, which also accepts a
burnt leaf, because the design gives that binding up. The one-time-use properties `P1` (one released digest per leaf)
and `AP2` (one generated value per leaf) are unchanged.

| Config | Setting | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|
| `G1_Burn` | the design | **holds**: `P1`, `CrashWaste`, `AP1`, `AP1BindB`, `AP2`, `MonoNext`, `AP2Gen`, `BurnFinal`; 8,645,373 distinct states, depth 45, 2 min 52 s |
| `G1_Burn_R3` | the design, three restores | **holds**: 13,806,438 distinct states, depth 46, 4 min 14 s |
| `G1_Burn_C3` | the design, three crashes and three restores (the bounds of `G1_Bug_BurnNotSticky_C3`) | **holds**: 37,055,465 distinct states, depth 50, 12 min 26 s |
| `G1_Can_Repaired` | canary | violated as expected, trace 23: an Equivocation is repaired and the store is ready |
| `G1_Can_SignedAbove` | canary | violated as expected, trace 29: after the repair a higher leaf is released |
| `G1_Bug_FreeConflict` | control: the conflicting leaf is cleared instead of burnt | **`AP2` violated**, trace 30: the cleared leaf is adopted and signed a second time |
| `G1_Bug_PickDigest` | control: keep one of the two digests (`KeyStore.tla`'s open) | **`AP1BindB` violated**, trace 22 |
| `G1_Bug_BurnNotSticky` | control: rule 2 left out | holds at these bounds (8,664,549 distinct states) |
| `G1_Bug_BurnNotSticky_R3` | rule 2 left out, three restores | holds (13,895,094 distinct states) |
| `G1_Bug_BurnNotSticky_C3` | rule 2 left out, three crashes and three restores | **`AP2` violated**, 22,588,277 distinct states, trace 31: after the repair, a third crash and a merge in which a digest wins over the Burn mark give leaf 0 a second generated value (`o1` and `o2`) |

Rule 2 is therefore needed, not defence in depth: without it a later merge brings one of the two digests back and
the leaf is signed for it. The violation needs a third crash, which is why the two-crash configurations miss it.
The design holds at those bounds too (`G1_Burn_C3`).

## 2. G4 with G5 option 3: binding the new key to where the rotation lands

**Today** [TEST `phase5_open_findings::g4_wrong_n0_cannot_be_corrected_after_first_signature`]. A rotation at nonce
`x` sets `n0 = x + 1` (`frame/yul/PqaaFrameAccountR.yul`), and the operational window for nonce `n` is
`[K(n − n0), K(n − n0) + K)`. The signer uses the same formula with the key's `startNonce`, fixed at keygen
(`rust/src/frame.rs`). If the rotation lands at another nonce than planned, the windows differ, every signature is
rejected, each one uses a leaf, and correcting `startNonce` afterwards finds the window used up.

**Why G5 option 3 makes this the normal case.** Option 3 lets one recovery signature land at any nonce, so the landing
nonce is unknown when the rotation is signed, and the new key, which is inside the signed rotation, cannot know its
`n0` at keygen.

### Options

| | Design | Works with option 3 | Note |
|---|---|---|---|
| **G4-a** (recommended) | **Bind after landing.** A rotation key is created unbound. After the rotation is final, the signer binds `startNonce` to the chain's `n0` (slot 2, or the `Rotated` event), and only while no leaf of the key is used or reserved. Rebinding is allowed until then and refused after. `frame-sign` refuses an unbound key | yes | No on-chain change. The binding lives in the replicated state file, not only in `key.json`, so replicas agree on it. Replicas that disagree on it once a leaf is used are refused, like Equivocation |
| G4-b | The Phase 5 remediation: `frame-sign --recovery-floor` refuses unless the transaction's nonce + 1 equals the new key's `startNonce` | **no**: under option 3 the nonce is not in the signed message | Prevents a mismatch only for today's recovery message, and each new nonce needs a new signature and a new key |
| G4-c | Put `n0` in the `rotate` data and have the account refuse any other | **no**: the signature would be valid at one nonce only, which is what option 3 removes | — |

**Reorgs.** Bind only once the rotation is final. If a reorg moves the rotation after a leaf of the new key was used,
the key is in today's G4 state; the way out is another rotation. [INSP]

**Rust work (needs approval; not started).** `KeygenOptions::frame_unbound`; `start_nonce: Option<u64>` in the state
file; `pqaa bind-start-nonce --n0 <n>`, refused once `next > 0`; `frame-sign` refuses unbound keys; the rotation
signer stops reading the new key's `startNonce`. Regression: `g4_wrong_n0_cannot_be_corrected_after_first_signature`
inverted. An unbound key bound to the landed `n0` signs a leaf the chain accepts, and binding after use is refused.
Negative control: the inverted test fails on the current store.

### 2.1 G5 option 3: the recovery message

Recovery VERIFY in `PqaaFrameAccountR` (and `RB`) verifies a digest `Drec` instead of the canonical hash. `Drec`
covers a tag, the chain id, the sender, the operational tree being retired (slot 0's key), `keccak256` of the `rotate`
frame's data, the payer, a fee cap and the frames' gas limits. It leaves out the nonce and the fees, as strategy B's
`D` does. A lost race then costs no leaf: the same signature is valid at the next nonce, and at any fee up to the cap,
so a fee re-bid needs no new signature. What stops a replay:
- once a rotation lands, the floor rises past its leaf, so that signature is refused;
- the retired tree changes, so every other pending rotation (signed with other leaves) is refused;
- the account already refuses re-activating a retired tree (R1, R9).

Two consequences to design in:
- **S1/S1b.** `Drec`, like `D`, would not commit an `ARBITRARY` entry's bytes. So the recovery path must refuse every
  `ARBITRARY` entry after entry 0, as B and RB now do (PR #57).
- **Gas.** One more digest in recovery VERIFY, comparable to strategy B's overhead (about +1,340 gas) [ASSUMED until
  measured].

### 2.2 Model: `tla/RotationBind.tla` [MC]

One rotation of `PqaaFrameAccountR` and the new key's first transactions:
- the attacker, who holds the old operational key, takes up to `MaxNonce` nonces first;
- transactions can be dropped and re-signed (up to `K − 1` times);
- the recovery message is either today's (`canonical`, valid at one nonce) or option 3's (`nonceFree`).

Properties:
- `OneTimeUse`: no leaf of the new key is signed twice;
- `OneRecoveryLeaf`: the rotation costs one recovery leaf;
- `Usable`, a liveness property: a transaction of the new key is included.

| Config | Setting | Result |
|---|---|---|
| `RB_Late_NonceFree` | G4-a with option 3, K = 2, 3 attacker nonces | **holds**: `OneTimeUse`, `OneRecoveryLeaf`, `Usable`; 76 distinct states, depth 13 |
| `RB_Late_NonceFree_L` | as above, K = 4 (as on chain), 5 attacker nonces, 3 drops | **holds**: 534 distinct states, depth 19 |
| `RB_Late_Canonical`, `_L` | G4-a with today's recovery message | **holds**: `OneTimeUse`, `Usable`; 194 and 1,889 distinct states |
| `RB_Canonical_RecLeaves` | control: today's recovery message | `OneRecoveryLeaf` violated: each nonce the attacker takes costs a recovery leaf (G5) |
| `RB_Keygen` | control: `startNonce` fixed at keygen (today) | **`Usable` violated**, trace 10 (ending in stuttering): planned `n0 = 1`; the attacker takes nonce 0; the rotation lands at 1 (`n0 = 2`); the signer's window [2, 4) misses the chain's [0, 2) twice, and the window is used up. This is G4 |
| `RB_Keygen_Planned` | control: keygen binding, no attacker | holds: the planned nonce is right |
| `RB_Keygen_CorrectAfterUse` | control: correcting `startNonce` after the first signature | **`Usable` violated**: the correction finds the window used, as G4's Rust test shows |
| `RB_Bug_RebindAfterUse` | control: binding again after use resets the next leaf | **`OneTimeUse` violated**: a dropped transaction's leaf is signed again |

These are small bounds and a single rotation. Not modelled:
- fee re-bids (`RecoveryRace.tla`, PR #56);
- reorgs;
- several rotations;
- the replicated store, which `KeyStore*.tla` cover.

## 3. Proposed order (each step needs approval)

1. **G1-a** in the Rust store (state format with `burnt`; G1 test inverted with a negative control). Small, off chain.
2. **G4-a** in the Rust store and CLI (G4 test inverted with a negative control). Off chain. It can land before
   option 3, because it also fixes G4 under today's recovery message.
3. **G5 option 3** in `PqaaFrameAccountR` and `RB` plus the Rust rotation signer, with `frame/eels_phase8_g5.py`'s G5
   cases flipped; EELS and Nethermind suites; independent review.
4. **G1-b** (witness-first) as a separate item, if wanted.

## 4. Questions for the owner

1. G1-a: should the burn stay opt-in (recommended), or be automatic on open?
2. G1-a rule 2 needs a state-format change (an explicit `burnt` set). The model shows it is needed
   (`G1_Bug_BurnNotSticky_C3`), so the recommendation is to accept the format change.
3. G4-a: is a manual `bind-start-nonce` step acceptable, or should `frame-sign` take `--n0` and bind on the first
   signature? The second has the same safety (binding is refused once a leaf is used) but no separate step.
