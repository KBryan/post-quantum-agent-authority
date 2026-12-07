# Phase 8: security closure plan

Status: **stage 1 landed; stage 2 started** at B = `b16c05d` (2026-12-06, after PR #54).

- Stage 1 is on `main`:
  - the §2 amendment and R2/R3a (PR #32, `ababf0d`);
  - §6 model items 1–3 (PRs #33, #34, #35);
  - the "both clients" wording (PR #36).
- G2 and G2b are fixed by R2. G3 is fixed where the originals can still be reached (R3a). [TEST], with [MC] in
  `KeyStoreRepair.tla` and `KeyStoreReconfig.tla`.
- Stage 2 covers the remaining open findings, in order: G5 (§9 item 7), S1, then G1 and G4 (design and model only).
- §2–§8 below are the stage 1 record, written before the fixes. Where they disagree with `main`, §1, §3 and §9
  say what changed.

## 1. Baseline

**Stage 2 (current).**

| Item | Value |
|---|---|
| Baseline B | `b16c05d` (`main`, merge of PR #54, 2026-12-06) |
| Regression baseline | `results/2026-12-06-b16c05d/`: every CI step passes. Rust: 133 passed, 0 failed; kill test: 3 of 3; Foundry: 114 passed, 2 skipped as documented; GasBench and FFI end to end pass [TEST]. Apple M5 Pro, 15 cores, 24 GB, Rust 1.98.0, forge 1.8.5 (`env.txt`) |

**Stage 1 (record).** Kept as written in stage 1, apart from the two corrections in the next two rows.

| Item | Value |
|---|---|
| Phase 7 head (PR #30) | `85e57e4`, docs-only on `336241e` (`main`) |
| Phase 7 corrections | `3393225`: **NOT ON MAIN (not recoverable)**. Searched: `main`, the head of every pull request (54 refs), the GitHub API (no commit `3393225`). Of its three corrections, the AP8 wording reached `main` through PR #36 (`7a9f454`). The AP5 ledger-row additions did not (the row still lists neither `FS_Bug_RotKeepsOld` nor `FS_Bug_LeakBeforeFinal`). The stale path did not either: `rust/README.md` still names `xcheck/RustXCheck.t.sol`; the file is `contracts/test/RustXCheck.t.sol` [INSP] |
| Provisional Phase 8 baseline | Tree of `85e57e4`. PR #30 merged as `216b743` |
| Pinned results | `results/2026-12-05-phase8-85e57e4/`: **NOT ON MAIN (not recoverable)**. Searched the same refs; the path is in no commit. The stage 1 figures below that cite it (110 passed, the 2-core kill-test runs) have no committed raw output. The stage 2 baseline replaces them as evidence |

**Phase 7 merge-gate checks** (all at `85e57e4`):

- Head is `85e57e4`. [INSP]
- `git diff 336241e 85e57e4` touches only Markdown: no implementation, model or reference-result files. [INSP]
- The AP3 ledger row already says **Not met in full**. The PR description and final summary must say the same. They could not be read from this session.
- The AP8 ledger row said "Met for the two clients run". `3393225` reworded it as agreement between the EELS executable specification and one independent execution client (Nethermind `master-71667a0`).
- The AP5 row is consistent with its acceptance text, with two omissions now corrected in `3393225`:
  - the acceptance controls `FS_Bug_RotKeepsOld` and `FS_Bug_LeakBeforeFinal` were missing from the teeth list;
  - the acceptance text names `FS_Safe_A`/`FS_Safe_B`, whose `.cfg` files do not check `AP5F1`. The results come from the `FSA_` variants, which have the same specification and state counts.
  - The row now also records that `AP5F1` holds by the admission rule, and that only `FSF_Safe_A` checks the history form.
- Documentation checks: the repo has no CI or doc lint. A link and reference check over every changed file (every relative link, every cited `.cfg`, test function and path) found one real defect, the stale `xcheck/RustXCheck.t.sol` path, which predates Phase 7 and is fixed in `3393225`. The remaining hits resolve to EELS case names or to Workstream B documents that are deliberately absent.
- "Both clients" wording remains outside AP8 (AP5, AP6 and Phase 5 sections). It is out of scope for the merge and is listed in §9.

**Full Rust suite at `85e57e4` (stage 1; raw output not on `main`, see above):** 110 passed, 0 failed [TEST]. `frame_keystore::processes_frame_sign_under_kills`
is environment-dependent. On a 2-core host, 7 of 10 runs stopped on its precondition
`killed > 0` ("no process was killed mid-flight"); no safety assertion fired in any run. The test fails rather
than passing vacuously, but it is weaker evidence on fast hosts. See §9.

## 2. Governing invariant and AP1/AP2

**Invariant (Phase 8 §1).** No permitted operational, administrative, maintenance or recovery procedure causes a
one-time key to sign two distinct messages.

**Finding.** AP1 and AP2 do not express this invariant across the replica-lifecycle transitions.

- AP1's argument rests on quorum intersection over a **fixed** recorded replica set: every write reaches every
  replica and every open reads every replica, so they meet in a replica that A-MONO covers.
  `KeyStore.tla` and `KeyStoreSig.tla` declare `Replicas` as a `CONSTANT`. The model has no transition that wipes a
  state file, repairs a missing replica, retires a replica or copies a key directory. [INSP]
- AP2 quantifies over `gen`, every generation event for `(t, q)`. That is the right shape, but in the model `gen`
  only comes from the one modelled store. A second store holding the same seed lies outside the model and is
  excluded only by A-ONESTORE.

So G2 and G3 do not contradict any [MC] result: they occur in transitions the models do not contain.

**Proposed amendment (needs approval; it strengthens and does not weaken):**

1. **AP2-scope.** State AP2 over every store that holds `SEED_t`, for the whole lifetime of `t`. Make explicit which
   permitted procedures A-ONESTORE excludes, and which it cannot.
2. **AP1-reconfig (new).** Any transition that changes the read set (repair of a missing replica, retirement,
   adding a witness, migration) is permitted only if the new read set contains a replica that (a) belonged to the
   previous write quorum and (b) is covered by A-MONO.
3. **A-MONO wording.** A-MONO today says "at least one replica is never rolled back", and the model's `AMONO` mode
   fixes one designated witness. Proposed: *every witness is never rolled back; a witness may be lost.* Loss is then a
   detected fault, `ReplicaStateMissing`, and not an undetected rollback. The model's `AMONO` mode already behaves
   this way with one witness, so the change only states it.
4. **Model.** Make the replica set a variable, with `Wipe(r)`, `RepairMissing(r)`, `Retire(r)` and a bounded
   `CopyStore` transition. Each gets a negative control (§6).

Under AP1-reconfig, both findings are the same violation:

| Finding | Previous write quorum | New read set | Intersection covered by A-MONO? |
|---|---|---|---|
| G2 | {p, w} | {p} (w wiped, repaired from p) | No: p is the replica that was rolled back |
| G3 | {p, w} | {p2, w2} (copies; p and w retired) | No: the intersection is empty |

## 3. Findings register

At B = `b16c05d`. The reproductions of fixed findings were inverted in PR #32 and are now regression tests.

| ID | Status | Violated property | Required capability | Reproduction or regression test |
|---|---|---|---|---|
| G2 | **Fixed (R2, PR #32)** | AP2 (and AP1 via reconfiguration); AP6 | OP-ERR: restore the primary from a backup + lose the witness + follow the documented repair | `phase5_open_findings::g2_repair_from_a_rolled_back_primary_is_refused` (inverted from `g2_missing_state_check_cannot_see_lost_race_leaves`) |
| G2b | **Fixed (R2, PR #32)** | AP2 | Same as G2, for **any** key kind | `phase8_g2_generalisation::h_g2b_frame_fee_variant_is_invisible_to_the_nonce_check`, `::h_g2b_erc1271_unexecuted_signature_is_invisible_to_the_nonce_check` (now assert the refusal) |
| G3 | **Fixed for reachable originals (R2 + R3a, PR #32)**. Open: originals unreachable at retirement; whole-host clone | AP2; A-ONESTORE | ADV-OP on one host: copy the key and the witness, edit `key.json`, retire the originals while they exist | `phase5_open_findings::g3_copy_and_retire_is_refused` (inverted from `g3_copy_and_retire_forks_the_store`) |
| G3-bound | **Confirmed** | — (bounds G3) | An honest copy-instead-of-move with a shared witness fails closed. A whole-host clone needs no procedure at all | `phase8_g3_bounds::*` |
| G1, G4 | Reproduced (Phase 5 tests pass). Stage 2 Step 3: design and model only | AP6 (liveness) | See `docs/phase5-review-findings.md` | `phase5_open_findings::g1_recovery_equivocation_disables_recovery_for_good`, `::g4_wrong_n0_cannot_be_corrected_after_first_signature` |
| G5 | **Hypothesis**: no counterexample yet. Stage 2 Step 1 | AP6 | Public-mempool attacker holding the operational key | None. Only the cost of one lost race is tested (`frame/eels_rotation.py` `rotation_after_four_lost_races`) |
| S1 | Documented; remediation proposed, not built. Stage 2 Step 2 | AP7 | Anyone who sees the transaction | `frame/eels_phase5_review.py` case A1 |

## 4. G2: repair of a missing replica

**Root cause.** `transact_inner` (`rust/src/keystore.rs`) does two things with `repair_missing_replicas`:

- It lets an open proceed when every replica it names lacks a state file.
- It rewrites those replicas from whatever replicas are still present.

Nothing checks that the present set holds a replica covered by A-MONO. The documented guard ("compare `next` with
the on-chain nonce") sees only signatures that were **included**. It misses:

- recovery leaves lost in races (G2);
- frame fee variants for a nonce that has not advanced (G2b, frame keys);
- ERC-1271 signatures handed to a relayer and not yet executed (G2b, ERC-1271 keys).

The README warns against this procedure for recovery keys only. The code permits it for every key, and G2b shows
the warning is too narrow.

**Previous remediation is insufficient.** The Phase 5 suggestion was a "forward burn to the highest recovery leaf
ever published, for example from an append-only send log". A local send log can be restored together with
everything else, and a hash chain does not establish freshness (Phase 8 §6). Under this proposal it would be at
most an *additional* source, never a sufficient one.

**Proposed remediation (R2):**

- `repair_missing_replicas` is accepted only if at least one **present** replica is a witness. Under the amended
  A-MONO, witnesses are never rolled back.
- A present set made only of the primary fails closed with a distinct error. The existing `ReplicaStateMissing` is
  kept, and the error explains why no local repair exists.
- The merge from a present witness keeps every binding, so byte-identical retries survive wherever such a witness
  exists.
- No operator-supplied number can override the refusal. A forward burn supplied by the operator is the same
  attestation that G2 shows to be unsafe.

**Liveness impact.** With one witness, a rolled-back primary plus a lost witness is now permanent loss of that key.

- For operational keys, recovery is rotation by the recovery tree.
- For a **recovery** key it is permanent loss of recovery (the same consequence as G1), because the recovery tree
  cannot be replaced on chain.
- Recommend at least two witnesses on independent failure domains for recovery keys. Whether keygen should enforce
  that is a question for Workstream B (G1).

**Evidence plan.**

- Invert `g2_*` and both `h_g2b_*` tests (the repair is refused).
- New test: a repair from a present witness keeps every binding, and a retry is byte-identical.
- Add the repair to the crash suite at every fault point.
- Add `RepairMissing` to the model, with control `KSS_Bug_RepairFromPrimary` (repair allowed with no witness
  present ⇒ `AP1Bind` violated).
- Sabotage check: removing the witness-present condition must make the inverted tests fail.

## 5. G3: replica retirement

**Root cause.** `retire_replicas` checks only that the path is not configured and that some state file recorded
it. It does not check whether the replica still exists, and it leaves nothing behind that would stop the retired
replica from opening again. On one host, a fork needs all of the following (ADV-OP):

- copy the witness;
- edit the copy's `key.json` witness list;
- retire the originals.

A shared witness fences an honest copy-instead-of-move: `copy_instead_of_move_with_shared_witness_fails_closed`.

**Impossibility (local state alone).** A clone of the primary and the witnesses at the same paths on another host
cannot be told apart from the original by any local check (`whole_host_clone_is_indistinguishable_locally`; this is
the same construction as AP1's boundary). So **replica retirement cannot retire copies of the seed**, and deleting a
path proves nothing about copies.

**Distinction to model:**

- *Replica retirement* removes a storage location from a live authority. It must never create a second authority.
- *Authority retirement* makes `SEED_t` useless wherever copies of it live: an on-chain rotation, final under F
  (AP5). It exists for operational trees. It does **not** exist for recovery trees, which cannot be rotated.

**Proposed remediation (R3), in layers:**

- **R3a (local).** Retirement fences instead of forgetting. While the retiring open holds every lock, it writes a
  tombstone (key id, retiring replica set, a monotonic epoch) into each reachable replica being retired, and it
  refuses a reachable replica that it cannot tombstone. A store that later reads a tombstone for its key fails
  closed. Retiring an *unreachable* replica stays possible but is recorded as resting on [ASSUMED] A-ONESTORE.
  This closes the single-host G3 path. It does not close the cross-host clone.
- **R3b (authority boundary, design only).** A designated fencing witness that holds a monotonic epoch. Every store
  for the key must advance the epoch through it before it signs. Changing the fence becomes an authority-level
  operation, not a replica operation. A-ONESTORE becomes a single checkable statement: every copy of the seed
  consults the fence. This is still an assumption, but a narrower one.
- **R3c (operational keys).** Recommend authority retirement (rotation) after any migration whose source cannot be
  shown to be destroyed. For recovery keys there is no on-chain equivalent; record this as a protocol-level gap and
  bring it to Workstream B / G1.

**Evidence plan.**

- Invert `g3_*`: the original fails closed after retirement.
- New tests: retiring a reachable replica that cannot be tombstoned is refused; the tombstone survives a crash at
  every fault point; two processes retiring concurrently.
- Add `Retire` and a bounded `CopyStore` to the model, with control `KSS_Bug_RetireNoFence` (`AP2` violated).
- Sabotage: skipping the tombstone write must fail the inverted test.

## 6. Formal-model alignment (Workstream C), ordered

1. Make the replica set a variable, and add `Wipe`, `RepairMissing`, `Retire` and `CopyStore`. Every control must
   violate before the fix.
2. Replace the model's post-Equivocation `Repair`, which has no Rust counterpart, with the Phase 4 merge rule
   (burn on disagreement). Re-run `KSS_AMONO_Adopt`.
3. Evaluate witness-first persistence as a variant, with no assumption that it is sufficient.
4. AP3: off-by-one and wrapping-subtraction controls. AP4: the two-namespace `KeyStoreFrame` and a cross-allocator
   control, aiming at a positive `AP4Key`.
5. Stay within the existing 30-minute TLC budget until a separate approval.

## 7. Bounded signer state (Workstream D)

Design assessment only. It is deferred until R2/R3 settle the replica-lifecycle semantics, because every candidate
has to preserve AP1-reconfig.

## 8. Independent review

Planned in stage 1 as below. For R2/R3a, four rounds ran during PR #32. Each found real bypasses, which were
closed in the same PR: F1/F2 (`phase8_g2_generalisation.rs` `review_f1_*`, `review_f2_*`), A1–A4
(`phase8_review2.rs`), a former primary as a witness (`phase8_review3.rs`) and a fourth round
(`phase8_review4.rs`). Details: `docs/phase5-review-findings.md` "Phase 8 independent review" and
`docs/authority-properties.md` §2. Stage 2 fixes get the same treatment.

The stage 1 plan: each of the five perspectives (Phase 8 §8) receives:

- the pinned commit;
- §2 of this plan (the properties);
- the tests in §3;

and none of the reasoning above.

## 9. Open items and approvals requested

Status at B = `b16c05d` [INSP].

| # | Item | Needs | Status at `b16c05d` |
|---|---|---|---|
| 1 | Merge PR #30 with `3393225`, and fix the PR text (AP3 = Not met in full; AP8 = EELS spec + one independent client) | Owner | **Merged** (PR #30, `216b743`), without `3393225` (§1). The PR description still says "AP3 and AP8 are met as stated"; the ledger, not the PR text, is the record |
| 2 | Adopt the §2 amendment (AP2-scope, AP1-reconfig, A-MONO wording) | **Approval** | **Done**: approved and adopted in PR #32 (`docs/authority-properties.md` §2; A-MONO later widened to former witness directories) |
| 3 | R2 and R3a implementation, as separate PRs; R3b stays design only | **Approval of the design** | **Done for R2 and R3a**, in one PR (#32, `ababf0d`) rather than two. R3b stays design only. [MC]: `KeyStoreRepair.tla` (PR #32), `KeyStoreReconfig.tla` (PR #33) |
| 4 | G2b: raise the severity of the "Missing state files" procedure for every key kind, not only recovery keys | Ledger update after approval | **Done** in PR #32: `rust/README.md` "Missing state files" now refuses for every key kind (`NoSurvivingWitness`), and the ledger's G2 row names G2b |
| 5 | `processes_frame_sign_under_kills`: make the kill window adaptive (kill at a signalled boundary, not after a sleep), so the test does not depend on the host | Small test-only PR | **Done (Phase 8 stage 2, PR #61):** targets pause at `crash-points` boundaries and are killed there; the test moved to `tests/kill_boundaries.rs` |
| 6 | Correct the "both clients" wording outside AP8 | Docs PR | **Done** (PR #36, `6ca1d42`) |
| 7 | G5 counterexample (EELS, more operational nonces than recovery leaves) | Next investigation step | **Open**: stage 2 Step 1 |

§6 items 1–3 are done (PRs #33, #34, #35). Items 4 (AP3/AP4 controls) and 5 (budget) are unchanged.

Still on `main` from the lost `3393225` (§1), not fixed here:

- the AP5 ledger row's two missing controls;
- the stale `xcheck/RustXCheck.t.sol` path in `rust/README.md`.

## Reproduction

Stage 2 regression baseline (the commands, with budgets, are in `results/2026-12-06-b16c05d/commands.txt`):

```sh
git checkout b16c05d
cd rust
cargo test --release --test phase5_open_findings -- --test-threads=1
cargo test --release --test phase8_g2_generalisation -- --test-threads=1
cargo test --release --test phase8_g3_bounds -- --test-threads=1
cargo test --locked --release --no-fail-fast
```
