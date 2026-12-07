# Review finding R2: a retire must find the replica, not only a directory (design)

**Approved 2026-12-07 (option B); implemented** (`rust/src/keystore.rs`, `rust/src/main.rs`,
`rust/tests/phase8_r2_mount_point.rs`). Below is the design as approved, with what the implementation found in §7.
It refines G3 option A (`docs/phase8-g3-design.md`, PR #68).

## 1. Finding

The Phase 8 stage 2 independent review (2026-12-07, at `b413067`, identical to `c367e7a` in `rust/src`) found that
option A checks that a retired replica's *path* exists, not that the *replica* is there:

- `KeyStore::open_with` refuses a retire only if `canonicalize(DIR)` fails (`Error::RetireUnreachable`);
- `transact_inner` checks the same again, reads the directory with `load_dir`, and accepts `None` (no state file, no
  tombstone): the merge gets nothing from it, and the tombstone is written into whatever directory is at the path.

On Linux an unmounted disk usually leaves its mount point behind as an empty directory (and an automounter can do the
same on any system). A retire of `/mnt/w2` while that disk is unmounted then succeeds with no warning and marks the
empty mount point. Mounted again, the original replica is unmarked: the fork of G3-u, reached without the deliberate
`mkdir` that option A relied on ("the attestation is no longer silent: it takes a deliberate act",
`docs/phase8-g3-design.md` §4). Severity: medium (the same impact as G3-u, on a common configuration).

## 2. Reproduction

[TEST] `rust/tests/phase8_r2_mount_point.rs`, `r2_retiring_an_empty_mount_point_forks_the_store`. It asserts today's
unsafe behaviour. An "unmounted disk" is a directory moved away with an empty directory left at its path; mounting it
again discards whatever was written into the mount point (a mount hides it) and moves the original back.

1. Store A has primary `p` and witness `w`, and signs leaf 0. Both are copied to `p2`, `w2` (store B).
2. `p` and `w` are unmounted. B retires each through its empty mount point (`--retire-replica`), with no `mkdir`
   and no warning.
3. `p` and `w` are mounted again and `p2`, `w2` unmounted; A retires B's mount points the same way and signs.
4. `p2`, `w2` are mounted again and `p`, `w` unmounted; B signs.

Both stores hand out leaf 1 (`(la, lb) == (1, 1)`), and each signature verifies at leaf 1. The review's own test
(`g3_retire_of_empty_existing_dir_is_silent`, in the reviewer's worktree) shows the first half: the retire is accepted,
no warning, and the real medium still starts with `PQAAST05`.

## 3. Cause

Option A's rule is "a retire must mark every retired replica". The code implements "a retire must be able to write at
the retired path". The two agree only while a path names one directory; a mount point names two (the empty directory
and the medium), and which one is visible changes without any act by the operator.

## 4. Options

**B (recommended): a plain retire needs evidence of the replica; an empty directory needs an explicit flag.**
- `--retire-replica DIR` (`OpenOptions::retire_replicas`) is accepted only if `DIR` holds this key's state file or its
  tombstone (`load_dir` returns `Some` or the tombstone). Otherwise it is refused with a new
  `Error::RetireNoEvidence { replica }`, before anything is written, which names the flag below.
- `--retire-destroyed-replica DIR` (`OpenOptions::retire_destroyed_replicas`) is the operator's statement that the
  medium is destroyed. `DIR` must exist (unchanged from option A: the tombstone needs somewhere to go) and must hold
  neither this key's state file nor its tombstone; one that holds either is refused, and a plain retire is the right
  call. The open adds a warning, `Warning::RetiredAsDestroyed { replica }`, naming the boundary.
- A tombstone counts as evidence, and must: a retire that crashed after writing some tombstones (the `keep` write
  records the retiring replicas first, fourth review) is retried with the same command and must succeed.
- The check is made in `transact_inner`, on the `load_dir` result it already reads under the replica locks. There is
  no extra read and no window between the check and the tombstone write. `open_with`'s existing `RetireUnreachable`
  check stays.

What it closes: a mount point, an automounted path, or any other directory that appears at a retired path without
the replica in it can no longer be retired by `--retire-replica`. What stays: an operator who states a medium is
destroyed while it survives (`--retire-destroyed-replica`), a path that holds a *copy* of this key's state (copying is
A-ONESTORE), and a whole-host clone (G3-c). The deliberate act option A relied on is now a flag named for what it
asserts, not a `mkdir`.

Rejected:
- **Warn only** (the reviewer's minimum). The fork still happens (`SFE_Bug_EmptyMountPoint`), and the warning arrives
  after the tombstone is written.
- **A per-replica medium identifier** (a random ID written when the replica is added, checked at retire). It needs a
  state-format change and catches nothing more than B: a copy carries the ID with it, and an empty mount point has
  neither the ID nor the state file.
- **Detecting mount points** (`st_dev` of the directory against its parent). Platform-specific, and it misses bind
  mounts, network file systems and an automounter's placeholder, and an unmounted disk whose path is not a mount point
  of its own.

Liveness cost: a replica whose medium survives but whose state file for this key was lost can no longer be retired
by `--retire-replica`; it needs `--retire-destroyed-replica`, which is the right statement (the replica holds nothing
for this key). Every existing retire of a reachable replica that holds its state file is unchanged.

## 5. Model: `tla/StoreForkEvidence.tla`

A copy of `tla/StoreFork.tla` (PR #67) with two constants; `StoreFork.tla` and its results are unchanged.
`RecreateDir` now reads as "an empty directory appears at a detached path" (a mount point): in the model it needs no
operator act, which is the point of R2. `Sign(s, Ret, Dest)` takes a set `Dest ⊆ Ret` retired as destroyed:

- `RuleB`: every `r ∈ Ret \ Dest` shows a state file or a tombstone (`View(r).k ∈ {"state", "tomb"}`);
- `Destroyed`: `Dest` may be non-empty, and each `r ∈ Dest` shows neither (`View(r).k = "none"`).

Configurations (`gen_sfe.py`): `Leaves` 3, `MaxOps` 14, `RuleA` and `Recreate` on. Run with
`./run.sh StoreForkEvidence <config>`.

| Config | Setting | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `SFE_Bug_EmptyMountPoint` | option A as built (`RuleB` off) | `NoFork` violated | violated, 3,567,516 distinct states, trace 14: the copy and the original each retire the other's replicas through empty directories at their detached paths; leaf 1 is handed out twice |
| `SFE_RuleB` | option B | holds | **holds** [MC]: 4,407,836 distinct states, depth 19 |
| `SFE_RuleB_Destroyed` | option B, and the destroyed flag is used | `NoFork` violated (the boundary) | violated, 3,577,050 distinct states, trace 14: the same steps, each retire of an empty directory made as destroyed |
| `SFE_Can_Moved` | option B; canary | reachable | violated as intended, trace 6: both originals marked, the copy has signed twice |

Results come from a detached worktree at `6b8d926` (`results/2026-12-07-6b8d926/`). With option B, an empty
directory that appears at a retired path cannot be retired by a plain retire, and no leaf is handed out twice at
these bounds. The fork is still reachable when the operator states that a surviving medium is destroyed: that is the
boundary, now an explicit statement rather than any empty directory. Not modelled: more than two stores or four
paths, more leaves, and copying a state file into a directory by hand (A-ONESTORE).

## 6. Implementation plan (after approval)

1. `rust/src/keystore.rs`: `OpenOptions::retire_destroyed_replicas`; `Error::RetireNoEvidence`;
   `Warning::RetiredAsDestroyed`. In `open_with`, both lists are canonicalized and checked as today (reachable, not a
   configured replica, not UTF-8 refused) and a path in both is refused. In `transact_inner`, after the retiring
   replicas are locked and read: a plain retire with `Ok(None)` is refused (`RetireNoEvidence`); a destroyed retire
   with anything but `Ok(None)` is refused (`InvalidArgument`); both before the `keep` write.
2. `rust/src/main.rs`: `--retire-destroyed-replica DIR` on the commands that take `--retire-replica`; help text.
3. Tests:
   - flip `r2_retiring_an_empty_mount_point_forks_the_store`: the retire of an empty mount point is refused with
     `RetireNoEvidence` and writes nothing; with the original mounted, the plain retire marks it, and no leaf is
     handed out twice;
   - a destroyed retire of an empty directory succeeds with the warning; of a directory holding this key's state or
     tombstone it is refused;
   - a retire interrupted after its tombstones succeeds on retry (tombstone as evidence);
   - adapt the five tests that retire an empty, `mkdir`-made directory today
     (`g3u_recreated_path_is_the_documented_limit`, `retiring_the_only_witness_is_refused_even_with_the_opt_in`,
     `a_witness_can_be_retired_while_another_survives`, `review_f1_retire_a_deleted_witness_and_add_one_is_refused`,
     `review3_former_primary_cannot_vouch_for_a_retire`): each asserts the new refusal, then uses the destroyed flag
     and keeps its original assertion.
4. Negative control: a mutant that skips the evidence check fails the flipped test and the new refusal tests.
5. Docs: `rust/README.md` (retire procedure), `docs/phase5-review-findings.md` (G3), `docs/assurance-ledger.md`,
   `docs/threat-model.md`, `docs/authority-properties.md` (A-ONESTORE: the boundary is now an explicit destroyed
   retire, not an empty directory), and `docs/phase8-g3-design.md` (a pointer here).

## 7. Implementation notes

- The evidence check runs after the existing refusals that need the merged state (a retire must name a recorded,
  unconfigured replica; a recorded witness must survive), and before the first write. So an unrecorded directory is
  still refused as `InvalidArgument`, and a retire that leaves no surviving witness as `NoSurvivingWitness`.
- Because of that order, three of the five tests §6 named (`retiring_the_only_witness_is_refused_even_with_the_opt_in`,
  `review_f1_retire_a_deleted_witness_and_add_one_is_refused`, `review3_former_primary_cannot_vouch_for_a_retire`)
  pass unchanged: an earlier refusal fires first. Two are adapted (`a_witness_can_be_retired_while_another_survives`,
  `g3u_recreated_path_is_the_documented_limit`): each asserts `RetireNoEvidence`, then retires as destroyed.
- "A tombstone counts as evidence" is tested by the existing `crash_during_retirement_of_a_witness` and
  `crash_during_retirement_keeps_the_retired_evidence` (a crash at every fault point, then the retire repeated) and by
  `r2_retire_as_destroyed_needs_an_empty_directory`. A mutant that does not count it fails all three.

