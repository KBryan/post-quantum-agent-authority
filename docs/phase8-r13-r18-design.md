# Review findings R13 and R18: a retire must mark the replica's own directory (design)

**Status: implemented** (options I and H, approved 2026-12-19; §7). Both reproductions in
`rust/tests/phase8_r13_r18.rs` are flipped. It refines R2 (`docs/phase8-r2-design.md`, option B) and G3 option A
(`docs/phase8-g3-design.md`).

## 1. Findings

The second independent review of Phase 8 stage 2 (2026-12-07, at `a89995a`) found two ways in which a retire marks a
directory other than the replica's, so that the original, seen again, is unmarked and a copy of the key and the
original each hand out the same leaf (AP2). Both need two stores of one seed (a copy, A-ONESTORE), as G3 does; G3's
fixes exist to make the originals refuse in that case.

- **R13 (medium, AP2).** R2's rule accepts a plain retire if the directory at the path holds this key's state file
  or tombstone. Any copy of the replica's state file passes. A stale copy of the replica's directory left beneath a
  mount point (the replica copied to a disk mounted over its path, or a repair made while the disk was unmounted)
  shows when the disk is unmounted; the retire accepts it, marks it, and the original, mounted again, is unmarked.
  Found by two reviewers independently (key store, [TEST]; formal, [MC] mutant `SFES` and a scripted trace).
  `StoreForkEvidence.tla` cannot show it: its directory recreated at a path is always empty (a probe invariant holds
  over all 4,407,836 states of `SFE_RuleB`).
- **R18 (low, AP2, hardening).** The retire checks the directory (`load_dir`, under the replica locks) and later
  writes the tombstone by path (`durable_write` on `state_file(dir)`, `rust/src/keystore.rs` `transact_inner`). If
  the disk is unmounted in between (a forced or lazy unmount; a plain `umount` fails while the open holds
  `.pqaa.lock` [ASSUMED]) and a directory shows at the path, the tombstone goes into it. Every check passed against
  the original. Found by two reviewers, by inspection.

## 2. Reproductions

[TEST] `rust/tests/phase8_r13_r18.rs`. Both assert the fork; the fix flips them. As in
`phase8_r2_mount_point.rs`, an unmounted disk is a directory moved away, with whatever was beneath the mount left at
its path; mounting it again moves it back and discards what was at the path.

- `r13_a_stale_copy_beneath_a_mount_point_forks_the_store`. Store A (`p`, witness `w`) signs leaf 0 after copies of
  `p` and `w` were left beneath their mounts. The key and witness are copied (store B: `p2`, `w2`). Both disks are
  unmounted; B retires `p` and then `w` through the stale copies (plain `--retire-replica`, no warning). Mounted
  again, `p` and `w` carry no tombstone, and A and B each sign leaf 1.
- `r18_the_tombstone_follows_the_path_not_the_checked_directory`. No stale copies. A file-system wrapper unmounts a
  retired directory just before its tombstone is written and leaves an empty directory at its path. A records `w2`
  (one open naming it a witness) and retires it that way, so `w2` survives unmarked; B, with `w2` as its recorded
  witness, retires `p` and `w` that way. Mounted again, the originals are unmarked, and A and B sign the same leaf.
  The steps are those of the model's `SFIRaceTrace`.

## 3. Cause

R2 asks "is there evidence of this key at the path?", and the tombstone is written "at the path". Both are questions
about a path. The property needs an answer about a directory: the one the store wrote as that replica. A path can
name another directory (a mount, a recreated directory), and a copy of a state file is indistinguishable from the
original by content.

## 4. Options

### R13

**I (recommended): record each replica directory's identity once, and require it at a plain retire.**
- State format v6 adds, per recorded replica path, the directory's inode number (`st_ino`, from the `.pqaa.lock` the
  open already holds there, or from the directory). It is recorded when the store first writes a replica at that
  path: at keygen, when a witness is added, when a missing replica is repaired, and, for a key written by an earlier
  version, at the first v6 open with that replica configured.
- It is **never changed** afterwards. A retired path loses its record with its entry; a path added again is recorded
  again.
- `--retire-replica DIR` is refused (`Error::RetireWrongDirectory { replica, recorded, found }`) unless the
  directory at `DIR`, read under the same lock as today's evidence check, has the recorded inode. A missing record
  (a replica no v6 binary has written) is refused the same way, and the message says how to record it: open once
  with that replica configured.
- R2's evidence rule stays, and so does `--retire-destroyed-replica` (an empty directory, the operator's statement).

Why the inode alone, and not the device too:
- Within one file system, two directories never share an inode number: a recreated directory, a restored backup and
  a copy all differ. That is what the reproductions use.
- Across file systems (a stale copy beneath a mount), a disk's root directory has its file system's root inode
  number (2 on APFS: [TEST] `stat` of `/`, `/System/Volumes/Preboot` and a mounted disk image on this machine; 2
  on ext4 [ASSUMED]), which no ordinary directory of the parent file system has. A replica in a
  subdirectory of a disk shows beneath the mount only if the whole path was recreated there, and then a match needs
  equal inode numbers on two file systems: possible, not likely. This is the residual.
- The device number (`st_dev`) would remove that residual, but it changes when a removable or network disk is
  mounted again (macOS assigns it at mount; Linux NFS mounts get an anonymous one) [ASSUMED]. Including it would refuse
  legitimate retires after a reboot. It is the variant **I+dev**, for the owner to choose.

Why "once", not on every write (**rejected: Refresh**). If the record followed every write, the copy could name the
originals' paths as its own witnesses while their stale copies show, write to them (recording them), and retire them.
That needs a witness that shows an older copy of itself, which A-MONO forbids; but A-MONO is an assumption about
operators (never restore a witness from a backup), and the record kept from the first write does not need it. The
model shows both with A-MONO assumed for the original store only: `SFI_Trace_Refresh` violates `NoFork`, and
`SFI_Trace_Refresh_RuleId` (the record kept) holds.

Also rejected:
- **D, documentation only**: state R2 for empty mount points and add "a path that shows a copy of this key's state" to
  G3's boundary list (as `docs/phase8-r2-design.md` §4 already does). It leaves AP2 open for an honest operator who
  moves every replica by copying, then retires the originals while a disk is unmounted.
- **A random replica ID file** (already rejected for R2): a copy carries it.
- **Freshness**: refuse a retire whose state is older than the merged state. In the reviewer's trace the stale
  copies equal the copied state, so it passes.

Costs:
- A replica moved to a new disk by copying its directory keeps the old record: a plain retire of it is refused. The
  procedure is to add the new directory as a replica (repair), then retire the old one while it is reachable, as
  `rust/README.md` already describes for moving a key directory.
- File systems whose inode numbers are not stable (some FUSE and network file systems) refuse plain retires: fail
  closed.
- A state-format change (v6), read by this version only; older binaries refuse v6 files (as for v4 and v5).

### R18

**H (recommended): write the tombstone through a handle to the checked directory.** The retire opens each retired
directory once (`O_DIRECTORY`), checks its identity (option I) and reads its state through that handle, and writes
the tombstone relative to it (`openat` for the temporary file, `renameat`, `fsync` on the handle). An unmount after
the check then leaves the handle on the original: the tombstone goes into the original (with a lazy unmount) or the
write fails (forced) and the open returns an error before the new replica set is written, so the copy still records
the original and cannot sign without it. This needs `openat`/`renameat` (the `libc` crate; the crate is Unix-only
already, `src/vfs.rs`), and the `Vfs` trait gains a directory-handle form of `read` and `durable_write` (`SimFs`
models a handle as the directory's identity).

Rejected:
- **Read back and compare devices** (one reviewer's suggestion; std only): after writing by path, read the tombstone
  through one file handle and require its device to equal the checked directory's. It cannot tell two directories on
  one file system apart; the R18 reproduction moves directories within one file system and would pass.
- **Rely on the open lock** (`umount` fails with EBUSY while `.pqaa.lock` is open): true for a plain unmount only
  [ASSUMED]; a lazy (`umount -l`) or forced unmount, or an automounter, does not wait.
- **Recheck the path's identity just before the write**: narrows the window, does not close it.

## 5. Model: `tla/StoreForkIdentity.tla`

A copy of `StoreForkEvidence.tla` (unchanged) with the independent reviewer's stale-copy actions (`ShadowCopy`,
`Reveal`, from their mutant `SFES`) and four constants:

- `RuleId` (option I): each store keeps, per path, the identity (`"orig"` or `"alt"`) of the directory it first
  wrote there; a plain retire needs the path to show that directory. Copying the key copies the records.
- `Refresh` (rejected): the record is rewritten on every write.
- `Split` (R18): the retire's check (`Check`, which also takes the merge) and its writes (`Commit`) are two steps;
  in between, a retired path may be unmounted and show another directory. A tombstone write to a path showing no
  directory fails (`Abort`, before the new replica set).
- `RuleHandle` (option H): `Commit` aborts unless every retired path still shows the directory that was checked
  (the handle's write lands there; an abort leaves the replica set unchanged).

- `AMonoAll`: A-MONO for every store (a configured witness always shows the original); `FALSE` assumes it for the
  original store only. Without A-MONO a store whose primary and witness both show older copies hands out a leaf twice
  on its own, with no retire (TLC found this, depth 10, in a first run that assumed A-MONO for the original store
  only); that is A-MONO's known necessity, not R13.

Abstractions: two different "alt" directories at
one path share an identity (this can only hide a violation); one record per store over-approximates the merge of
records across replicas.

Configurations (`gen_sfi.py`): `Leaves` 3, `MaxOps` 14 (7 in the `_Ops7` ones), `RuleA`, `Recreate`, `RuleB` and
`Shadow` on. The trace
configurations run a scripted behaviour (`SFIShadowTrace` is the reviewer's; `SFIRaceTrace` and `SFIRefreshTrace`
are new) and check `NoFork` and `Reached` (violated when the script completes).

| Config | Module | Setting | Expected | Result (TLC 2026.12.06.191047) |
|---|---|---|---|---|
| `SFI_Trace_Shadow_R2` | `SFIShadowTrace` | R13 as built | `NoFork` violated | violated (`NoFork`), 19 distinct states, trace 19 |
| `SFI_Trace_Shadow_RuleId` | `SFIShadowTrace` | option I | holds, script refused | **holds** [MC]: 12 distinct states, depth 12 |
| `SFI_Trace_Refresh` | `SFIRefreshTrace` | rejected Refresh, A-MONO for the original only | `NoFork` violated | violated (`NoFork`), 15 distinct states, trace 15 |
| `SFI_Trace_Refresh_RuleId` | `SFIRefreshTrace` | option I, A-MONO for the original only | holds, script refused | **holds** [MC]: 11 distinct states, depth 11 |
| `SFI_Trace_Race_R2` | `SFIRaceTrace` | R18 as built | `NoFork` violated | violated (`NoFork`), 20 distinct states, trace 20 |
| `SFI_Trace_Race_RuleId` | `SFIRaceTrace` | option I without H | `NoFork` violated | violated (`NoFork`), 20 distinct states, trace 20 |
| `SFI_Trace_Race_Handle` | `SFIRaceTrace` | options I and H | holds, script refused | **holds** [MC]: 9 distinct states, depth 9 |
| `SFI_RuleId_Ops7` | `StoreForkIdentity` | option I, `MaxOps` 7 | holds | **holds** [MC]: 25,445,238 distinct states, depth 12 |
| `SFI_RuleId_Handle_Ops7` | `StoreForkIdentity` | options I and H, `MaxOps` 7 | holds | **holds** [MC]: 30,095,958 distinct states, depth 16 |
| `SFI_RuleId` | `StoreForkIdentity` | option I, `MaxOps` 14 | holds | **incomplete**: no violation in 76,307,306 distinct states, stopped at the 2-hour cap at depth 13 |
| `SFI_RuleId_Handle` | `StoreForkIdentity` | options I and H, `MaxOps` 14 | holds | **incomplete**: no violation in 72,894,807 distinct states, stopped at the 2-hour cap at depth 14 |
| `SFI_Can_Moved` | `StoreForkIdentity` | options I and H; canary | reachable | violated as intended (`Can_Moved`), 37,413 distinct states, trace 7 |

`SFI_Can_Moved` stops at its first trace; the other violations are the ones expected. Run 2026-12-19, 2 to 5 workers.
The machine slept for about 4 of the 6.2 hours that the two capped runs record as wall time (22,292 s), so they ran for about
2 hours.

**Correction.** The module as first merged left out a rule that the code has: a retire needs a recorded witness that no
state records as a former primary. Without it `SFI_RuleId` violated `NoFork` (13,330,365 distinct states, trace 12, 7
operations): the original store drops its witness `w` while its path `p` shows a stale copy, and the copied store then
counts the original `p`, a former primary, as its witness. The code refuses that. The table is from the corrected module.

**What it shows, and what it does not.**
- With 7 operations the state space is covered completely, and both options hold. That bound is enough to find the
  violation of the uncorrected module.
- It is not enough to reach R13 or R18 themselves: the scripted attacks need 14 and 12 operations, 19 and 20 states. With
  `MaxOps` 14 the runs hit their cap at depth 13 and 14, so they say nothing about those depths.
- That the options stop the two attacks rests on the scripted configurations, and on the Rust tests once implemented. No
  other attack of that length is excluded.
- Random simulation was tried and gave no evidence either way: its traces average 12 to 13 states, and without the
  fixes it found no violation in 10,390,098 (R13) and 11,658,938 (R18) states.

## 6. Implementation plan (after approval)

1. `rust/src/vfs.rs`: a directory handle (`open_dir`, `identity`, `read_at`, `durable_write_at`) for `RealFs`
   (`openat`, `renameat`, `fsync`; `libc`) and `SimFs`.
2. `rust/src/keystore.rs`: state format v6 (`PQAAST06`) with `replica_ids: BTreeMap<String, u64>`; recorded at
   keygen, repair and witness addition, and for an unrecorded configured replica at open; merged per path (replicas
   that disagree on a path's record make a retire of that path refuse); never rewritten. In `transact_inner`, each
   retired directory is opened once as a handle under the locks; `RetireWrongDirectory` before the `keep` write;
   the tombstone written through the handle.
3. Tests: flip both reproductions (the retire through the stale copy is refused with `RetireWrongDirectory`; the
   unmount before the tombstone makes the open fail, or marks the original, and no leaf is handed out twice); a v5
   key opened by v6 records its configured replicas; a missing record refuses; a moved replica follows the
   documented procedure; crash points inside the retire (the kill test and `keystore_crash.rs`) still pass.
4. Negative controls: a mutant that skips the identity check fails the R13 test; one that writes by path fails the
   R18 test.
5. Docs: `rust/README.md` (retire and moving a replica), `docs/protocol-spec.md` §7 (format v6),
   `docs/phase5-review-findings.md`, `docs/assurance-ledger.md`, `docs/threat-model.md`,
   `docs/authority-properties.md` (AP2-scope wording that the reviewers found overstated), `tla/README.md` §21
   ("empty mount point").

## 7. As implemented

As §4 and §6, with these differences:

- **`rustix`, not `libc`.** The crate forbids `unsafe` code, and calling `openat` through `libc` needs it. `rustix` is a
  new dependency of the signer; it was already in the lock file through a test dependency.
- **A repair keeps the record.** §4 says the identity is recorded when a missing replica is repaired. That is so only if
  the path has no record. A repair made while the disk is unmounted writes into the mount point, and recording that
  directory would bring R13 back.
- **A disagreement is kept.** The merge unites the records of all files, so a path recorded with two identities stays
  that way and cannot be retired plainly.
- **Two ways a retire is refused share one error:** `recorded` is empty if no file has a record for the path.

**Residuals.**
- The inode number alone is recorded (not the device), so a copy on another file system with the same number passes (§4).
- The first open by this version records the directory each path then shows. If that is a stale copy, the copy is
  recorded: the later retire of the real directory is refused.
- A file system may give a deleted directory's inode number to a new one. The original is then gone, so nothing forks.
- The `.pqaa.lock` files are still opened by path, before the handles. An unmount and mount in that gap can leave
  another process's lock unseen; the identity check still decides which directory is marked.
- `--retire-destroyed-replica` is unchanged: it trusts the operator.
