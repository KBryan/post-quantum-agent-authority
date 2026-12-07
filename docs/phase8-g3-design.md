# Phase 8, the open part of G3: retiring a replica that cannot be reached (design)

**Approved 2026-12-07 (option A); implemented** (`rust/src/keystore.rs`, `rust/tests/phase8_g3_unreachable.rs`). Below is the design as approved.
Refined by review finding R2 (`docs/phase8-r2-design.md`): a directory at the path must also hold the replica, and the
"empty directory" route below now needs `--retire-destroyed-replica`.

Design only, for approval. Nothing in `rust/src/` changes in this PR. It builds on #65, the top of the stage-2 stack.
Order of work: this design, its model and its reproduction; then the implementation, after approval.

## 1. What is still open

G3 (`docs/phase5-review-findings.md`) is fixed where the originals are reachable:
- **R2.** A retire needs a recorded witness that stays configured and has its state file.
- **R3a.** A retired replica that still exists is overwritten with a tombstone.

The finding names two parts that are not closed:
- **G3-u: originals that cannot be reached when they are retired.** No tombstone is written, so nothing stops them
  later.
- **G3-c: a whole-host clone.** Shown locally indistinguishable by `whole_host_clone_is_indistinguishable_locally`.

This design is about G3-u. G3-c is in it only as the boundary that no local rule can cross (§4).

## 2. Reproduction

[TEST] `rust/tests/phase8_g3_unreachable.rs`, `g3u_retiring_unreachable_originals_forks_the_store`. It asserts
today's unsafe behaviour. "Unreachable" is simulated by moving a directory away and back, as with an unmounted disk or
another host.

1. A key at `p` with witness `w` signs leaf 0. Both directories are copied to `p2` and `w2`.
2. The copy adds `w2` and retires `p` while `p` cannot be reached. This is allowed: `w` is recorded, never the
   primary, and stays configured. Nothing is marked.
3. The copy drops `w` the same way, while `w` cannot be reached. `w2` is now recorded and survives.
4. The originals come back while the copy is away. `w` records `p2` and `w2`, so the original is refused
   (`ReplicaDropped`) until it retires them. They cannot be reached, so again nothing is marked.
5. The original signs leaf 1. The copy comes back and signs leaf 1 for another digest.

Every open passes every current rule. Two signatures from one LM-OTS key break that key. For a recovery key, that
hands the account to whoever holds both.

[MC] `tla/StoreFork.tla`, `SF_Bug_RetireUnreachable`: `NoFork` is violated.

## 3. Cause

A store names its replicas by path. A retire of a replica it cannot reach therefore rests on the operator's word that
the replica is gone. That is the same kind of attestation G2 showed to be unsafe; R3a removed it only for replicas the
open can reach. A path does not identify a medium: a disk can be unmounted and mounted again, and another host has the
same paths.

## 4. Options

**A. Retire only what the open can mark (recommended).**
- **The rule.** `--retire-replica DIR` is refused unless `DIR` exists, so that the open writes its tombstone (R3a).
  The error is new: `RetireUnreachable { replica }`.
- **A replica that is really destroyed.** The operator makes an empty directory at its recorded path and retires it.
  The open marks that directory. Liveness is unchanged: every retire possible today is still possible, with one
  `mkdir`.
- **Effect** [MC, `SF_RuleA`, at the bounds of §5]: within one namespace, where a path names one medium at a time, no
  leaf is handed out twice, however the operator copies, detaches, reattaches, reconfigures and retires.
- **What it does not close.** The `mkdir` is itself the operator's word that the medium is destroyed. If the original
  survives elsewhere (a disk mounted again over the new directory, another host), the store forks [MC,
  `SF_RuleA_Recreate`: `NoFork` violated, trace 14].

  That is G3-c's boundary. No rule that reads only the local replicas can tell the two apart, and it falls under
  A-ONESTORE. What A changes is that the attestation is no longer silent: it takes a deliberate act at a named path,
  and the documentation says to do it only for a destroyed medium.
- **Cost:**
  - one check in `KeyStore::open` (`rust/src/keystore.rs`, the `retire_replicas` loop), one error variant, and its
    CLI message;
  - `rust/README.md` "Missing state files" and "Moving a key";
  - four existing tests retire a directory they have deleted. A prototype of the rule (reverted, not committed)
    failed exactly these, plus the reproduction:
    - `keystore.rs`: `retiring_the_only_witness_is_refused_even_with_the_opt_in`,
      `a_witness_can_be_retired_while_another_survives`;
    - `phase8_g2_generalisation.rs`: `review_f1_retire_a_deleted_witness_and_add_one_is_refused`;
    - `phase8_review3.rs`: `review3_former_primary_cannot_vouch_for_a_retire`.

    Each keeps what it tests (R2, F1, the third review) by making the empty directory first. Each also gets a twin
    that asserts the new refusal without it.

**B. A witness that cannot be copied.** A hardware monotonic counter (for example a TPM NV counter) or a remote
append-only witness service, which every store of the key must write. This closes G3-u and G3-c against an operator
who cannot copy that witness. It adds a component and a trust assumption (A-INDEP for that witness), so it is a
separate phase. It is not designed here.

**C. Document only.** Keep today's behaviour and state G3-u under A-ONESTORE. Rejected: A closes the case within one
namespace at the cost of one check.

## 5. Model: `tla/StoreFork.tla`

`KeyStoreReconfig.tla` (§13 of `tla/README.md`) has one process and every directory reachable. Its README lists
"retiring a directory that cannot be reached" and "a whole-host clone" as not modelled. This module is separate, so no
recorded result changes.
- **Directories.** Paths `p`, `w`, `p2`, `w2`. A path shows its original directory, nothing (detached), or, with
  `Recreate`, a new empty directory made while the original is detached. `Attach` shows the original again and hides
  the new one, as a mount does.
- **Two stores.** `Copy` makes the second from `p` and `w`. `Reconfig` edits either store's witnesses.
- **`Sign(s, Ret)`** is one open with retire set `Ret`, then one signature. It applies the open's rules:
  `ReplicaRetired`, `ReplicaStateMissing`, `ReplicaDropped`, R2's surviving witness and R3a's tombstones. With
  `RuleA`, every retired replica must be visible.
- **`NoFork`:** no leaf is handed out twice.

Configurations come from `gen_sf.py`: `Leaves` 3, at most 14 detach, attach, recreate and reconfig steps.
`tla/README.md` §20 has the results.

| Config | Setting | Expected |
|---|---|---|
| `SF_Bug_RetireUnreachable` | today's rules | `NoFork` violated (the reproduction) |
| `SF_RuleA` | option A | holds |
| `SF_RuleA_Recreate` | option A; the operator may recreate a detached path | `NoFork` violated (the boundary) |
| `SF_Can_Moved` | option A; canary | reachable: a move completes, both originals marked and the copy signing |

Not modelled: crashes during an open (`KeyStoreReconfig.tla` has them, and option A does not change the order of
writes); repair of a lost state file; frame and ERC-1271 allocation (the leaf rule is the same).

## 6. Implementation plan (after approval)

1. **The check and the error**, in `KeyStore::open`, before any read or write. The CLI names the path and says to
   make an empty directory there only if the medium is destroyed.
2. **Flip the reproduction.** `g3u_…` becomes `g3u_retiring_unreachable_originals_is_refused`: step 2's retire is
   refused and nothing is written.

   Negative control: the same test run against the code before the fix fails, because the retire is accepted. This
   is shown by a mutant that removes the check, run in the results directory.
3. **New tests:**
   - retiring an absent directory is refused and writes nothing;
   - retiring a recreated empty directory marks it, and the original, mounted again over it, is the boundary case
     (asserted as the documented limit, as `whole_host_clone_is_indistinguishable_locally` is);
   - the four existing tests adapted, with twins, as in §4.
4. **Documentation:**
   - `rust/README.md` (the procedures);
   - `docs/phase5-review-findings.md` G3;
   - the assurance ledger;
   - `docs/threat-model.md` (A-ONESTORE now names the recreate act).
5. **CI**, and the full Rust suite, kill-boundary test included, in a detached worktree.
