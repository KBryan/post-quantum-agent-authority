# TLA+ models of PQAA (spec §6–§8)

Every result here is **[MC]**: TLC model checking with small, fixed constants. It shows that
no counterexample exists *within those bounds and under the stated abstractions*. None of
it is a proof. The spec is [`docs/protocol-spec.md`](../docs/protocol-spec.md) on
`research/v0.1` (it includes the `callGas` change and the §7.3 update from the Rust review).

| File | Contents |
|---|---|
| `KeyStore.tla` | Signer key store, spec §7 (property P1, crash/rollback rules, A-MONO) |
| `Account.tla` | On-chain account, spec §4–§6, adversarial environment (P2–P9) |
| `MCAccount.tla` | Concrete constants for the `MC_*.cfg` configurations |
| `FrameSigner.tla` | Nonce-bound one-time keys for EIP-8141 frame transactions: signer, chain with reorgs and rotation, adversarial builder (§8) |
| `FS_*.cfg`, `gen_frame.py` | Its configurations and their generator |
| `RecoveryRace.tla`, `RR_*.cfg` | An operational-key holder racing recovery rotations (finding G5, §16) |
| `StartNonce.tla`, `SN_*.cfg` | The first nonce a sponsor-sent rotation may install (§25) |
| `KeyStoreFrame.tla`, `KSF_*.cfg` | `KeyStore.tla` driven by the Rust frame allocator (per-nonce leaf windows) (§9) |
| `KS_*.cfg`, `MC_*.cfg` | One TLC configuration per check |
| `results/*.out` | TLC output, including every counterexample trace |
| `results/SUMMARY.md` | Table generated from `results/*.out` by `summarize.py` |
| `run.sh`, `gen.sh` | Run one config; regenerate an `MC_*.cfg` |

Running a check: `TLA2TOOLS=/path/tla2tools.jar ./run.sh KeyStore KS_AMONO` or
`./run.sh MCAccount MC_Safety3`. Results were produced with OpenJDK 17.0.21.1, `-workers 2
-Xmx3g`, four configs at a time on a 15-core / 24 GB machine. TLC's deadlock check is off: a finished system may stop.

**TLC version.** Every result comes from TLC source revision `5073dc5`. The first line of each
`results/*.out` records the build:
- 132 results: `Version 2026.12.03.193208 (rev: 5073dc5)`, the `tla2tools.jar` asset of the TLA+
  v1.8.0 release as of 2026-12-03;
- 87 results, every `FS_*` configuration of `FrameSigner.tla`, `KS_SINGLE` (22), the `G1_*` and `RB_*`
  configurations of §17 (19), the four `RR_*` of `RecoveryRace.tla` (§16), the seven `RD_*` of
  `RecoveryDrec.tla` (§18), the eight `RV_*` of `RecoveryReplay.tla` (§19), the four `SF_*` of `StoreFork.tla`
  (§20), the four `SFE_*` of `StoreForkEvidence.tla` (§21), the seven `RBF_*` of `RotationBindFrom.tla` (§22) and
  the twelve `SFI_*` of `StoreForkIdentity.tla` (§24):
  `Version 2026.12.06.191047 (rev: 5073dc5)`, the source build below, kept in the `tlc-5073dc5` release. The 22 `FS_*` and `KS_SINGLE` results were first produced
  with an earlier build, `2026.12.01.201816 (rev: faafd17)`, and re-run on 2026-12-06. Every one
  reproduced its earlier result: the same verdict and exit code; for the seven that hold, the same
  distinct states and depth; for the fifteen violations, the same property and trace length.

**Getting the jar.** Download the `2026.12.06.191047 (rev: 5073dc5)` build used for the re-run
from this repository's [`tlc-5073dc5` release](https://github.com/KBryan/post-quantum-agent-authority/releases/tag/tlc-5073dc5)
(SHA-256 `2889a6576c1e90dbd53916051b03a5dfd2d6e0ef6a0de85976d2f8d97ae1c77c`), and save it as
`tla/tla2tools.jar`, which git ignores.

TLA+ itself publishes v1.8.0 as a rolling pre-release: its jar is replaced as TLA+ changes, and
neither the 2026-12-03 nor the 2026-12-01 build can still be downloaded (on 2026-12-06 it was
`2026.12.06.053005`, rev `ee917f6`). To build the same source yourself, build TLC at `5073dc5`:

```sh
git clone https://github.com/tlaplus/tlaplus && cd tlaplus && git checkout 5073dc5
cd tlatools/org.lamport.tlatools
ant -f customBuild.xml info compile compile-test dist   # writes dist/tla2tools.jar; needs JDK 17, Ant, git history
```

The jar reports its own build time with `rev: 5073dc5`. Built this way on 2026-12-06, it
reproduced `KSC_AMONO` and `KSR_AMONO` exactly (states generated, distinct states and depth), and
`KSC_Bug_NoTombstone` violated `AP1C` with the recorded 17-state trace. A control that stops on a
violation reports a different state count from run to run with two workers; its trace does not
change.

## 1. KeyStore.tla (spec §7)

**State.** One LMS key with `N` leaves. Each replica (a primary `p` and a witness `w`) holds
a persistent `[next, floor, bound]`. The process holds the same thing in memory. There are
offline backups, a set of unreachable replicas, and one client request per operation in
`Ops`. Each request moves through `idle → wrsv → bind → wbind → sign → done`. A signature
on leaf `n` for operation `o` is the digest `<<n, o>>`, because the EIP-712 digest commits
to `nonce = n`.

**Actions → spec.**

| Action | Spec |
|---|---|
| `Reserve`, `Bind`, `BindRefused`, `Sign` | §7.1 leaf state machine. `reserve` stops `R` leaves short of `N` (the exhaustion reserve); only the Rotate (`Rotator`, `reserve_for_rotation`) may take the last `R`, and like the implementation it takes `next`, so it uses an ordinary leaf while one is left. `bind` only for Reserved (`floor ≤ n < next`, no digest) or the same `Bound(D)`. Sign only for `Bound(D)`, after the binding is durable. A request whose op is already bound resumes with a durable write before it signs, as the implementation's `sign()` rewrites the merged state to every replica first; so a binding left only in memory by a failed write is never signed. Under `InvPolicy = "ISSUED"` the `Invalidate` is bound only when every target is below `next` (§7.3). |
| `StartWrite`, `WriteReplica` | §7.2 durable write: snapshot memory, then write every replica in any order. Each replica write is atomic (tmp + fsync + rename + dir fsync). `SerializeWrites` = mutex + `flock`. |
| `WriteFails`, `Outage`, `Heal` | §7.3 unreachable replica ⇒ the operation fails; never write to fewer replicas |
| `Crash` | §7.3 crash at any step. A request holding a durable reservation MAY keep it across the restart (separate reserve and sign processes); other in-flight leaves are lost. |
| `Open`, `Repair` | §7.3 recovery: `next = max`, union of bindings, `Equivocation` halts signing, `RollbackDetected`. Differing replicas are repaired before any further operation (`WriteBackOnOpen`). |
| `ChainSync` | §7.3 `next := max(next, maxUsed+1)`. Leaves skipped by the jump and Reserved leaves `≤ maxUsed` are burnt (`floor`). |
| `Backup`, `Restore` | Restore-from-backup of a replica subset allowed by `RollbackMode` |
| `Include` | Compromised relayer: may put any released signature on chain, or withhold it forever. Including the `Invalidate` (`Invalidator`) also marks its `InvTargets` used, issued or not; those not already used are recorded in `withdrawn`. |

**Properties.** `P1`: no leaf released for two digests. `P1Bound`: no leaf is ever bound, even
only in memory, to two digests. `CrashWaste`: every burnt leaf was held by a request that
crashed or failed, or was burnt by chain sync. `NoSyncJump`: under A-MONO the chain-sync
jump never moves `next`. `MonoNext` (action property): `next` never decreases on a replica
that is never restored, and never decreases in memory while the process stays up.
`Can_Withdrawn` (a canary, expected to be violated): a released signature for an ordinary
op is withdrawn by an included `Invalidate`. `TailForRotate`: no leaf of the reserve is ever
bound, even only in memory, to anything but the Rotate. `TailOnChain`: on chain, a leaf of
the reserve is used only by the Rotate's own signature, never by another op and never
withdrawn by an `Invalidate`. `Can_RotateInTail` (canary): the Rotate is signed on a leaf of
the reserve.

**Constants.** `Replicas = {p, w}`, `Witness = w`, `N = 3`, `Ops = {o1, o2}` (two
concurrent requests), `ChainSyncOn = TRUE`, `Invalidator = NoOp`. The `KS_INV*` and
`KS_Can_Withdrawn` configs replace `o2` with `i1`, an `Invalidate` naming leaf 1
(`InvTargets = {1}`). `R = 0` and `Rotator = NoOp` except in the `KS_ROT*` and
`KS_Can_RotateInTail` configs: `R = 1` (the default), with `o2` replaced by `r1`, the Rotate
(and, in `KS_ROT_INV*`, `o1` by `i1`). The rest are per config, below.

## 2. Account.tla (spec §4–§6)

**State.** `chain` is a sequence of blocks. Each block holds one transaction, the event it
produced, the full account state after it, and its timestamp, so "same transaction" = "same
block" = "same TLC step". The other variables are `now`, `released` (every signature an
honest signer released, all of them known to the adversary), the honest signers' cursors,
and a reorg counter. The account state is `[epoch, master, used, grants, appr]` (§4).

**Transaction processing** (`Process`) follows §6.1 steps 1–5 in order, then the §6.2
chain checks and consumption, then the §6.3 effect. A failed check reverts and nothing
changes. Where the spec is silent the model follows `contracts/src/PQAuthorityAccount.sol`:
- `Revoke` requires `op.grantId` to be the target or one of its ancestors (a grant-chain check).
- `Invalidate` needs a non-empty set of target leaves, no scope item and no live authoriser,
  consumes no use, and adds `<<keyId, n>>` to `used` for each target `n`, where `keyId` is the
  signing key's. Each block records the pairs it burnt (`ev.burnt`). `BugInvalidateAnyKey`
  burns the leaves of a key the operation names instead, for the counterexamples in §3.2.
- Value is pre-deducted from budgets and refunded if the call fails.
- `ApproveRule` selects the `ApproveTyped` rule. `REPLACE` is the contract's: a currently valid
  approval may be replaced only through its own grant or a grant above it (the master is above
  every grant). `IMPL` is the contract's earlier rule (a valid approval is never replaced), and
  `SPEC` the spec's original "absent or expired" rule (issue S3, §6 below). Both are kept only
  for the counterexamples in §3.2.

**Environment.**

| Actor | Modelled as |
|---|---|
| Honest master and honest agent `ak1` | `HonestSign`: sign an intent on the next fresh leaf |
| Signer with a broken store (`DoubleSign`) | `DoubleSignStep`: re-signs an already used leaf for another intent (A-MONO violated) |
| Compromised relayer | `RelayerSubmit`: replays, reorders or withholds any released signature, on any fork, at any time. Chooses the gas (`GasGrief`: under-funded `callGas`) and, where targets may fail, the inner-call outcome. |
| Adversarial agent `ak2` (`Compromised`) | `AdvSubmit`: any template in `AdvIntents` on any nonce. Templates exceed scope or `maxValuePerCall`, sub-delegate wider authority, use revoked grants, revoke as a non-live authoriser, attempt master takeover, and (in the `Invalidate` configurations) invalidate leaves while naming the honest agent's key. |
| Forger | `AdvSubmit` on a `(key, leaf)` with **two distinct released messages**: any message (idealised OTS security) |
| Downgrade | `AdvDowngrade`: signatures under a weak algorithm id 2 that anyone can forge for any key |
| Chain | `Reorg(k)`: drop the last `k ≤ MaxReorgDepth` blocks (at most `MaxReorgs` times). Dropped transactions stay known and can be re-included. |
| Time | `Tick`: `now` advances to `MaxTime`; deadlines, windows and expiry use it |

Domain `"A"` is this account on this chain. Domain `"B"` stands for any other (account,
chainId) pair. The honest agent signs for both domains with one key (P3).

**Properties** (all are invariants over the current chain; every reorged history is itself
a reachable state, so they hold "on every chain history"):

| ID | Formula | Meaning |
|---|---|---|
| P2 | `P2` | No two blocks share `(keyId, leaf)`, and no `(keyId, leaf)` backs two different accepted operations, counting signature-based ERC-1271 acceptances in the view variant |
| P3 | `P3` | No operation accepted twice; every accepted op was signed for domain A |
| P4 | `P4` | For every grant, value moved through it and its descendants ≤ initial `valueBudget`, and uses ≤ `maxUses` (ghost counters charged to the whole chain) |
| P5 | `P5` | No `Execute`/`ApproveTyped`/`Grant` through a chain containing a grant revoked in an earlier block of the same chain; `isValidSignature` rejects approvals made through a revoked chain |
| P6 | `P6` | Whatever a child grant did, its parent chain alone was authorised to do in the same pre-state (same item, value, time) |
| P7 | `P7`, `Authentic` | Every accepted signature was verified under LMS, the algorithm its keyId commits to; every accepted op was released by its key's holder, made with a compromised key, or forged on a double-signed leaf |
| P8 | `P8` | The block's leaf is unused before and used after; nothing else is consumed except the leaves an `Invalidate` burns, which are all the signing key's own; and every honoured ERC-1271 approval's leaf is consumed |
| — | `Withdrawn` | Once a block has burnt `(keyId, n)` with `Invalidate`, no later block on that chain accepts an operation on `(keyId, n)` |
| P9 | `P9`, `P9R`, `P9Effect` | Temporal, see §4 |

## 3. Results

Distinct-state counts and TLC wall-clock times are copied from `results/*.out`
(`results/SUMMARY.md` lists every run).

### 3.1 Properties that hold [MC]

| Property | Config | Constants (beyond the defaults in §1/§2) | Distinct states | Time | Result |
|---|---|---|---|---|---|
| P1, P1Bound, CrashWaste, NoSyncJump, MonoNext | `KS_AMONO` | A-MONO (witness never restored), serialised writes, repair on open, ≤2 crashes, ≤2 restores, ≤1 extra backup, ≤1 replica outage | 23,388,373 | 301 s | holds [MC] |
| same | `KS_AMONO_noWB` | as above, no repair on open | 24,317,608 | 286 s | holds [MC] |
| same | `KS_AMONO_L` | ≤3 crashes, ≤3 restores, ≤2 extra backups, no outages | 65,075,690 | 881 s | holds [MC] |
| same, with `Invalidate` | `KS_INV` | `KS_AMONO` with `Ops = {o1, i1}`; i1 invalidates leaf 1; `InvPolicy = "ISSUED"` | 21,346,365 | 275 s | holds [MC] |
| P1, P1Bound, CrashWaste, MonoNext | `KS_INV_ANY` | as `KS_INV` with `InvPolicy = "ANY"`: the client may name leaves the store has not issued | 24,076,536 | 326 s | holds [MC] |
| P1, P1Bound, CrashWaste, NoSyncJump, TailForRotate, TailOnChain, MonoNext | `KS_ROT` | `KS_AMONO` with `Ops = {o1, r1}`; r1 is the Rotate; `R = 1` | 13,674,339 | 186 s | holds [MC] |
| same | `KS_ROT_INV` | `Ops = {i1, r1}`; i1 invalidates leaf 1, outside the reserve; `R = 1` | 11,891,087 | 160 s | holds [MC] |
| P2, P3, P4, P5, P6, P7, P8, Authentic, Forged | `MC_Safety3` | keys mk1, mk2, ak1, ak2; ak2 compromised; ak1's store double-signs; 2 leaves/key; `MaxTime = 2`; ≤3 grants; chains of ≤3 blocks; 1 reorg of depth ≤2; gas griefing and failing targets on; contract approve rule (replacement through the same grant or one above); 6 honest intents (including a master approval of m1 that may replace ak1's), 11 adversarial templates | 2,733,920 | 525 s | holds [MC] |
| same | `MC_Safety` | as above with chains of ≤4 blocks | 11,235,344 | 2,175 s | holds [MC] |
| P2–P8, Withdrawn, Authentic, Forged with `Invalidate` | `MC_Inv` | `MC_Safety3` plus: the master and ak1 may each sign an `Invalidate` of their own leaf 0; the compromised ak2 may submit an `Invalidate` naming ak1's leaves 0 and 1 through its own grant g2, and one naming ak1's leaf 1 through ak1's grant g1 | 42,987,902 | 6,816 s | holds [MC] |
| P2, P4, P5, P6, P8 at delegation depth 3 | `MC_Deleg` | keys mk1, ak2 (compromised); 4 leaves; ≤4 grants; chain g2 → g3 → g4 with wider declared params at every level; g2 may replace g4's approval of m1 from above; master may revoke g2; ≤5 blocks | 633,424 | 179 s | holds [MC] |
| P7, Authentic under downgrade attempts | `MC_Down_P7` | `MC_Safety3` plus weak-algorithm (id 2) signatures for any key | 112,794 | 16 s | holds [MC] |
| P9R, P9Effect | `MC_Live_P9R` | keys mk1, ak1, ak2; `MaxTime = 1`; 1 reorg of depth 1; contract approve rule; `callGas` check on; relayer may under-fund gas; ak2 may approve m1; the master also approves m1 and may replace any approval of it | 7,740 | 2 s | holds [MC] |
| P9R, P9Effect | `MC_Live2_P9R` | 4 keys, 3 leaves, `MaxTime = 2`, 2 reorgs of depth ≤2, master revoke + rotate, two honest Executes sharing a budget, adversarial co-delegate that approves and spends | 5,356,623 | 1,840 s | holds [MC] |
| P9R, P9Effect with `Invalidate` | `MC_Live_Inv_P9R` | `MC_Live_P9R` plus: ak1 may sign an `Invalidate` of its own leaf 0; the compromised ak2 may submit an `Invalidate` naming ak1's leaves 0 and 1 | 102,828 | 18 s | holds [MC] |

### 3.2 Counterexamples TLC must find (the models have teeth)

| Config | What is broken | Violated | Trace states | Counterexample |
|---|---|---|---|---|
| `KS_ALL` | all-replica restore allowed (A-MONO violated) | P1 | 22 | o1 signs leaf 0; the relayer withholds it; crash; both replicas restored from the key-generation backup; recovery sees `next = 0`, with no `RollbackDetected`; o2 signs leaf 0 |
| `KS_PARTIAL` | each restore partial, but two in a row | P1 | 23 | as `KS_ALL`, with p and then w restored separately while the process is down (issue S2) |
| `KS_RACE` | durable writes not serialised, no rollback at all | P1 | 25 | an older snapshot is renamed over a newer one; after a crash leaf 1 is re-issued (issue S1) |
| `KS_RACE_MONO` | same | MonoNext | 7 | `next` decreases on a replica that was never restored |
| `KS_ROT_NOTAIL` | `reserve` ignores the reserve (`BugNoTail`) | TailForRotate | 12 | r1 takes leaf 1; a failed write loses o1's leaf 0; o1 retries and binds leaf 2, the reserve |
| `KS_ROT_INV_TAIL` | the master invalidates the reserve (i1 names leaf 2) | TailOnChain | 15 | r1's reservation of leaf 1 is lost in a crash; r1 retries and gets leaf 2; i1, now naming an issued leaf, is signed and included, so the Rotate can never land |
| `KS_INV_ANY_JUMP` | `Invalidate` names a leaf not yet issued (`InvPolicy = "ANY"`) | NoSyncJump | 12 | i1 is signed on leaf 0 naming leaf 1; the relayer includes it; chain sync moves `next` past leaf 1, burning it unused |
| `MC_Bug_View1271_P2` | ERC-1271 verifies the PQ signature in a view, without consuming | P2 | 4 | ak1's store double-signs leaf 0 (for domains A and B); the honest op on leaf 0 lands on chain, and a forged 1271 signature on the same leaf is also honoured |
| `MC_Bug_View1271_P8` | same | P8 | 2 | a 1271 signature is honoured while its leaf is unconsumed |
| `MC_Bug_ConsumeOnSuccess_P2` | `used` set only when the inner call succeeds | P2 | 3 | an Execute with a failing call lands, then the same leaf is used again |
| `MC_Bug_ConsumeOnSuccess_P3` | same | P3 | 3 | the same signed op is accepted twice |
| `MC_Bug_ConsumeOnSuccess_P8` | same | P8 | 2 | a use is consumed without the leaf |
| `MC_Bug_NoAncestorCheck_P4/P5/P6` | `authorised`/`live` check only the grant itself | P4, P5, P6 | 3, 5, 3 | ak2 creates a wide child g3: spends beyond g2's budget (P4); approves after g2 is revoked (P5); does what g2 could not (P6) |
| `MC_Bug_NoAncestorCheck_Deleg_P4/P6` | same, depth-3 chain | P4, P6 | 5, 4 | the same through g2 → g3 → g4 |
| `MC_Bug_NoAlgCommit_P7` | `keyId = H(pk)`; algorithm taken from the envelope | P7 | 2 | a weak-algorithm forgery under an honest key is accepted |
| `MC_Bug_NoDomain_P3` | digest does not bind chainId / account | P3 | 3 | ak1's signature for domain B is replayed on A |
| `MC_P5Literal` | none (protocol as specified); checks P5's literal wording | P5Literal | 5 | revoked g2's key still revokes its child g3 (issue S5) |
| `MC_Live_P9` | none; unrefined P9 | P9 | 12 | the master's valid approval of m1, which ak1's grant cannot replace, blocks ak1's `ApproveTyped(m1)` forever (issue S4) |
| `MC_Live_SPEC_P9R`, `MC_Live2_SPEC_P9R` | spec's approve rule ("absent or expired") | P9R | 11, 7 | ak2 approves m1; the master revokes ak2's grant; ak1's `ApproveTyped(m1)` still reverts (issue S3) |
| `MC_Live_IMPL_P9R` | the contract's earlier rule: a valid approval is never replaced | P9R | 12 | ak2 approves m1; the master revokes ak2's grant; ak1 approves m1; the master's own `ApproveTyped(m1)` then reverts `AlreadyApproved` for as long as ak1's approval is valid, although the master is above ak1's grant |
| `MC_Bug_InvalidateAnyKey_P8` | `Invalidate` burns the named leaves of any key, not only the signer's | P8 | 2 | the compromised ak2's `Invalidate` burns ak1's leaves 0 and 1 |
| `MC_Live_Bug_InvalidateAnyKey_P9R` | same | P9R | 8 | ak1 signs an `Execute`; the compromised ak2's `Invalidate` burns ak1's leaf 0, so ak1's op stays viable and is never included |
| `MC_Live_NoGasCheck_Effect`, `MC_Live2_NoGasCheck_Effect` | no `callGas` check | P9Effect | 13, 6 | the relayer submits ak1's Execute with too little gas; the call fails, and the leaf and use are burnt |

Liveness traces end in a lasso: the last state stutters forever while the honest op stays
viable and unincluded.

### 3.3 Reachability canaries

Each `MC_Can_*` invariant states that something does **not** happen. TLC refutes every
one, so each of these behaviours is reachable and the passing safety results are not
vacuous:
- an op accepted on a forged, double-signed leaf;
- an op signed with a compromised key;
- a wide child grant created, and used through a chain of depth 2 and of depth 3;
- a revoke, a master rotation, and a valid ERC-1271 approval;
- a valid approval replaced by another `ApproveTyped` (`MC_Can_Replaced`);
- a failed inner call;
- a reorg;
- a signature released for the other domain;
- an `Invalidate` included (`MC_Can_Invalidated`), a released operation withdrawn by its own
  key's `Invalidate` and never included (`MC_Can_WithdrawnBlocked`), and an `Invalidate` naming
  a leaf that had already been used, a cancel that lost the race (`MC_Can_InvalidateLostRace`).

## 4. P9 (trust liveness): formalisation and fairness

`SpecViable(s)` encodes P9's preconditions for a released honest operation:
- it is signed for this domain and within its deadline;
- its nonce is unused, or was burnt by another key's `Invalidate` (`ForeignBurnt`). A leaf its
  own key invalidated excuses the op (spec P9's exception); one burnt by anyone else does not,
  so a broken `Invalidate` cannot make P9 hold vacuously;
- its key is the master, or every grant on its chain is live (not revoked, current epoch,
  inside its window) with uses, budget, per-call value and scope for the op. An `Invalidate`
  needs only its key to match its grant's, as in the contract;
- an `ApproveTyped` has `approvalExpiry > now`.

`SpecViableR` adds "no approval of the same digest is currently valid that this op's grant
cannot replace" (one made through a grant that is neither the op's grant nor below it). The
properties are:
- `P9  ≜ ∀ s: <>[](s ∉ released ∨ OnChain(s) ∨ ¬SpecViable(s))`
- `P9R`: the same with `SpecViableR`
- `P9Effect ≜ ∀ s: <>[](s ∉ released ∨ OnChainWithSuccessfulCall(s) ∨ (¬OnChain(s) ∧ ¬SpecViableR(s)))`.
  An op that is on chain with a failed call is not excused.

**Fairness assumptions** (`LiveSpec`):
1. Weak fairness of `HonestInclude(s)` for every possible honest signature: if a released
   honest op stays includable, some honest path eventually includes it with full gas. The
   relayer may still withhold, reorder, front-run, or submit with too little gas.
2. Reorgs are bounded: at most `MaxReorgs` of depth ≤ `MaxReorgDepth`.
3. Nothing else is fair. The adversary may act or idle, honest signers need not sign, and
   time may stop.
4. Honest targets never revert (`TargetsMayFail = FALSE`), so any failed inner call comes
   from the relayer.

`MaxChain` limits only adversarial submissions. Honest inclusion is never cut off by the
bound, which would otherwise create false liveness violations. The chain stays finite
because each block consumes a distinct `(keyId, leaf)`.

## 5. Spec §7.3 update (Rust review): how the model covers it

1. *Reserved-without-digest leaves MAY persist across restarts.* `Crash` lets any request
   with a durable reservation keep it and call `bind` after recovery. P1 and P1Bound still
   hold under A-MONO in `KS_AMONO`, `KS_AMONO_noWB` and `KS_AMONO_L`.
2. *Chain sync burns skipped leaves and Reserved leaves ≤ maxUsed.* A persistent `floor`
   (max-merged on recovery) blocks `bind` below it; `BindRefused` returns an error. In the
   model, chain sync burns surviving reservations, while under A-MONO its jump never moves
   `next` (`NoSyncJump`).
3. *Unreachable replica ⇒ operation fails.* `Outage`/`Heal` plus `WriteFails`. A write
   never completes on fewer replicas, and the failed request's leaf counts in `CrashWaste`.
4. *Differing replicas are repaired before any further operation.* `Open` computes the
   differing set and `Repair` writes the merged state. Every request action waits for the
   repair (`Ready`). `KS_AMONO_noWB` shows P1 does not depend on repair as long as A-MONO
   holds; repair still matters for the next rollback (issue S2).
5. *Invalidation targets SHOULD be leaves the store has already issued.* With the rule
   (`KS_INV`) every property holds, `NoSyncJump` included. Without it (`KS_INV_ANY`) P1,
   P1Bound, CrashWaste and MonoNext still hold, so the rule protects leaves, not single
   use, and `KS_INV_ANY_JUMP` shows the jump it prevents. `KS_Can_Withdrawn` shows a
   released signature being withdrawn.
6. *The last `R` leaves are held back for `Rotate`, and a master MUST NOT invalidate them.*
   With `R = 1`, `KS_ROT` and `KS_ROT_INV` show that only the Rotate is ever bound in the
   reserve (`TailForRotate`) and that on chain only the Rotate uses it (`TailOnChain`), under
   crashes, rollback and outages; `KS_Can_RotateInTail` shows the Rotate does reach the
   reserve. `KS_ROT_NOTAIL` shows the reserve is what keeps ordinary ops out. The MUST NOT
   is not implied by the "targets already issued" rule: `KS_ROT_INV_TAIL` names the reserved
   leaf after the Rotate has reserved it, so it counts as issued, and the Rotate can never land.

## 6. Spec issues found

Numbered S1–S10. Each says whether TLC demonstrates it [MC] or whether it is an analytical
observation that was not model-checked [ANALYSIS]. The model does **not** patch any of
them away: where the spec and the contract differ, both behaviours are configurable.

**S1. §7.2 must require serialised durable writes. [MC, `KS_RACE`, `KS_RACE_MONO`]**
§7.2 defines one durable write but does not say that concurrent writes (two threads, or
the separate `reserve` and `sign` processes that §7.3 now allows) must be serialised.
Without that, P1 fails with no rollback at all (25-state trace):
1. Request o1 snapshots `next = 1`.
2. Request o2 reserves leaf 1, binds it, writes, and signs `<<1, o2>>`.
3. o1's older snapshot is renamed over both replicas.
4. The process crashes and recovers with `next = 1`.
5. Leaf 1 is reserved again and signed for o1.

`MonoNext` breaks after 7 steps. The Rust store already takes an in-process mutex plus
`flock` on every replica and reloads under the lock (`rust/README.md`). The spec should
make this normative: *all reads-modify-writes of the store are serialised across threads
and processes*.

**S2. A-MONO has to be read literally: "partial" restores can add up to a total one. [MC, `KS_PARTIAL`]**
With every individual restore partial (never all replicas at once), TLC finds a P1
violation:
1. Leaf 0 is signed for o1.
2. The process crashes.
3. The primary is restored from the key-generation backup, then the witness is restored too.
4. On recovery both replicas agree (`RollbackDetected` is not even raised), and leaf 0 is
   signed for o2.

A-MONO as written ("at least one replica is never rolled back") excludes this, but
operators will read "restore one replica at a time" as safe. Suggested operational
wording: *never restore a replica unless another replica is current, and finish repair
before restoring another one.* `KS_ALL` is the required all-replica counterexample
(22 states). The relayer withholds the first signature, so chain sync cannot help.

**S3. §6.3 `ApproveTyped` "absent or expired" blocks re-approval; the contract differs. [MC, `MC_Live_SPEC_P9R`, `MC_Live2_SPEC_P9R`]**
The spec rejects `ApproveTyped` while `approvals[D]` exists and is unexpired, even when
that approval is no longer valid (grant revoked, or old epoch after `Rotate`). The trace:
1. Adversarial delegate `ak2` approves `m1`.
2. The master revokes `ak2`'s grant.
3. The honest, live delegate's `ApproveTyped(m1)` now reverts until the stale approval's
   expiry, which the attacker chose.

The same happens to the master after a rotation. P9 (and P9R) fail. The contract instead
reverts only if the existing approval is *currently valid* (`_approvalValid`). With that
rule P9R holds (`MC_Live_P9R`, `MC_Live2_P9R`). The spec should adopt the contract's rule.

**S4. P9 as stated is not satisfiable: a valid approval by another authority front-runs. [MC, `MC_Live_P9`]**
Even with the contract rule, a *live* co-delegate can approve the same digest first, and
the honest delegate's op then reverts `AlreadyApproved` for as long as that approval is
valid. P9 must also excuse "an approval of the same digest is already valid". That is P9R.
Since the contract lets an approval be replaced through its own grant or one above it, P9R
excuses only an approval that the op's grant cannot replace; under the earlier rule that
stronger P9R fails (`MC_Live_IMPL_P9R`).
Its preconditions should also say explicitly: within `deadline`, every ancestor live,
budget and uses left on the whole chain, current epoch. `SpecViable` encodes them.

**S5. P5 wording contradicts §6.3 `Revoke`. [MC, `MC_P5Literal`]**
P5 says no operation authorised through a revoked grant succeeds. But §6.3 lets a
non-live authoriser `Revoke`, so after the master revokes g2, g2's key can still revoke its
child g3 (6-state trace). This is harmless, since revoking only restricts. P5 should be
scoped to `Execute`, `ApproveTyped` and `Grant`, as `P5` in the model is.

**S6. P8 wording vs failed `Execute`; P4 "uses". [ANALYSIS]**
§6.3 consumes the leaf and a use when the inner call fails. "Effect applied" in P8 must
therefore mean the account-level effect (use consumed plus the `Executed(…, false)`
event), not the inner call. That is how `P8` is stated. Likewise P4's "number of uses"
must count only `Execute`, `ApproveTyped` and `Grant`, because `Revoke` and `Rotate`
consume no grant use.

**S7. Revoke authority: "key of" vs grant chain. [ANALYSIS]**
§6.3 says the signer must be "the master or the key of `targetGrantId` or of one of its
ancestors". The contract checks that `op.grantId` *is* the target or an ancestor (grant
identity, not key identity). The two differ when one key holds grants in different
subtrees. The model follows the contract; the spec text should say "grant".

**S8. P2's scope is per account. [ANALYSIS, not modelled]**
`used` is per account. If one delegate key is registered in two accounts and its store
double-signs a leaf, the forger can use that leaf once in *each* account. P2 should say
"per account", and the signer guidance should say one store per key across all accounts.
P3's cross-domain part holds [MC] because the digest binds the domain
(`MC_Bug_NoDomain_P3` shows what fails without it).

**S9. Exhaustion reserve vs censorship of `Rotate`. [ANALYSIS; the reserve itself is MC, §5 item 6]**
With `R = 1`, the master's last leaf is held back for `Rotate`. If that signed `Rotate`
has a finite `deadline` and is withheld past it, the leaf is spent off-chain (re-signing
it would break P1) and the master can never act again: the account is locked. Recommend
signing the reserved `Rotate` with `deadline = 2^64-1` and submitting it directly, or
`R ≥ 2` for master keys.

**S10. "A crash loses at most the in-flight leaf" is per concurrent request. [MC, `CrashWaste`]**
With k concurrent requests, a crash or a failed write (unreachable replica) can burn up to
k leaves. Chain sync additionally burns reservations below the on-chain maximum (§7.3 (2)).
`CrashWaste` checks that every burnt leaf falls in one of these classes.

The `callGas` change (§6.3) closes the gas-griefing hole: with the check, P9Effect holds
(`MC_Live_P9R`, `MC_Live2_P9R`). Without it (`BugNoGasCheck`) a compromised relayer
under-funds the call, burns the honest delegate's leaf and use, and P9Effect fails
(`MC_Live_NoGasCheck_Effect`, `MC_Live2_NoGasCheck_Effect`). Plain P9 still "holds" in
that variant (`MC_Live_NoGasCheck`) because the op *was* accepted. That is why the
effect-level property is needed.

## 7. What is NOT covered (abstraction gaps)

- **Cryptography is idealised.** Signatures are records and verification is equality. LMS
  is unforgeable unless one leaf has two released messages, in which case everything on
  that leaf is forgeable. Hashes, Merkle proofs and EIP-712 encodings are collision-free:
  a scope proof exists iff the item is in the scope set. Nothing here checks
  `LmsVerifier.sol` or the Rust signer against RFC 8554. That is [TEST] evidence elsewhere.
- **Bounds.** Values ≤ 3, uses ≤ 4, `MaxTime ≤ 2`, 2–4 leaves per key, ≤ 4 grants,
  delegation depth ≤ 3 (`MAX_DEPTH = 4` in the spec), chains of 3–6 blocks, one or two
  reorgs of depth ≤ 2, ≤ 3 crashes/restores, two replicas, two concurrent requests, one
  counterparty message. A bug that needs more of any of these is not excluded.
- **One account.** The second account and chain appear only as a second domain in signed
  messages. Cross-account P2 (one key registered in two accounts) is not modelled (issue S8).
- **EVM details are abstracted.** One transaction per block; no gas accounting beyond the
  `callGas` check (the relayer's choice of `gasOk`); no re-entrancy (the contract is
  `nonReentrant`); balances are folded into the inner call's nondeterministic outcome; no
  `block.chainid` changes.
- **Off-chain counterparties.** ERC-8001/8107 counterparties are reduced to "query
  `isValidSignature` now". What they do with an approval later is out of scope.
- **Key store.** One key, writes to one replica are atomic (no torn files, `fsync` is
  honest), and no deadlines, so the advice on the last reserved leaf's deadline (S9) is not
  modelled. P1 is only as good as A-MONO
  plus serialised writes (issues S1, S2).
- **Liveness** relies on the fairness assumptions in §4 and is checked only on the small
  `MC_Live*` models.

## 8. FrameSigner.tla (EIP-8141 frame transactions)

`FrameSigner.tla` is the EIP-8141 counterpart of `Account.tla`. It is the account in
`frame/yul/PqaaFrameAccount.yul`, generalised to `n₀`, rotation and two fee strategies. It
models:
- **The signer:** a durable consumed set, volatile state, backups.
- **The chain, one per domain:** nonce = block position, bounded reorgs, a moving base fee, and
  rotations authorised by a separate recovery key.
- **An adversarial builder:** it knows every signature ever released and includes any
  admissible transaction it can build.

There is no mempool constraint, because a builder is not bound by mempool policy.

The cryptographic assumptions (C1–C4), every configuration, its result and its counterexample
are in [`docs/stateful-signer-security.md`](../docs/stateful-signer-security.md) §6. Every
result is [MC], from `./run.sh FrameSigner <config>`, with configurations written by
`./gen_frame.py`.

**Holds:**
- `FS_Safe_A` and `FS_Safe_B`, for `NoDoubleSign`, `Authentic` and `ConsumedMonotone`.
- `FS_TwoChains_SharedStore`.
- `FS_ReuseOld_Range_NoReorg`.
- `FS_Live_Rot`, `FS_Live_K1_FeeFairness` and `FS_Live_K2_NoFeeFairness`, for `Progress`.

**Must fail, and does:**
- **Signer faults:**
  - `FS_Bug_ReleaseFirst`, `FS_Bug_ChainDerived` and `FS_Bug_UnconsumeOnReorg(_Mono)`;
  - `FS_Bug_Restore`.
- **Verifier faults:**
  - `FS_Bug_ReuseOld_NoRange`, plus `FS_ReuseOld_Range_Reorg`, where the range check alone is
    not enough under reorgs;
  - `FS_Bug_B_NoFrames` and `FS_Bug_B_NoCap`.
- **Key and rotation faults:**
  - `FS_Bug_TwoChains_SeparateStores`;
  - `FS_Bug_RotKeepsOld` and `FS_Bug_LeakBeforeFinal`.
- **Liveness:** `FS_Live_NoRot` and `FS_Live_NoFeeFairness`.

Liveness needs strong fairness on inclusion. With weak fairness, TLC finds a cycle in which the
base fee keeps flipping, so the transaction is never continuously includable.

### 8.1 Proof frames: the proof limit out of `D` (strategy B, `specs/proof-frame-strategy-b.md` §9)

Each transaction also carries a declared proof-frame limit `pl` and a `SENDER` limit `sl`
(`ProofLimits`, `SenderLimits`). Each released signature has a `need` that the signer cannot choose;
its claim holds only if `pl ≥ need`. Under A the signed message covers `pl` and `sl`. Under B it
covers `pl` only if `DigestCommitsProofLimit` and `sl` only if `DigestCommitsSenderLimit`; a field
left out is the builder's to pick. `Authentic` requires the included `sl` to be the one the signer
meant; it never constrains `pl`. The defaults (`ProofLimits = SenderLimits = {1}`, both commit flags
`TRUE`) leave every earlier configuration's state space unchanged.

The model abstracts gas. It shows that the proof limit is not part of what the signer authorises,
so a builder that picks any `pl` can make a claim hold or fail but cannot include anything the signer
did not mean. That a higher limit changes nothing else rests on EIP-8141's pure context for proof
frames and on the cap check `max_fee ≤ cap` [SPEC, PAPER].

The `PL` configurations use `Frames = {"f1"}`, `ProofLimits = SenderLimits = {1, 2}`, Strategy B.
Recorded 2026-12-14 with the `5073dc5` TLC build.

| Configuration | Expected | Result | Distinct states | Time |
|---|---|---|---|---|
| `FS_Safe_B_PL_Small` (`pl` out of `D`, `sl` in, cap on; `MaxNonce = 2`, `MaxReorgs = 0`) | holds | **holds** `NoDoubleSign`, `Authentic`, `ConsumedMonotone` | 631,506 | 524 s |
| `FS_Safe_A_PL_Small` (strategy A, `pl` and `sl` signed; same bounds) | holds | **holds** | 2,260,110 | 932 s |
| `FS_Bug_B_SenderLimitOut` (`sl` out of `D`) | violates `Authentic` | violated, trace 3: Sign, Include at another `sl` | 33 | 1 s |
| `FS_Bug_B_NoCap_PL` (cap off) | violates `Authentic` | violated, trace 3 | 31 | 1 s |
| `FS_Can_B_PL_HighNeed` (canary) | violates `NoHighNeedIncluded` | violated: a signature needing the higher limit is included | 108 | 0 s |
| `FS_Safe_B` (I6, re-run) | holds | **holds**: the same 38,603,972 states generated, 18,430,626 distinct, depth 20, as recorded | 18,430,626 | 4,224 s (with other runs in parallel; 1,379 s alone before) |
| `FS_Bug_B_NoFrames`, `FS_Bug_B_NoCap` (I6, re-run) | violate `Authentic` | violated, same trace lengths as before (3) | 21; 14 | 0–1 s |

**Not run to completion:** `FS_Safe_B_PL` and `FS_Safe_A_PL`, at the full `FS_Safe_B` bounds
(`MaxNonce = 3`, one reorg of depth ≤ 2). Both were stopped after 281 s with no violation found,
at 0.4 M and 0.7 M distinct states and growing faster than `FS_Safe_B`; no result is recorded. So
**reorgs together with a proof limit out of `D` are not model-checked**. `FS_Safe_B` covers reorgs
under strategy B with the limit signed; leaving `pl` out changes only which `pl` a builder may
declare for a released signature, not which leaves are spent.

## 9. KeyStoreFrame.tla (the Rust frame allocator)

`KeyStoreFrame.tla` extends `KeyStore.tla` and replaces `Reserve` and the leaf-based chain sync
with the frame allocator of `rust/src/keystore.rs`:
- `frame_sign(w)`: re-sign a leaf of `[K·w, K·w + K)` already bound to the op; otherwise
  `next := max(next, K·w)`, then hand out `next` if it is inside the window;
- `frame_sync(a)`: `next := max(next, K·a)`, and burn the leaves below.

It is adversarial on purpose:
- every request asks for any nonce, in any order;
- `frame_sync` takes any account nonce;
- the operator may change `K` while the store is down, because `key.json` is not authenticated;
- everything from `KeyStore.tla` applies: crashes at every step, concurrency, outages,
  restores under A-MONO, and a relayer that keeps every signature.

The model keeps the two durable writes of `KeyStore.tla` (reserve, then bind), where the Rust
code uses one. That gives the model more crash points, not fewer. It checks the following
invariants, plus `MonoNext`:
- `TypeOK`, `P1`, `P1Bound`, `CrashWaste`;
- `InWindow`: every acknowledged leaf lies in its window;
- `HandedOnce`: no leaf is acknowledged twice.

Constants: two ops, K₀ = 2, K ∈ {1, 2}, ≤ 1 restore and ≤ 1 backup in both configs that should
hold. `KSF_AMONO` also has N = 4, ≤ 2 crashes and ≤ 1 outage. `KSF_AMONO_Small` has N = 3,
≤ 1 crash and no outage. With N = 3, only nonce 0's window fits the tree at K = 2. Several
windows appear only once the operator edits `K` to 1 (windows `[0,1)`, `[1,2)`, `[2,3)`). That
edit is the path of the `KSF_Bug_LowerNext_Reuse` counterexample.

| Config | Allocator | Expected | Result |
|---|---|---|---|
| `KSF_AMONO_Small` | as in Rust | hold | **holds** [MC]: 39,528,539 distinct states, depth 44, 656 s |
| `KSF_AMONO` | as in Rust | hold | **INCOMPLETE** (30-min budget), no violation: 121,069,018 distinct states, BFS level 19. An earlier 92-minute run, before the retry repair below, reached 393,250,127 states at depth 22 without finishing |
| `KSF_Bug_LowerNext` | first unbound leaf of the window; `next := leaf + 1`, even if that lowers it | violate | `MonoNext` violated, 51 distinct states |
| `KSF_Bug_LowerNext_Reuse` | same, without `MonoNext` | violate | `HandedOnce` violated, 1,041,170 distinct states. Leaf 0's reservation reaches both replicas, then a crash, `K` is edited to 1, and leaf 0 is handed out again |

**Retry repair (Phase 3).** `FrameReserve`'s retry branch, for a digest already bound in the
window, used to go straight to `"sign"`. A binding left only in memory by a failed write could
then be signed without ever being durable. The Rust code never does this. `frame_sign` signs
through `sign()`, which runs a transaction first. That transaction re-reads every replica and,
if any differs from the merged state, writes the merged state to all of them before signing.
The retry now goes through `"wbind"`, a durable write and then the signature, exactly like
`KeyStore.tla`'s `Reserve`. The four results above are from the repaired model. The model
change explains why the counts moved.

**`Limit` is not needed here.** `FrameReserve` does not apply `KeyStore.tla`'s `Limit(o)`. A
frame key has no exhaustion reserve: keygen refuses `reserved_tail ≠ 0` for frame keys, and every
`KSF` configuration sets `R = 0`. So `Limit(o) = N`, and `hi <= N` already enforces it.

A first version recorded `HandedOnce` at allocation in memory. TLC then found a false
counterexample: a crash before the reservation was durable, after which the leaf was handed out
again. That is correct behaviour, because nothing was ever acknowledged or signed. The ghost now
records a leaf when its reservation reaches every replica.


## 10. KeyStoreSig.tla (AP1 and AP2; Phase 3)

`KeyStoreSig.tla` extends `KeyStore.tla` without changing it. Every existing `KS_*` result
therefore still stands. It adds what AP1 and AP2 of
[`docs/authority-properties.md`](../docs/authority-properties.md) need and `KeyStore.tla`
cannot express:

- **Generate / Release.** `Sign` is split into `Generate` (the bytes exist in the process; the
  event is recorded in the ghost `gen`) and `Release`. A crash between the two loses the
  request. Its retry finds the leaf `Bound(D)` and generates again: `Can_Regenerated` shows this
  path is reachable.
- **Signature values.** A generated value is `[leaf, digest, C, context]`. `CMode = "DET"` is
  the seed-derived randomiser of spec §3.3 (`Cdet(q) = q`). `"FRESH"` draws `C` anew from
  `CPool` on every generation.
- **Context.** `CtxRec` is the context recorded with the key. Between process lifetimes,
  `Upgrade` may change the running context (`MaxUpgrades`). With `CtxCheck`, the store generates
  only under the recorded context (AP2 condition 5, fail closed).
- **Ghosts `ack` and `ackBound`.** These record the leaves, and the bindings, whose durable
  write reached every replica and was acknowledged.
- **Rust bind semantics (`RustBind`).** `KeyStore.tla`'s client binds a reservation kept across
  a crash only to its own request's digest. The Rust `bind(n, D)` accepts any digest on a
  `Reserved` leaf. `Adopt` lets an idle request take up a `Reserved`, unbound leaf that no live
  request holds and bind it to its own digest. With `RustBind`, `P1Bound` is stricter than what
  the implementation guarantees and is not checked.

Properties:

- `AP1`: every acknowledged leaf is below the `next` recovery would compute.
- `AP1Bind`: every acknowledged binding survives on some replica.
- `AP2`: at most one value is ever **generated** per leaf.
- `AP2Gen` (action, over all variables): every generation has an acknowledged durable binding,
  `C = Cdet(q)` and the recorded context.

**The positive results assume a context check that the implementation at B does not have.**
The positive configurations run with `CtxCheck = TRUE` (AP2 condition 5). The Rust store at
B does not record the context: `key.json` has a `version` field that keygen sets to 1 and open
never checks, and nothing is compared before generating. With one upgrade between
process lifetimes it corresponds to `KSS_Bug_UpgradeNoCheck`, which violates `AP2`. The positive
results are evidence for the design with condition 5 closed, not for the implementation at B.

The `KSS_*` configurations use the constants of the `KS_*` configuration they are named after.
The positive ones add one upgrade with `CtxCheck` on, keep `RustBind = FALSE`, and check the
original invariants too. The `*_Adopt*` configurations turn `RustBind` on.

| Config | Change | Expected | Result |
|---|---|---|---|
| `KSS_ROT_INV` | — | hold | **holds** [MC]: 58,575,714 distinct states, depth 61, 1,665 s |
| `KSS_AMONO` | — | hold | **INCOMPLETE** (30-min budget), no violation: 79,802,318 states, BFS level 36, 6.9M queued |
| `KSS_AMONO_L` | — | hold | **INCOMPLETE**, no violation: 79,586,494 states, level 31, 15.4M queued |
| `KSS_AMONO_noWB` | — | hold | **INCOMPLETE**, no violation: 64,804,382 states, level 32, 7.4M queued |
| `KSS_INV` | — | hold | **INCOMPLETE**, no violation: 66,530,882 states, level 34, 6.7M queued |
| `KSS_INV_ANY` | — | hold | **INCOMPLETE**, no violation: 80,500,130 states, level 35, 7.3M queued |
| `KSS_ROT` | — | hold | **INCOMPLETE**, no violation: 63,801,524 states, level 42, 1.0M queued |
| `KSS_Adopt_Small` | `RustBind`; `N = 2`, one crash, no outage, no chain sync | hold | **holds** [MC]: 1,021,566 distinct states, depth 38, 19 s |
| `KSS_AMONO_Adopt` | `RustBind`, `MaxUpgrades = 0` | hold | **`AP1Bind` violated**, 13,420,405 states, trace 22. See below |
| `KSS_AMONO_Adopt_AP2` | as `KSS_AMONO_Adopt`, without `AP1Bind` | hold | **INCOMPLETE** (30-min budget), no violation of `P1`, `AP1` or `AP2`: 113,758,490 states, level 28, 30.0M queued |
| `KSS_ALL` | all replicas restored | `AP1` violated | `AP1` violated, 408 states, trace 6 |
| `KSS_PARTIAL` | replicas restored one at a time | `AP1` violated | `AP1` violated, 939 states, trace 7 |
| `KSS_SINGLE` | one replica | `AP1` violated | `AP1` violated, 99 states, trace 5 |
| `KSS_RACE` | unserialised writes | `AP1` violated | `AP1` violated, 1,411 states, trace 9 |
| `KSS_Bug_AckEarly` | acknowledge once the primary has the write | `AP1` violated | `AP1` violated, 156 states, trace 5 |
| `KSS_Bug_FreshC` | `CMode = "FRESH"` | `AP2` violated | `AP2` violated, 754,761 states, trace 17: generate, crash before release, reopen, generate again with another `C` |
| `KSS_Bug_BindNoCheck` | `sign(n, D')` without the `Bound(D)` check | `AP2` violated | `AP2` violated, 3,919,482 states, trace 19 |
| `KSS_Bug_UpgradeNoCheck` | `CtxCheck = FALSE` (the implementation at B) | `AP2` violated | `AP2` violated, 1,225,376 states, trace 18: generate, crash, upgrade, regenerate under the new context |
| `KSS_Bug_GenEarly` | generate while the binding is only in memory | `AP2Gen` violated | `AP2Gen` violated, 710 states, trace 7 |
| `KSS_Bug_GenEarly_Adopt` | `BugGenEarly` with `RustBind` | `AP2` violated | `AP2` violated, 49,765 states, trace 12: generate early, crash, another request adopts the leaf and generates for its own digest |
| `KSS_Can_Regenerated` | canary | violated | violated, 692,823 states, trace 17: regeneration is reachable |

Counts differ slightly from the first run of these configurations because `Adopt` and the
numeric `Cdet` change the model. Every number above is from the committed `results/*.out`.

**State space.** The ghosts and the single upgrade multiply the state space by about five
(`KS_ROT_INV` 11.9M, `KSS_ROT_INV` 58.6M). Within the 30-minute budget for a new configuration
(mandate §2.5), only `KSS_ROT_INV` completes. The others are bounded evidence up to the level
reached, and are not a completed [MC] result. Raising the budget, or adding companion
configurations with `MaxUpgrades = 0`, needs approval.

**`BugGenEarly`.** Generating before the binding is durable violates the rule (`AP2Gen`). With
the model's own client it gave no second value within the explored states. With Rust bind
semantics it does (`KSS_Bug_GenEarly_Adopt`): the early value is generated, the process crashes
before the binding reaches the replicas, and another request binds the same leaf to its own
digest and generates. The rule is the safeguard: generate only after the binding is durable.

**`KSS_AMONO_Adopt`: Equivocation is reachable under A-MONO with Rust bind semantics.** The
trace (22 states):

1. o1 reserves leaf 0 (acknowledged), binds it in memory, and writes the binding to `p` only.
   The process crashes. The binding was never acknowledged and nothing was generated.
2. A backup of `p` is taken. It holds o1's binding.
3. `p` is restored to the genesis snapshot (a restore that excludes the witness, so A-MONO
   holds). Open reports `RollbackDetected` and leaf 0 is `Reserved` and unbound.
4. o2 adopts leaf 0 and binds it to its own digest. The binding reaches both replicas and is
   acknowledged.
5. The process crashes, and `p` is restored from the backup of step 2.
6. Open sees two digests for leaf 0 and halts (Equivocation). `KeyStore.tla`'s `Open` then
   picks one digest with `CHOOSE` and `Repair` writes it to every replica, erasing o2's
   acknowledged binding. `AP1Bind` fails.

Step 6 is where the model and the implementation differ. The Rust `merge`
(`rust/src/keystore.rs`) returns `Err(Equivocation)` before any repair and writes nothing, so
o2's binding stays on the witness. `docs/authority-properties.md` §12.1 step 4 already notes
that the argument for `AP1Bind` needs `P1Bound` to exclude this case. With `RustBind`,
`P1Bound` does not hold. `KeyStore.tla` is the baseline model and is not changed here.

What the trace does show about the implementation is that a crash, one primary restore and
a reservation taken up by another request drive the Rust store into Equivocation. That is
fail-closed: nothing was generated for o1 and AP2 is not violated in the trace. But the store
then refuses every operation until an operator resolves it, and no procedure for that exists.
An operator who resolved it by copying the primary to the witness would erase o2's binding.
If o2's signature had been released, the store could then sign leaf 0 for o1's digest.

**Phase 4.** The Rust merge now burns a leaf that one replica has `Reserved` and another
`Free` or `Burnt` (spec §7.3), which removes the sequence above
(`rust/tests/keystore.rs` `ambiguous_reservation_is_burnt_after_a_rollback`). `Adopt`
here still models the earlier rule, and the new rule has no model result. A restore to a
backup that agrees with every other replica on the leaf is not visible to the rule; that
residual is in `docs/threat-model.md` §5. The store also records and checks the signing
context now, which is `CtxCheck = TRUE`. §14 (`KeyStoreMerge.tla`, Phase 8) models the
Phase 4 rule and the Rust refusal on Equivocation.

**What the model abstracts.**

- `C` and the context are symbolic. Uniqueness of values is checked; their cryptographic
  quality (A-PRF) is not modelled.
- Faults in the computation (A-NOFAULT) are not modelled. The Rust `sign()` verifies each
  signature before release (`rust/src/keystore.rs`, `SelfCheckFailed`). That stops invalid
  values. It does not stop a valid second value, which a fault can produce in several ways
  (a wrong `C`, a digest corrupted after the check, a skipped binding comparison, or
  `window_sign` overwriting a binding). See `docs/threat-model.md`, A-NOFAULT.
- Operator resolution of Equivocation is not modelled.

## 11. FrameSignerAP.tla (AP3–AP7; Phase 3)

`FrameSignerAP.tla` extends `FrameSigner.tla` with definitions only. It adds no variables and no
actions, so every `FSA_*` configuration has the state space of the `FS_*` configuration with the
same constants, and `FrameSigner.tla`'s results stand. The `FSA_*` configurations are generated
by `gen_frame.py` and run with `./run.sh FrameSignerAP <Config>`.

The properties, from [`docs/authority-properties.md`](../docs/authority-properties.md) §4–§8:

- `AP3Verifier`: every included operation's leaf lies in its nonce's window, for the tree and
  `n0` in force at its position. `FrameSigner.tla`'s inclusion rule admits only such
  operations, so in the safe configurations this holds by construction: it checks the
  admission rule, not the signer.
- `AP4Leaf`: no leaf of a tree is released for two domains. With one domain it is vacuous.
- `AP5F1`: once the rotation at position `i` is final (depth greater than `MaxDepth`), no later
  operation uses the tree it retired. It is a predicate over the current chain, and with
  `MaxReorgs ≤ 1` the admission rule alone makes it hold. F1 is sound here only because
  every configuration has `MaxReorgs ≤ 1`. With several reorgs, depth is not a monotone
  finality notion.
- `AP7`: `Authentic`, by name.
- AP6 is `Progress` under `LiveSpec`.

`FrameSignerFin.tla` extends `FrameSignerAP.tla` with what a state predicate cannot express:

- `AP5` (with history): the ghost `everFinal` records every rotation that was ever final under
  F1, and `AP5` requires that its retired tree is never used after its position on any later
  chain. A reorg that shortens the chain lowers the depth of positions that stay on it, so
  `everFinal` adds states (`FSF_Safe_A` 9,002,394 against `FSA_Safe_A` 8,978,458).
- `AP4Key`: no tree is released for two domains, on any leaf. A design rule: the Rust store
  binds a frame key to one `(chainId, sender)`.

The `FSF_*` configurations run with `./run.sh FrameSignerFin <Config>`.

| Config | Change | Expected | Result |
|---|---|---|---|
| `FSA_Safe_A` | — | hold | **holds** [MC]: 8,978,458 distinct states (= `FS_Safe_A`), depth 20, 604 s |
| `FSA_Safe_B` | strategy B | hold | **holds** [MC]: 18,430,626 distinct states (= `FS_Safe_B`), depth 20, 1,389 s |
| `FSA_TwoChains_SharedStore` | two domains, one store | hold | **holds** [MC]: 2,832,898 distinct states (= `FS_TwoChains_SharedStore`), depth 15 |
| `FSA_Live_Rot3` | `MaxNonce = 4`, `MaxTrees = 3` | `Progress` holds | **holds** [MC]: 310 distinct states, depth 12 |
| `FSA_LeakBeforeFinal_AP5` | the retired tree leaks before finality | `AP5F1` holds (AP5 makes no claim before finality) | **INCOMPLETE** (30-min budget), no violation: 65,251,685 distinct states, BFS level 18. `FS_Bug_LeakBeforeFinal` shows that `Authentic` (AP7) fails in this configuration |
| `FSA_Bug_ReuseOld_NoRange` | no range check | `AP3Verifier` violated | violated, 246 states, trace 5 |
| `FSA_Bug_TwoChains_SeparateStores` | two stores, one key | `AP4Leaf` violated | violated, 32 states, trace 3 |
| `FSA_Bug_RotKeepsOld` | the verifier accepts retired trees | `AP5F1` violated | violated, 147,410 states, trace 10 |
| `FSA_Live_NoMoreTrees` | `MaxNonce = 4`, `MaxTrees = 2`: the model has no tree left to rotate to | `Progress` violated | violated, 166 states, trace 10 (a lasso back to state 9). This is the bound of the model, not an AP6 violation: AP6 assumes a tree is available |
| `FSF_Safe_A` | — | `AP5` holds | **holds** [MC]: 9,002,394 distinct states, depth 20, 258 s |
| `FSF_Bug_ReorgPastFinal` | `MaxReorgs = 2`: a reorg removes a final rotation | `AP5` violated | `AP5` violated, 736,206 states, trace 12 |
| `FSF_SharedStore_AP4Key` | two domains, one shared store | `AP4Key` violated | `AP4Key` violated, 32 states, trace 3: both domains are signed with tree 0 |

**Not modelled here:**

- Re-installing a retired tree. Trees only ever increase in `FrameSigner.tla`; the contract's
  `retired_slot` check is [TEST] only, in `frame/ROTATION.md`.
- AP5 under Casper FFG finality (A-FFG).
- AP8, which is [SPEC] and [INSP].
- Window arithmetic at EVM integer bounds. The model's integers are small; that is a Phase 4
  property test.

## 12. KeyStoreRepair.tla (G2 and R2; Phase 8)

`KeyStoreRepair.tla` extends `KeyStoreSig.tla`, which is unchanged, with lost state files and
their repair: the transition behind Phase 5 G2 and Phase 8 G2b, which no earlier model had.

- `Witnesses`: the replicas the amended A-MONO covers (former witnesses are not modelled, as the
  replica set is fixed; "every witness is never rolled back; a
  witness may be lost"). Under `RollbackMode = "AMONO"` restores exclude every witness.
- `Wipe(r)`: replica `r` loses its state file while the process is down (bounded by
  `MaxWipes`). A running Rust store refuses at its next transaction, so this loses no step
  that could still reach a replica.
- `Open` needs every state file; `OpenRepair` merges the present replicas and rewrites every
  missing or differing one before any operation. **R2:** it is enabled only if a witness is
  present. `BugRepairFromPrimary` drops that condition (the code before R2).
- `AP1R` and `AP1BindR` are `AP1` and `AP1Bind` over what a permitted open would read; when
  no open is permitted the store refuses and nothing is claimed. `MonoNextR` excludes lost
  replicas (a loss is not a rollback).

Not modelled: a replica set that changes (adding or retiring a replica, copying a store; G3
and R3), and the Rust rule that a replica the state files do not record yet (a witness just
added) may be initialised from any present replica. Every replica here is recorded. The
Phase 8 independent review found two G2 paths in exactly that gap (F1: retire the lost
witness and add a new one; F2: a retired witness vouches for a repair). `KeyStoreReconfig.tla`
(§13) makes the replica set a variable and model-checks those rules.

All configurations: `N = 2`, two operations, at most two crashes, one restore, one backup, no
outages, no chain sync, `MaxUpgrades = 0`. Run with `./run.sh KeyStoreRepair <config>`.

| Config | Setting | Expected | Result (TLC 2026.12.03.193208, 2 workers) |
|---|---|---|---|
| `KSR_AMONO` | `{p, w}`, one wipe | `P1`, `P1Bound`, `CrashWaste`, `AP1R`, `AP1BindR`, `AP2`, `MonoNextR`, `AP2Gen` hold | **holds** [MC]: 1,369,931 distinct states, depth 41, 20 s |
| `KSR_AMONO_3` | `{p, w1, w2}`, two witnesses, two wipes | as `KSR_AMONO` | **holds** [MC]: 4,002,926 distinct states, depth 50, 63 s |
| `KSR_Adopt_Small_AP2` | `KSR_AMONO` with Rust bind semantics (`RustBind`) | `P1`, `CrashWaste`, `AP1R`, `AP2`, `MonoNextR`, `AP2Gen` hold | **holds** [MC]: 3,258,756 distinct states, depth 44, 44 s |
| `KSR_Adopt_Small` | as `KSR_Adopt_Small_AP2`, also checking `AP1BindR` | see result | `AP1BindR` violated, trace 22. Not G2: the binding reaches only the primary before a crash, the primary is backed up and wiped, the repair from the witness leaves the leaf `Reserved`, it is bound to another op, the backup returns (Equivocation) and the model's post-Equivocation `Repair`, which Rust does not have, drops the acknowledged binding. Nothing was generated for the first op. The same artifact as `KSS_AMONO_Adopt` (§10) |
| `KSR_Can_Repaired` | canary | `Can_Repaired` violated (a wiped replica is repaired under R2) | violated, 98 distinct states, trace 4 |
| `KSR_Bug_RepairFromPrimary` | `BugRepairFromPrimary` | `AP1BindR` violated | violated, 10,369 distinct states, trace 12 |
| `KSR_Bug_RepairFromPrimary_AP2` | `BugRepairFromPrimary` | `AP2` violated | violated, 680,061 distinct states, trace 24: the primary is restored to the genesis backup, the witness is wiped, `OpenRepair` merges the primary alone (`next` 0 with leaf 0 acknowledged) and leaf 0 is generated for a second op |
| `KSR_Bug_RepairFromPrimary_P1` | `BugRepairFromPrimary` | `P1` violated | violated, 913,857 distinct states, trace 26 |

## 13. KeyStoreReconfig.tla (a replica set that changes; Phase 8 plan §6.1)

`KeyStoreReconfig.tla` extends `KeyStoreRepair.tla`; `KeyStore.tla`, `KeyStoreSig.tla` and
`KeyStoreRepair.tla` are unchanged. It replaces the actions that read or write "every
replica" with ones over a configured set that changes.

- `Replicas` is the set of directories that may ever hold the key's state. The configured
  primary `cfgP` and witnesses `cfgW` (`key.json`) are variables. `Reconfig` edits them while
  the process is down: any primary that holds the seed, any non-empty witness set.
  `CopyStore(s, d)` copies a seeded directory, so the copy can be configured as the primary.
- Every state file records what the Rust format v3 records (`dmeta`): the replica set it was
  written to, every replica ever recorded as the primary, and whether it is a retirement
  tombstone. `WipeC` loses a state file, a tombstone included. `BackupC` and `RestoreC` carry
  that record with the leaf state.
- `OpenC` is the Rust open (`transact_inner`), with the repair option always offered and any
  retire set `Ret`. It merges the configured replicas that are present and the retired ones
  that hold state. It is enabled only if:
  - no configured replica is a tombstone (`ReplicaRetired`);
  - `Ret` is recorded (`InvalidArgument`);
  - nothing recorded is neither configured nor retired (`ReplicaDropped`);
  - when a recorded configured replica is missing, or `Ret` is not empty, a recorded witness
    that was never recorded as the primary is present (`NoSurvivingWitness`: R2, review F1,
    the third review).

  The merge is written to every configured replica while still recording `Ret`. Then each
  retired directory becomes a tombstone (`TombC`). Then the configured replicas are
  rewritten with the smaller set.
- A-MONO, widened: `RestoreC` never restores a directory ever configured as a witness
  (`everW`), and `CopyStore` never overwrites one.
- **`AP1C`** and **`AP1BindC`** are AP1 at the point of use: once an open has finished and the
  store signs, the process holds every acknowledged consumption and binding, whatever the
  replica set has become. `P1`, `P1Bound`, `CrashWaste`, `AP2` and `AP2Gen` are as before.

Not modelled:
- state files of format v1 or v2;
- retiring a directory that cannot be reached;
- a whole-host clone (two processes);
- torn files;
- the fourth review's ordering: a crash between a tombstone and the merge mattered only under
  an A-MONO violation; it is [TEST] `crash_during_retirement_keeps_the_retired_evidence`;
- Rust's burning of a leaf that is reserved on one replica and free on another. Like
  `KeyStoreRepair.tla`, the merge keeps it reserved.

As in §12, opens check the replicas once, while the process is down.

The constants match §12, except that `Replicas = {a, b, c}` and the primary is `a`. One
operation, at most two crashes, one reconfig, one copy, one wipe, one restore and one backup,
unless the table says otherwise. Run with `./run.sh KeyStoreReconfig <config>`. Every run
fits the 30-minute budget (plan §6.1 item 5).

| Config | Setting | Expected | Result (TLC 2026.12.03.193208, 2 workers) |
|---|---|---|---|
| `KSC_AMONO` | witness `{b}` | `P1`, `P1Bound`, `CrashWaste`, `AP1C`, `AP1BindC`, `AP2`, `AP2Gen` hold | **holds** [MC]: 1,874,651 distinct states, depth 40, 26 s |
| `KSC_AMONO_2W` | witnesses `{b, c}`, two reconfigs, no copy | as `KSC_AMONO` | **holds** [MC]: 817,302 distinct states, depth 44, 11 s |
| `KSC_AMONO_2Ops` | two operations, one crash | as `KSC_AMONO` | **holds** [MC]: 16,898,566 distinct states, depth 44, 4 min 34 s |
| `KSC_AMONO_L` | three crashes, two reconfigs, two wipes | as `KSC_AMONO` | **holds** [MC]: 51,964,407 distinct states, depth 54, 12 min 39 s |
| `KSC_Can_Retired` | canary | `Can_Retired` violated (a retire completes) | violated, 27,355 distinct states, trace 10 |
| `KSC_Can_Moved` | canary | `Can_Moved` violated (a copy becomes the primary and serves) | violated, 38,557 distinct states, trace 12 |
| `KSC_Can_Repaired` | canary | `Can_RepairedC` violated (a wiped replica is repaired) | violated, 9,886 distinct states, trace 10 |
| `KSC_Bug_RepairFromPrimary` | `BugRepairFromPrimary` (before R2) | `AP1C` violated | violated, 25,548 distinct states, trace 11. G2: the primary is restored to the genesis backup, the witness is wiped, and the repair merges the primary alone |
| `KSC_Bug_RetireNoGuard` | `BugRetireNoGuard` (review F1) | `AP1C` violated | violated, 198,244 distinct states, trace 15. The witness `b` is wiped and retired while a new witness `c` is added, next to the restored primary |
| `KSC_Bug_NoTombstone` | `BugNoTombstone` (review F2); witnesses `{b, c}`, two reconfigs | `AP1C` violated | violated, 147,726 distinct states, trace 17. `c` is retired with no tombstone, leaf 0 is acknowledged without it, and `c` is configured again. Stale, it vouches for a retire of the wiped `b` next to the restored primary |
| `KSC_Bug_FormerPrimaryCounts` | `BugFormerPrimaryCounts` (third review) | `AP1C` violated | violated, 116,756 distinct states, trace 14. `a` is copied to `c`, rolled back, and configured as a witness of `c`. With `b` wiped, it vouches for the repair |
| `KSC_Bug_NarrowAMONO` | `NarrowAMONO`: A-MONO before it was widened; witnesses `{b, c}`, two reconfigs | `AP1C` violated (an assumption control, not a code bug) | violated, 92,969 distinct states, trace 15. `c` is dropped from `key.json`, restored to the genesis backup while unconfigured, configured again, and with `b` wiped it vouches for the repair. Second review A1, without the retire |

Each control differs from `KSC_AMONO` (or `KSC_AMONO_2W`) only in its flag. Each is
violated by the path of the finding it names, as read from its trace.


## 14. KeyStoreMerge.tla (the Phase 4 merge rule; Phase 8 plan §6 item 2)

`KeyStoreMerge.tla` extends `KeyStoreSig.tla` and replaces only `Open`. `KeyStore.tla` and
`KeyStoreSig.tla` are unchanged, and so are their results, including `KSS_AMONO_Adopt`'s
violation (§10).

`OpenM` is the Rust `merge` (`rust/src/keystore.rs`):

- **Equivocation.** When the replicas hold two digests for one leaf, the Rust open returns
  `Err(Equivocation)` before any repair and writes nothing. `OpenM` is then not enabled: the
  process stays down and every replica keeps its binding. `KeyStore.tla`'s post-Equivocation
  `Repair`, which picks one digest and writes it everywhere, has no counterpart. The store is
  not marked halted for good, because Rust keeps no such mark: a later permitted restore
  (never of the witness under A-MONO) that removes the conflict lets an open succeed.
- **Burn on disagreement.** A leaf stays `Reserved` only if every replica has it `Reserved`.
  A leaf that is unbound everywhere, below the merged `next` and not below the merged
  `floor`, and `Free` or burnt on some replica, is burnt. `KeyStore.tla`'s state has no
  reserved set, so the burn is the model value `Burn` in `bound`: it is not `NoOp`, so
  `Bind` and `Adopt` never take the leaf, and writes and backups carry it like the rest of
  the state.

Two flags restore the earlier behaviour. `BugRepairEquivocation` is `KeyStore.tla`'s `Open`
on Equivocation, and `BugNoBurn` is the merge before Phase 4. With both set, `OpenM` is
`KeyStore.tla`'s `Open`.

New properties:
- `NoEquivocation`: the store is never down with replicas that hold two digests for one leaf.
  As an invariant it says Equivocation is unreachable at the configuration's bounds.
- `BurnFinal`: a leaf the merge burnt stays burnt while the process is up.
- `Can_Burnt`: a canary.

`P1`, `CrashWaste`, `NoSyncJump`, `AP1`, `AP1Bind`, `AP2`, `AP2Gen` and `MonoNext` are
`KeyStoreSig.tla`'s. A leaf the merge burnt is not in `CrashWaste`'s `Burnt`, because its
`bound` is `Burn`: the merge burns because of a rollback, not a crash.

Not modelled, as in `KeyStoreSig.tla`:
- The merge runs at open (Rust also re-reads the replicas in each transaction).
- Every replica is read. `KeyStoreRepair.tla`'s `OpenRepair` and `KeyStoreReconfig.tla`'s
  `OpenC` still keep a disputed reservation (§12, §13).
- Operator resolution of Equivocation.

Configurations are generated by `gen_ksm.py`. The constants are `KSS_AMONO_Adopt`'s (Rust
bind semantics, A-MONO), unless the table says otherwise. Run with
`./run.sh KeyStoreMerge <config>`. Every run fits the 30-minute budget.

| Config | Setting | Expected | Result (TLC 2026.12.03.193208, 2 workers) |
|---|---|---|---|
| `KSM_AMONO_Adopt` | `KSS_AMONO_Adopt`'s constants | `P1`, `CrashWaste`, `NoSyncJump`, `AP1`, `AP1Bind`, `AP2`, `MonoNext`, `AP2Gen`, `BurnFinal` hold | **INCOMPLETE** (30-minute budget): no violation in 106,444,358 distinct states, BFS level 28 reached, 26.3M states left on queue. Every state up to BFS depth 27 was checked, and `KSS_AMONO_Adopt`'s violation is a 22-state trace, so it has no counterpart here. Bounded evidence, not a completed check |
| `KSM_Adopt_Small` | `KSS_Adopt_Small`'s bounds (`N = 2`, one crash, one upgrade, no outage or chain sync) | as above, without `NoSyncJump` | **holds** [MC]: 836,396 distinct states, depth 38, 11 s |
| `KSM_Adopt_NoEquiv` | `N = 2`, two crashes, two restores, one backup, no outage or chain sync | as `KSM_Adopt_Small`, and `NoEquivocation` | **holds** [MC]: 2,540,814 distinct states, depth 42, 35 s |
| `KSM_Bug_RepairEquivocation` | both flags (`KeyStore.tla`'s `Open`), `KSS_AMONO_Adopt`'s constants | `AP1Bind` violated | violated, 13,427,615 distinct states, trace 22: `KSS_AMONO_Adopt`'s trace. o1's binding reaches only `p`, `p` is backed up and restored to genesis, o2 takes up leaf 0 and its binding is acknowledged on both replicas, `p` returns from the backup, and the repair writes o1 over `w`'s binding |
| `KSM_Bug_NoBurn` | `BugNoBurn`, bounds of `KSM_Adopt_NoEquiv` | `NoEquivocation` violated | violated, 367,828 distinct states, trace 19: the same sequence, ending down with two digests for leaf 0 (no repair) |
| `KSM_Can_Equivocation` | canary: two backups, bounds of `KSM_Adopt_NoEquiv` | `NoEquivocation` violated (the residual, `docs/threat-model.md` §5) | violated, 581,795 distinct states, trace 19. o1's binding reaches only `p`. `p` is backed up, `w` (leaf 0 `Reserved`) is backed up, and `p` is restored from `w`'s backup. Nothing disagrees, so leaf 0 stays reservable. o2 binds it, and `p` returns from its first backup. The Rust counterpart is `rollback_to_an_agreeing_backup_still_equivocates` |
| `KSM_Can_Burnt` | canary, bounds of `KSM_Adopt_Small` | `Can_Burnt` violated | violated, 147 distinct states, trace 6: a reservation reaches only `p`, a crash, and the open burns leaf 0 (`half_written_reservation_is_burnt`) |

`KSM_Adopt_NoEquiv` and `KSM_Bug_NoBurn` differ only in `BugNoBurn`. With one backup, the
burn removes every path to Equivocation at these bounds. With two backups, a restore to a
backup that agrees with the witness still reaches it (`KSM_Can_Equivocation`). In every path
the store stays down with both bindings on the replicas: fail closed, as the Rust tests pin.

## 15. KeyStoreWF.tla (witness-first persistence, evaluated; Phase 8 plan §6 item 3)

`docs/threat-model.md` §5 and `rust/README.md` "Equivocation" both say that writing the
witnesses before the primary would close the agreeing-backup residual of the Phase 4 merge
rule (§14, `KSM_Can_Equivocation`), when a witness is the monotone replica. This section
checks that claim; it does not assume it.

`KeyStoreWF.tla` extends `KeyStoreMerge.tla`. With `WitnessFirst`, the primary may be written
only after the witness has the same write. That applies to an operation's durable write
(`WriteReplicaW`) and to the repair after an open (`RepairW`). Nothing else changes: with
`WitnessFirst = FALSE` the module is `KeyStoreMerge.tla`. `KeyStoreMerge.tla` lets the
replicas be written in any order, so it includes the Rust order. Rust's `write_all` writes
`replicas[0]`, the primary, first.

**Not implemented.** This is design evidence only. The Rust store is unchanged.

Configurations are generated by `gen_ksw.py`. The constants are `KSS_AMONO_Adopt`'s (Rust
bind semantics, A-MONO, one witness), with `WitnessFirst = TRUE`, unless the table says
otherwise. Every positive configuration also checks `NoEquivocation`. Run with
`./run.sh KeyStoreWF <config>`. Every run fits the 30-minute budget.

| Config | Setting | Expected | Result (TLC 2026.12.03.193208, 2 workers) |
|---|---|---|---|
| `KSW_AMONO_Adopt` | `KSS_AMONO_Adopt`'s constants | `P1`, `CrashWaste`, `NoSyncJump`, `AP1`, `AP1Bind`, `AP2`, `NoEquivocation`, `MonoNext`, `AP2Gen`, `BurnFinal` hold | **INCOMPLETE** (30-minute budget): no violation in 103,982,634 distinct states, BFS level 29 reached, 22.4M states left on queue. Every state up to BFS depth 28 was checked. Bounded evidence, not a completed check |
| `KSW_Adopt_NoEquiv` | `KSM_Adopt_NoEquiv`'s bounds: `N = 2`, two crashes, two restores, one backup, no outage or chain sync | as above, without `NoSyncJump` | **holds** [MC]: 1,981,946 distinct states, depth 42, 28 s |
| `KSW_TwoBackups` | as `KSW_Adopt_NoEquiv`, two backups: the bounds at which `KSM_Can_Equivocation` reaches the residual | as `KSW_Adopt_NoEquiv` | **holds** [MC]: 6,271,148 distinct states, depth 43, 1 min 37 s |
| `KSW_ThreeBackups` | three backups, three restores | as `KSW_Adopt_NoEquiv` | **holds** [MC]: 19,624,780 distinct states, depth 45, 5 min 51 s |
| `KSW_Off_TwoBackups` | control: `WitnessFirst = FALSE`, otherwise `KSW_TwoBackups` | `NoEquivocation` violated | violated, 581,561 distinct states, trace 19: `KSM_Can_Equivocation`'s trace |
| `KSW_Partial` | limit: `RollbackMode = "PARTIAL"` (the witness may be restored, one replica per restore), two backups | `NoEquivocation` violated | violated, 1,114,015 distinct states, trace 19. o1's binding reaches `w` first, then a crash. `p` (leaf 0 `Reserved`) and `w` (bound to o1) are backed up, and `w` is restored from `p`'s backup. o2 binds leaf 0, its write reaches `w`, a crash, and `p` is restored from `w`'s backup, which holds o1. Both replicas were restored once |
| `KSW_Can_BothReleased` | canary, bounds of `KSW_Adopt_NoEquiv` | `Can_BothReleased` violated | violated, 395,257 distinct states, trace 21: both operations are bound, written witness-first, and released |

**Evaluation.**

- **What witness-first gives, at these bounds:** with one witness under A-MONO, no
  Equivocation is reachable with up to three backups and three restores, and every safety
  property holds. Without it, the same bounds reach the residual (`KSW_Off_TwoBackups`).
  The reason: a binding reaches the primary, and so any backup of the primary, only after it
  reaches the witness, and under A-MONO the witness never loses it. So no backup can hold a
  binding that the witness lacks.
- **Where it stops helping:** it relies entirely on the witness being monotone. When the
  witness can be restored (`KSW_Partial`), Equivocation is reachable again. It does not
  change AP1 or AP2, which hold with and without it (§14). It is an availability
  improvement: the residual is fail closed either way.
- **Not covered:**
  - **More than one witness.** The natural rule is "every witness before the primary". The
    order among witnesses would then not matter under the widened A-MONO, which covers every
    witness. Not modelled: these modules have one witness.
  - **Lost state files and changing replica sets** (§12, §13). With a wiped witness, R2
    already refuses a repair from the primary alone. With retirement, which replica is "the
    witness" changes over time. Neither is combined with witness-first here.
  - **Cost.** No extra writes, only their order. A crash between the witness write and the
    primary write leaves the witness ahead, which the merge already handles (union of
    bindings, maximum `next`).
  - **Larger bounds.** The positive results are at the bounds in the table only.

## 16. RecoveryRace.tla (finding G5: racing exhausts the recovery tree; Phase 8 stage 2)

`FrameSigner.tla` cannot reach G5, and no configuration of it can: it has no budget of
recovery leaves (rotations rest on C3, and `RotTx` has `q = 0`), and its adversary never holds
the active tree (`Leak` covers retired trees only). No `FS_Live_*` or `FSA_*` configuration
reaches it [INSP]. Changing `FrameSigner.tla` would invalidate every recorded `FS*` result, so
`RecoveryRace.tla` is a separate model of only what G5 needs:

- `n`, the account nonce. The attacker's tree serves `OpNonces` nonces; past them it has no
  window.
- The owner's `RecLeaves` recovery leaves. Every rotation the owner signs uses a new leaf: its
  message commits to the nonce and the fees, and the key store never signs a leaf twice.
- `top`, the pending transaction for nonce `n`. A higher bid replaces it, as on Nethermind
  (`frame/nethermind_g5.py race`). The attacker bids for free, reusing its own leaf.
- The owner bids at most `MaxBids` times per nonce (1: no re-bid).
- An adversarial builder that includes the pending transaction whenever it likes.

`RecoveryUsable` is AP6's `RecoveryUsable` as a safety property: until the account has
rotated, the owner has a leaf left or a rotation pending. `Progress` is `<>rotated` under weak
fairness of the owner's bids and of inclusion. The attacker is not constrained. Run with
`./run.sh RecoveryRace <config>`.

| Config | `OpNonces`, `RecLeaves`, `MaxBids` | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `RR_G5` | 4, 3, 1: fewer leaves than attacker nonces | `RecoveryUsable` violated | violated, 11 distinct states, trace 9: three lost races, each costing a leaf |
| `RR_Bound` | 3, 4, 1: `RecLeaves > OpNonces` | holds | **holds** [MC], with `Progress`: 15 distinct states, depth 12 |
| `RR_Rebid` | 3, 4, 2: as `RR_Bound`, one re-bid per nonce | `RecoveryUsable` violated | violated, 28 distinct states, trace 10: two leaves lost at nonce 0, two at nonce 1 |
| `RR_Rebid_Bound` | 3, 7, 2: `RecLeaves > OpNonces × MaxBids` | holds | **holds** [MC], with `Progress`: 51 distinct states, depth 18 |

**What it shows, at these bounds.** Recovery survives the race when the recovery leaves exceed
the attacker's nonces times the owner's bids per nonce, and is exhausted otherwise. Without
re-bids that is the sizing rule of `docs/phase5-review-findings.md` G5. With re-bids the rule
is not enough (`RR_Rebid`).

**Not covered.** Fees, sponsors and the account balance; reorgs; the recovery floor (it only
lowers `RecLeaves`); the attacker's own transactions when no rotation is pending (they only use
up its nonces). The concrete case is on EELS and Nethermind (`frame/eels_phase8_g5.py`,
`frame/nethermind_g5.py`).

## 17. KeyStoreG1.tla and RotationBind.tla (G1 and G4 designs; Phase 8 stage 2, Step 3)

Design evidence for `docs/phase8-g1-g4-design.md` (implemented: G1-a in PR #59, G4-a in PR #60). §16 is `RecoveryRace.tla`.
Run with `./run.sh KeyStoreG1 <config>` and `./run.sh RotationBind <config>`; configurations are generated by
`gen_g1.py` and `gen_rb.py`. Every run fits the 30-minute budget. TLC `2026.12.06.191047 (rev: 5073dc5)`, 2 workers.

**`KeyStoreG1.tla`** extends `KeyStoreMerge.tla` (§14) and replaces only the open. With `BurnOnEquivocation`, an open
that finds two digests for one leaf burns that leaf (rule 1), and a Burn mark on any replica wins over a digest on
another in later merges (rule 2). `AP1BindB` is `AP1Bind` with a burnt leaf accepted in place of the binding; `P1` and
`AP2` are unchanged. Bounds: `KSM_Can_Equivocation`'s (`N = 2`, two crashes, two restores, two backups, A-MONO, no
outage or chain sync), unless the table says otherwise.

| Config | Setting | Expected | Result |
|---|---|---|---|
| `G1_Burn` | the design | `P1`, `CrashWaste`, `AP1`, `AP1BindB`, `AP2`, `MonoNext`, `AP2Gen`, `BurnFinal` hold | **holds** [MC]: 8,645,373 distinct states, depth 45, 2 min 52 s |
| `G1_Burn_R3` | three restores | as `G1_Burn` | **holds** [MC]: 13,806,438 distinct states, depth 46, 4 min 14 s |
| `G1_Burn_C3` | three crashes, three restores | as `G1_Burn` | **holds** [MC]: 37,055,465 distinct states, depth 50, 12 min 26 s |
| `G1_Can_Repaired` | canary | `Can_RepairedEquivocation` violated | violated, 2,146,214 distinct states, trace 23 |
| `G1_Can_SignedAbove` | canary | `Can_SignedAboveBurnt` violated | violated, 5,950,329 distinct states, trace 29 |
| `G1_Bug_FreeConflict` | control: the leaf is cleared, not burnt; checks `P1`, `AP2`, `AP2Gen` only | `AP2` violated | violated, 6,443,368 distinct states, trace 30 |
| `G1_Bug_PickDigest` | control: keep one digest (`BugRepairEquivocation`) | `AP1BindB` violated | violated, 1,637,193 distinct states, trace 22 |
| `G1_Bug_BurnNotSticky` | control: rule 2 left out; `P1`, `AP2`, `AP2Gen` | violation expected if rule 2 is needed | holds, 8,664,549 distinct states, depth 45 |
| `G1_Bug_BurnNotSticky_R3` | as above, three restores | as above | holds, 13,895,094 distinct states, depth 46 |
| `G1_Bug_BurnNotSticky_C3` | as above, three crashes and three restores | as above | **`AP2` violated**, 22,588,277 distinct states, trace 31: rule 2 is needed |

**`RotationBind.tla`** models one rotation of `PqaaFrameAccountR` and the new key's first transactions. On chain
`n0 = x + 1` for a rotation at nonce `x`, and nonce `n` takes a leaf in `[K(n − n0), K(n − n0) + K)`. The signer uses
the key's `startNonce`, bound at keygen (`Bind = "keygen"`, today) or after landing while no leaf is used
(`"late"`, G4-a). The recovery message is valid at one nonce (`"canonical"`, today) or at any (`"nonceFree"`, G5
option 3). The attacker takes up to `MaxNonce` nonces first; up to `MaxDrops ≤ K − 1` transactions are dropped and
re-signed. Base constants: `K = 2`, `MaxNonce = 3`, `Planned = 0`, `MaxSigs = 3`, `MaxDrops = 1`.

| Config | Setting | Expected | Result |
|---|---|---|---|
| `RB_Late_NonceFree` | late, nonceFree | `OneTimeUse`, `OneRecoveryLeaf`, `Usable` hold | **holds**, 76 distinct states, depth 13 |
| `RB_Late_NonceFree_L` | `K = 4`, `MaxNonce = 5`, `MaxSigs = 5`, `MaxDrops = 3` | as above | **holds**, 534 distinct states, depth 19 |
| `RB_Late_Canonical` | late, canonical | `OneTimeUse`, `Usable` hold | **holds**, 194 distinct states, depth 16 |
| `RB_Late_Canonical_L` | as `_L` above, canonical | as above | **holds**, 1,889 distinct states, depth 24 |
| `RB_Canonical_RecLeaves` | control: canonical | `OneRecoveryLeaf` violated | violated, trace 4 |
| `RB_Keygen` | control: keygen, canonical (today) | `Usable` violated | violated, trace 10: the G4 sequence |
| `RB_Keygen_Planned` | keygen, no attacker (`MaxNonce = 0`) | `Usable` holds | holds, 18 distinct states |
| `RB_Keygen_CorrectAfterUse` | control: correcting `startNonce` after use | `Usable` violated | violated, trace 11 |
| `RB_Bug_RebindAfterUse` | control: rebinding after use resets the next leaf | `OneTimeUse` violated | violated, trace 9 |

**Not modelled.** More witnesses, lost state files and changing replica sets for G1; fee re-bids (§16), reorgs and
more than one rotation for G4. The positive results hold at the bounds in the tables only.

## 18. RecoveryDrec.tla (G5 option 3: a nonce-free recovery message; Phase 8 stage 2, design)

The design is `docs/phase8-g5-option3-design.md` (§17, `KeyStoreG1.tla` and `RotationBind.tla`, is in PR #58). The
recovery path verifies `Drec`, which leaves out the nonce and the fees (bounded by a signed cap) and names the
operational tree being retired (slot 0). `RecoveryRace.tla` models today's message only, and `RotationBind.tla` has
the nonce-free message but no re-bids, no third-party replay and one rotation. So this is a separate module, and no
recorded result changes. It keeps `RecoveryRace`'s abstraction (one pending transaction per nonce, a higher bid
replaces it, `MaxBids` bids per nonce, an adversarial builder that includes the pending transaction when it likes),
and adds:

- signed rotations as records `[q, ep, nn, fee]`: the leaf, the epoch named (slot 0), and for today's message the
  nonce and bid it was signed for (`nn = {}` is nonce-free);
- anyone submits any signed rotation that is valid now (`Bid`): once broadcast, its bytes are public;
- the owner may sign a second, different rotation in an epoch (`OwnerSignAnother`, up to `MaxSigs`);
- epochs after the first, in which the owner operates the account (`OwnerOp`).

`Valid` mirrors the account: `q ≥ floor`; today's message only at its nonce and bid; with `EpochBound` only in the
epoch it names. Properties: `RecoveryUsable` (AP6, as in §16, also counting a signed rotation still usable),
`NoStaleRotation` (every rotation that lands names the tree it retires), `OneRecoveryLeaf`, and `Progress`
(`<>(epoch ≥ 1)`, under weak fairness of the owner's signing and bids and of inclusion). Configurations are generated
by `gen_rd.py`. Run with `./run.sh RecoveryDrec <config>`.

| Config | Setting | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `RD_NonceFree` | `Drec`; `OpNonces` 3, `RecLeaves` 1, `MaxBids` 2 | holds | **holds** [MC], with `Progress`: 36 distinct states, depth 12 |
| `RD_NonceFree_L` | `Drec`; 6, 1, 3 | holds | **holds** [MC]: 78 distinct states, depth 18 |
| `RD_NonceFree_TwoSigs` | `Drec`; two rotations signed in epoch 0 (`MaxSigs` 2, `RecLeaves` 2) | holds | **holds** [MC], including `NoStaleRotation`: 87 distinct states, depth 15 |
| `RD_Can_LateRotation` | canary: a one-leaf rotation lands after the attacker's last nonce | reachable | violated as intended, trace 10: nonces 0–2 taken by the attacker, leaf 0 lands at nonce 3 |
| `RD_Bug_NoEpoch` | `Drec` without the retired tree | `NoStaleRotation` violated | violated, trace 8: the attacker takes nonce 0, leaf 0 lands, then the owner's second rotation (leaf 1, still above the floor) lands at the next nonce |
| `RD_Canonical` | today's message, 1 leaf | `RecoveryUsable` violated | violated, trace 4: the only leaf signs nonce 0 and is outbid (G5) |
| `RD_Canonical_Rebid` | today's message; 3, 4, 2 | `RecoveryUsable` violated | violated, trace 7: re-bids spend the leaves (as `RR_Rebid`) |

Results are from a detached worktree at `111b8d7` (`results/2026-12-06-111b8d7/`). With two workers TLC may stop at a
different counterexample: an earlier run of the same model gave `RD_Bug_NoEpoch` a trace of 7 (the same scenario
without the attacker's first step) and `RD_Canonical_Rebid` 63 distinct states, with the same verdicts. The positive
runs and the canary gave identical counts.

**What it shows, at these bounds.** With `Drec`, one recovery leaf is enough against any number of attacker nonces
and bids up to the cap, and naming the retired tree is necessary: without it, a second signed rotation lands after the
first. With today's message, the same bounds exhaust recovery.

**Not covered.** Bids above the cap (a new signature, as today); reorgs; the replicated key store; the new key's `n0`
(`RotationBind.tla`); builders that exclude transactions forever.

## 19. RecoveryReplay.tla (finding G5-R: the recovery VERIFY refuses a rotation whose `rotate` would fail; design)

The design is `docs/phase8-g5r-design.md`. Under `Drec` (§18) an epoch ends only when `rotate` succeeds. A rotation
whose `rotate` frame fails is included, takes the nonce and changes neither slot 0 nor the floor, so anyone can include
it again (G5-R). `RecoveryDrec.tla` treats rotations as always succeeding, so this is a separate module, and no
recorded result changes. Signed rotations are records `[q, ep, k, gas]`: the leaf, the epoch named, the key installed
(an operational tree, the recovery tree or a malformed word), and whether the gas limits cover `rotate`. The owner may
sign any of them. Anyone includes any signed rotation the account's VERIFY accepts (`Include`), and other transactions
take nonces (`Op`). `Checks` is the set of `rotate`'s checks that the VERIFY makes in advance: format, current,
recovery, retired, gas. Properties: `NoReplay` (no signed rotation is included twice), `NoFailedRotation` and
`SoundKey`. Configurations are generated by `gen_rv.py`. Run with `./run.sh RecoveryReplay <config>`.

| Config | `Checks` | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `RV_Fixed` | all five | holds | **holds** [MC]: `NoReplay`, `NoFailedRotation`, `SoundKey`; 185,384 distinct states, depth 10 |
| `RV_Can_RetiredKeySigned` | all five | canary reachable | violated as intended, trace 6: two rotations land, then the owner signs a rotation to a retired tree |
| `RV_Bug_NoPrecheck` | none (G5-R as found) | `NoReplay` violated | violated, trace 4: a rotation whose gas does not cover `rotate` is included at nonce 0 and again at nonce 1 |
| `RV_Bug_No_format`, `_current`, `_recovery`, `_gas` | all but one | `NoReplay` violated | each violated, trace 4: the rotation that the missing check would refuse is included twice |
| `RV_Bug_No_retired` | all but `retired` | `NoReplay` violated | violated, trace 6: T0 → T1 lands, then a rotation back to T0 is included at two nonces |

Results come from a detached worktree at `2b2dc78` (`results/2026-12-06-2b2dc78/`).

**What it shows, at these bounds.** If the recovery VERIFY makes all of `rotate`'s checks, no signed rotation is
included twice, and every included rotation rotates. Each check is necessary. The gas check is a boolean here;
whether the account's constants cover `rotate` is assumption A-GAS (`docs/phase8-g5r-design.md` §6).

## 20. StoreFork.tla (the open part of G3: retiring a replica that cannot be reached; design)

The design is `docs/phase8-g3-design.md`. §13's `KeyStoreReconfig.tla` has one process and every directory
reachable, and lists this case as not modelled. So this is a separate module, and no recorded result changes. It has
four paths (`p`, `w`, `p2`, `w2`) and two stores of one key: `Copy` makes the second from `p` and `w`, and `Reconfig`
edits either store's witnesses.

A path shows its original directory, nothing (`Detach`), or, with `Recreate`, a new empty directory made while the
original is detached. `Attach` shows the original again and hides the new one, as a mount does.

`Sign(s, Ret)` is one open with retire set `Ret`, then one signature. It applies the open's rules (`ReplicaRetired`,
`ReplicaStateMissing`, `ReplicaDropped`, R2's surviving witness and R3a's tombstones). With `RuleA` (option A), every
retired replica must be visible, so that it is marked.

`NoFork`: no leaf is handed out twice. Configurations are generated by `gen_sf.py` (`Leaves` 3, at most 14 detach,
attach, recreate and reconfig steps). Run with `./run.sh StoreFork <config>`.

| Config | Setting | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `SF_Bug_RetireUnreachable` | today's rules | `NoFork` violated | violated, trace 11: the copy retires the originals while they are detached, then each store retires the other's replicas the same way, and leaf 1 is handed out twice |
| `SF_RuleA` | option A | holds | **holds** [MC]: 815,936 distinct states, depth 19 |
| `SF_RuleA_Recreate` | option A, `Recreate` | `NoFork` violated (the boundary) | violated, trace 14: empty directories are made at detached paths and retired; the originals, attached again, keep serving |
| `SF_Can_Moved` | option A; canary | reachable | violated as intended, trace 6: both originals marked, the copy has signed twice |

Results come from a detached worktree at `0b2f5d5` (`results/2026-12-07-0b2f5d5/`). The bound matters:
`SF_RuleA_Recreate` needs 14 steps, and at a bound of 8 it held in a trial run.

**What it shows, at these bounds.** With today's rules, retiring replicas that cannot be reached forks the store. If a
retire must mark every retired replica (option A), no leaf is handed out twice while each path names one directory.
Recreating a path while its original survives elsewhere is outside what a local rule can see (A-ONESTORE). §21 (review finding R2) narrows this: an empty directory at the path, such as a mount point, needs no
operator act, and a retire that needs evidence of the replica refuses it.

## 21. StoreForkEvidence.tla (review finding R2: a retire needs evidence of the replica; design)

The design is `docs/phase8-r2-design.md`. It is a copy of §20's `StoreFork.tla` with two constants, so no recorded
result changes. `RecreateDir` is read as an empty directory appearing at a detached path, such as the mount point an
unmounted disk leaves behind; it needs no operator act. `Sign(s, Ret, Dest)` takes a set `Dest ⊆ Ret` retired as
destroyed. With `RuleB`, every other retired path must show this key's state file or a tombstone; with `Destroyed`,
`Dest` may be non-empty and each of its paths must show neither. Configurations are generated by `gen_sfe.py`
(`Leaves` 3, `MaxOps` 14, `RuleA` and `Recreate` on). Run with `./run.sh StoreForkEvidence <config>`.

| Config | Setting | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `SFE_Bug_EmptyMountPoint` | option A as built | `NoFork` violated | violated, 3,567,516 distinct states, trace 14: empty directories at detached paths are retired; the originals, attached again, keep serving |
| `SFE_RuleB` | option B | holds | **holds** [MC]: 4,407,836 distinct states, depth 19 |
| `SFE_RuleB_Destroyed` | option B, the destroyed flag used | `NoFork` violated (the boundary) | violated, 3,577,050 distinct states, trace 14 |
| `SFE_Can_Moved` | option B; canary | reachable | violated as intended, trace 6 |

Results come from a detached worktree at `6b8d926` (`results/2026-12-07-6b8d926/`).

**What it shows, at these bounds.** A retire that needs evidence of the replica cannot be satisfied by an empty
directory at its path, so a mount point left by an unmounted disk no longer forks the store. Stating that a surviving
medium is destroyed still can; that is the A-ONESTORE boundary.

## 22. RotationBindFrom.tla (review finding R3: where the new key's n0 comes from; design)

The design is `docs/phase8-r3-design.md`. The module extends §17's `RotationBind.tla` without changing it, so no
recorded result changes. `BindFrom` names the source of `startNonce`: `"operator"` (today: `n0` or the rotation's own
nonce, `n0 − 1`), `"rotationTx"` (the nonce of the rotation the recovery key signed, + 1) or `"log"` (the `Rotated`
event's `n0`, where the rotation landed). `BindFromSource` binds once, before the first leaf, as the signer does;
`SignRecoveryF` records the signed rotation's nonce. Base constants are §17's; configurations are generated by
`gen_rbf.py`. Run with `./run.sh RotationBindFrom <config>`.

| Config | Setting | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `RBF_Log` | log, nonce-free recovery (as built) | `OneTimeUse`, `OneRecoveryLeaf`, `Usable` hold | **holds** [MC]: 184 distinct states, depth 13 |
| `RBF_Log_L` | as above, `K = 4`, `MaxNonce = 5`, `MaxSigs = 5`, `MaxDrops = 3` | as above | **holds** [MC]: 1,854 distinct states, depth 19 |
| `RBF_Log_Canonical` | log, per-nonce recovery message | `OneTimeUse`, `Usable` hold | **holds** [MC]: 194 distinct states, depth 16 |
| `RBF_Operator` | control: today (R3) | `Usable` violated | violated, 264 distinct states, trace 12: the rotation lands at 3, `n0 = 4`, binds 3 |
| `RBF_Operator_NoAttacker` | control: today, `MaxNonce = 0` | `Usable` violated | violated, 27 distinct states, trace 9: lands at 0, `n0 = 1`, binds 0 |
| `RBF_RotationTx` | control: nonce + 1, nonce-free recovery | `Usable` violated | violated, 136 distinct states, trace 12: signed at 1, the attacker takes 1 and 2, lands at 3, `n0 = 4`, binds 2 |
| `RBF_RotationTx_Canonical` | nonce + 1, per-nonce recovery message | holds | holds, 194 distinct states, depth 16 |

Results come from a detached worktree at `06375f1` (`results/2026-12-07-06375f1/`).

**What it shows, at these bounds.** An `n0` taken from where the rotation landed keeps the key usable. An operator's
number does not, even with no attacker. The rotation transaction's nonce + 1 works only with the per-nonce recovery
message that G5 option 3 replaced. **Not modelled:** a fabricated or reorganised log (the design's residual), and
more than one rotation.


## 23. ProofReplacement.tla (Phase 9: proof replacement and transaction identity)

The analysis is in `docs/phase9-proof-replacement.md` §5. Two agents share one LMS key, `K` leaves per nonce.
A proof is `(q, D)` with deterministic bytes. A relayer may swap any published valid proof of the same payload.
The model also has a builder, bounded reorgs and finality, crash, and backup/restore. Two parameters:

- `Profile`: `"M"` makes the RPC ID cover the proof (EIP-8141 master, #12845); `"74"` makes it the
  signature hash only (#12974, SSZ-45B).
- `Signer`: `"Safe"` is the repository's rule (keyed by `D`, durable before release, never released);
  `"Rpc"` is a weakened signer that dedups and releases leaves by RPC lookups.

Configurations come from `gen_proof_replacement.py`. Expected verdicts are in `PR_expected.json`, written
before each run. Run with `./run.sh ProofReplacement <config>`. `summarize_pr.py` writes
`results/PR_SUMMARY.md`, which marks every result that differs from its expectation.

**What it shows, at these bounds.**
- **The Safe signer.** `OneTimeUse` and `AuthBinding` hold in both profiles and both strategies, with
  fee replacement, a reorg, A-MONO restore and proof replacement. Its negative controls fail:
  release-before-persist, and naive restore.
- **The Rpc signer** loses one-time use in every profile, without needing any replacement.
- **The two profiles invert what an RPC ID lets a signer infer.**
  - Under M, a miss does not mean "my payload is not on chain".
  - Under 74, a hit does not mean "my proof is on chain".
- The two `_Large` configurations hit the 30-minute budget without finishing: incomplete.

## 24. StoreForkIdentity.tla (review findings R13 and R18: a retire must mark the replica's own directory; design)

The design, the constants and the results table are in `docs/phase8-r13-r18-design.md` §5. The module copies §21's
`StoreForkEvidence.tla`, which is unchanged, and adds stale copies beneath mount points, the recorded directory identity
(`RuleId`) and a window between the retire's check and its writes (`Split`, `RuleHandle`). Configurations are generated by
`gen_sfi.py`; the scripted ones use the modules `SFIShadowTrace`, `SFIRaceTrace` and `SFIRefreshTrace`. Run with
`./run.sh <module> <config>`.

**Corrected 2026-12-19.** As first merged, the module lacked a rule the code has: a retire needs a recorded witness
that no state records as a former primary. `SFI_RuleId` then violated `NoFork` (13,330,365 distinct states, trace 12), by
a path the code refuses. Every recorded result is from the corrected module.

## 25. StartNonce.tla (the n0 a sponsor-sent rotation may install)

The analysis is in `docs/rotation-start-nonce.md`. Configurations are generated by `gen_sn.py`. Run with
`./run.sh StartNonce <config>`. TLC 2026.12.06.191047 (rev 5073dc5), 2 workers. Base: `K = 2`, the old tree ends at nonce 4, the
new one has 4 windows, finalized nonce 1, head 2, at most 2 reorgs. Every configuration checks `Usable`.

| Config | Setting | Expected | Result |
|---|---|---|---|
| `SN_Final` | `n0` = finalized nonce | all hold | **holds** [MC]: 68 distinct states |
| `SN_Final_L` | as above, `K = 4`, trees of 8 windows, 3 reorgs | all hold | **holds** [MC]: 230 distinct states |
| `SN_Head_NoReorg` | control: the head's nonce, no reorg | all hold | **holds** [MC]: 38 distinct states |
| `SN_Next` | nonce + 1, no thief, no reorg | `NotLocked` violated | `NotLocked` violated, 3 distinct states, trace 3 |
| `SN_Next_Live` | as above, liveness only | `Usable` violated | `Usable` violated, 4 distinct states, trace 5 |
| `SN_Head` | the head's nonce, with reorgs | `NotLocked` violated | `NotLocked` violated, 39 distinct states, trace 4 |
| `SN_SmallTree` | new tree only as large as what the old one has left | `NotExhausted` violated | `NotExhausted` violated, 32 distinct states, trace 5 |
| `SN_SameSize_Unused` | same-size tree, old one unused | `NotExhausted` violated | `NotExhausted` violated, 54 distinct states, trace 7 |
| `SN_BeforeFinal` | the new key signs before the rotation is final | `Usable` violated | `Usable` violated, 444 distinct states, trace 11 |

`OneTimeUse` held in every configuration, up to the point where a violation stopped the run. **Not modelled:** a second
signed rotation, fees, the mempool.

## 26. LeanRotation.tla (PqaaLeanAccount: rotations that anyone can submit)

The design is in `docs/sponsor-sent-rotation-design.md`. The recovery key signs `<new key, epoch, deadline>`. A thief holds every
operational key and submits any signature any number of times. Configurations are generated by `gen_lr.py`. Run with
`./run.sh LeanRotation <config>`. TLC 2026.12.06.191047 (rev 5073dc5), 2 workers. Base: 3 keys, 3 signatures, time 0 to 5, a
deadline 1 block after signing, 1 reorg.

| Config | Setting | Expected | Result |
|---|---|---|---|
| `LR_Safe` | the design | all hold | **holds** [MC]: 181,812 distinct states |
| `LR_Safe_L` | 4 signatures, time to 6, 2 reorgs | all hold | **holds** [MC]: 14,267,444 distinct states |
| `LR_NoEpoch` | a signature is bound to nothing | `NoReplay` violated | violated, trace 4 |
| `LR_CurrentKey` | bound to the current key, not the epoch | `NoReplay` violated | violated, trace 6 |
| `LR_NoDeadline` | no deadline in the account | `NoDiscarded` violated | violated, trace 8 |
| `LR_OpRotates` | the operational key can rotate | `OnlyRecovery` violated | violated, trace 2 |
| `LR_OpRotates_Cancel` | as above | `NotCancelled` violated | violated, trace 3 |
| `LR_WaitHead` | the owner signs again once the **head** is past the deadline | `NoDiscarded` violated | violated, trace 7 |
| `LR_WaitHead_NoReorg` | as above, no reorg | all hold | **holds** [MC]: 29,193 distinct states |
| `LR_NoWait` | the owner signs again at once | `NoDiscarded` violated | violated, trace 4 |
| `LR_Can_Two`, `LR_Can_Returns` | canaries: two rotations land; the first key comes back | reached | reached, trace 5 each |

**What it adds to the design.** A deadline alone does not retire a signature: a reorg can bring back a block from before it. An owner who
wants an unused signature dead must wait until a **final** block is past its deadline. **Not modelled:** fees, the mempool, the
signature scheme, a lost or stolen recovery key.

## 27. LeanReplace.tla (`pqaa-lean sign --replace`: the owner has the last word)

The design is in `docs/lean-recovery-signer.md` §3. While earlier signatures can still land, and before the last rotation is final, the
owner signs a new key for every epoch from the final block's to one past the last earlier signature. Anyone submits any signature.
The owner signs from a state fetched earlier. Configurations are generated by `gen_lrp.py`. Run with `./run.sh LeanReplace <config>`.
TLC 2026.12.06.191047 (rev 5073dc5), 2 workers. Base: 3 keys, 2 signings, time 0 to 3, 1 reorg.

`Covered`: while another key can still be installed, a signature for the newest key is good at the account's epoch. `CanFinish`: the same
while another key is installed, until the newest signatures expire.

| Config | Setting | Expected | Result |
|---|---|---|---|
| `LRP_Safe` | the design | all hold | **holds** [MC]: 71,552 distinct states |
| `LRP_Safe_L` | 4 keys, 3 signings | all hold | **holds** [MC]: 8,751,220 distinct states |
| `LRP_HeadOnly` | a plain override: one signature, for the head's epoch | violated | `CanFinish` violated, trace 4 |
| `LRP_NoNext` | not one epoch further | violated | `CanFinish` violated, trace 4 |
| `LRP_FromHead` | from the head's epoch, not the final one | violated | `Covered` violated, trace 7 |
| `LRP_FromHead_NoReorg` | as above, no reorg | all hold | **holds** [MC]: 15,850 distinct states |
| `LRP_NoOutlive` | an earlier signature may outlive the new ones | violated | `Covered` violated, trace 7 |
| `LRP_Can_Displace` | canary: an earlier signature displaces the newest key | reached | reached, trace 6 |

**Corrected before this was recorded.** `CanFinish` first counted any signature for the newest key as still in time, also a dead one from
an earlier signing. `LRP_Safe_L` violated it, after the newest signatures had expired and with nothing left that could land. It now follows
the newest signing's deadline. **Not modelled:** fees, the mempool, a false state file, a second recovery device.

## 28. ClaimRotation.tla (PqaaClaimAccountR: an LMS account's rotation that anyone can submit)

The design is in `docs/sponsor-sent-rotation-lms-alternative.md` §3.3; the account is `frame/yul/claim_account_r.yul`. Built on
`LeanRotation.tla`: the recovery key signs `<new tree, slot 0, n0, deadline>`, the account refuses the current tree and every retired
one, and the model adds the account's nonce and the signed `n0`. The owner may sign any tree but the current one, with `n0` the nonce
or one too high. The thief takes nonces with the first tree; an installed tree takes the next nonce once the nonce reaches its `n0`.
Run with `./run.sh ClaimRotation <config>`. TLC 2026.12.06.191047 (rev 5073dc5), 2 workers. Base: 3 trees, 3 signatures, time 0
to 4, a deadline 1 block after signing, 1 reorg, nonces to 2. A reorg does not restore the nonce, so `CR_MonoN0` runs without
one; `StartNonce.tla` models `n0` under reorgs.

`OnePerBase`: at most one rotation lands per tree replaced. `NoReturn`: a replaced tree never becomes current again. `Fixable`: a
locked account (its tree starts above the nonce) accepts a rotation to a fresh tree with `n0` = the nonce.

| Config | Setting | Expected | Result |
|---|---|---|---|
| `CR_Safe` | the design | all hold | **holds** [MC]: 959,198 distinct states |
| `CR_Safe_L` | 4 signatures, time to 5, 2 reorgs | all hold | **holds** [MC]: 21,427,625 distinct states |
| `CR_NoWait` | the owner signs again at once | all but `NoDiscarded` hold | **holds** [MC]: 26,330,052 distinct states |
| `CR_NoWait_Discarded` | as above | `NoDiscarded` violated | violated, trace 4 |
| `CR_NoSlot0` | no slot 0 in the digest, the owner signs again at once | `OnePerBase` violated | violated, trace 5 |
| `CR_NoDeadline` | no deadline in the account | `NoDiscarded` violated | violated, trace 8 |
| `CR_NoRetiredCheck` | the account accepts a retired tree | `NoReturn` violated | violated, trace 5 |
| `CR_MonoN0` | the account requires `n0` >= the current `n0` | `Fixable` violated | violated, trace 3 |
| `CR_Can_Locked`, `CR_Can_Two` | canaries: a tree above the nonce is installed; two rotations land | reached | reached, traces 3 and 5 |

**What it adds to the design.** Slot 0 in the digest matters only when the owner signs again before the earlier signatures are dead:
an owner who waits, as `LeanRotation` requires, never has two signatures over one tree that can both land. Even then slot 0 keeps
one rotation per tree, but it cannot stop the earlier signature from landing first (`CR_NoWait_Discarded`). Replay of one signature is
stopped by the retired-tree rule, not by slot 0. **Corrected before this was recorded:** the first `CR_NoSlot0` let the owner sign
again only after waiting, and found nothing; it now signs again at once. **Not modelled:** fees, the mempool, the signature schemes,
LMS leaf use, a lost or stolen recovery key.
