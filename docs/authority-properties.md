# Authority properties AP1–AP8 (Phase 2 statements)

This document states the mandate's properties formally: [`PQAA-Research-Mandate-v2.5-Final.md`](PQAA-Research-Mandate-v2.5-Final.md) §4, Phase 2 of §11. For each property it gives:

- the claim and the boundary beyond which it is not claimed;
- the assumptions it rests on, defined in [`threat-model.md`](threat-model.md) §3;
- the negative controls that must detect a violation;
- the acceptance criteria for Phases 3–5.

**Status.** These are specifications, not results. Nothing here is established by this document. The evidence at baseline B is in [`research-baseline.md`](research-baseline.md) §8. Each property's Phase 3–5 status follows its acceptance criteria below, and the summary through Phase 6 is [`assurance-ledger.md`](assurance-ledger.md) §6. Labels follow mandate §13.

**Baseline.** B = `314953d`. The spec-level citations of the Phase 0b witness requirement refer to `bde372e`.

**Owner decision (2026-12-05).** The LM-OTS randomiser `C` stays derived from the seed, as `docs/protocol-spec.md` §3.3 specifies: `C = H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF) ‖ SEED)`. The consequences are recorded here:

- **ASSUMED A-PRF.** "Another unpredictable process" (RFC 8554 §7.1) is met only under this assumption.
- **Non-conformance with NIST SP 800-208**, stated and not claimed otherwise:
  - §6.1: `C` is not drawn from an approved RBG;
  - §8.1: an OTS key may be used to generate the same signature again;
  - §8.1: the signer is not a FIPS 140 Level 3 module.
- **Literal conflict with RFC 8554 §5.2**: SEED is used for a second purpose.

These names are distinct from the repository's `P1`–`P9` (`docs/protocol-spec.md` §8), which keep their meanings. §10 gives the relation between the two schemes.

## 1. Vocabulary

The formulas are TLA+. They name the variables of the existing models where those exist, and new ghost variables where Phase 3 must add them (marked **new**).

**Key store** (`tla/KeyStore.tla`, `tla/KeyStoreFrame.tla`, which `EXTENDS KeyStore`):

| Name | Meaning |
|---|---|
| `disk[r]` | Persistent state of replica `r`: `next`, `bound[n]` |
| `Replicas` | The recorded replica set. Every durable write goes to all of them before it returns (`protocol-spec.md` §7.2) |
| `everRestored` | Ghost: replicas restored from a backup at least once |
| `released` | Signatures that left the process, as `<<leaf, op>>` |
| `everBound` | Ghost: every `<<leaf, op>>` ever bound, even only in memory |
| **new** `ack` | Ghost: leaves whose reservation or binding was durably written to every replica and then acknowledged to a caller. It only ever grows |
| **new** `ackBound` | Ghost: the `<<leaf, op>>` pairs whose binding was acknowledged |
| **new** `gen` | Ghost: every generation event, released or not, as a record `[t, q, d, c, ctx]`. Here `t` is the tree (`I`), `q` the leaf, `d` the digest, `c` the randomiser and `ctx` the cryptographic context the generation used |
| **new** `Cdet(t, q)` | The randomiser the derivation gives. Under option (a) this is a constant function of `(t, q)` |
| **new** `ctxRec(t)` | The context recorded durably with the key: the binding's immutable metadata (§3, condition 5) |
| **new** `ctxRun` | The context of the running implementation. An `Upgrade` action may change it between process lifetimes |

**Recovery:**

```tla
Recover(D) == [ next  |-> Max({D[r].next : r \in Replicas}),
                bound |-> [n \in Leaves |-> the unique d with \E r : D[r].bound[n] = d,
                                             or NoOp; two different digests => halted] ]
Consumed(s) == {n \in Leaves : n < s.next}
```

**Frame transactions and chain** (`tla/FrameSigner.tla`):

| Name | Meaning |
|---|---|
| `chain[d]` | The canonical chain of domain `d = (chainId, account)` |
| `U` | The signer's durable consumed set |
| `released` (FrameSigner) | Every released signature, as `[t, q, m]` |
| `intents` | What the signer meant to authorise |
| `rotAuth` | Rotations the recovery key authorised |
| `leaked` | Trees whose secret the adversary has |
| `Nonce(d)`, `ActiveTree(d)`, `N0(d)`, `InRange(d, n, q)`, `Msg(...)` | As defined in the module |

## 2. AP1: monotonic key consumption (conditional)

**Claim.** No leaf that was ever acknowledged as consumed, whether reserved or bound, is ever absent from the consumed set that recovery computes. Formally, with `U(τ)` the acknowledged consumption that the durability mechanism records, `U(τ) ⊆ U(τ+1)`. This holds across crashes, restarts, replica outages, chain sync and reorganisations.

```tla
AP1     == [](ack \subseteq Consumed(Recover(disk)))
AP1Bind == [](\A <<n, o>> \in ackBound : o \in {disk[r].bound[n] : r \in Replicas})
\* A second digest for n on another replica makes Open halt (Equivocation): fail closed.
\* With U == ack \cap Consumed(Recover(disk)), AP1 says U = ack. Since ack only grows,
\* AP1 => [][U \subseteq U']_vars, the mandate's form.
```

`MonoNext` (`KeyStore.tla:396`) is weaker: it constrains each replica that is never rolled back. `P1` and `P1Bound` are consequences of AP1 together with the bind-before-sign rule, not restatements of it.

**Trust and quorum.** The read quorum and the write quorum are both the whole recorded replica set:

- A write returns only after every replica has it.
- An open reads every replica.
- A replica that is unreachable, missing its state file, or recorded but not configured makes the operation fail (`protocol-spec.md` §7.3).

The quorums therefore always intersect. AP1 needs only that the intersection, any one replica, holds every acknowledged write: **A-MONO**, together with **A-FSYNC**. Merely consulting a replica that was not rolled back is not enough. The write rule makes it enough: the replica had to receive the write *before* the acknowledgement.

**Availability cost.** Losing any replica stops signing. This is fail-closed, by design.

**AP1-reconfig (Phase 8 amendment, approved).** The argument above fixes the replica set. A
transition that changes the read set (repair of a replica that lost its state file, retirement,
adding a witness, migration) is permitted only if the new read set contains a replica that
(a) was in the previous write quorum and (b) is covered by A-MONO. Then the intersection
argument still holds across the change. Two cases need stating:

- *Adding a replica* keeps the whole previous quorum, so it satisfies the rule whenever the key
  already had a witness.
- *Giving a single-replica key (opt-in `insecure_no_witness`) its first witness* has no A-MONO
  replica in the previous quorum. The key had no AP1 before; the migration establishes it from
  then on and does not cover earlier history. A backup of the primary from before the
  migration can still be restored undetected (`residual_backup_from_before_the_first_witness_is_not_detected`).

G2 was this rule broken: the previous quorum `{p, w}`, the new read set `{p}`, and `p` is the
replica that was rolled back. The store now refuses a repair whose present replicas hold no
recorded witness (`NoSurvivingWitness`, spec §7.3; R2). Evidence: [TEST] the inverted G2/G2b tests and
`crash_during_repair_of_a_missing_replica` (every fault point of the repairing open); [MC]
`KeyStoreRepair.tla` (`tla/README.md` §12): `KSR_AMONO`, `KSR_AMONO_3` and
`KSR_Adopt_Small_AP2` hold, and `KSR_Bug_RepairFromPrimary(_AP2, _P1)` violate `AP1BindR`, `AP2`
and `P1`. `KeyStoreReconfig.tla` (`tla/README.md` §13) makes the replica set a variable, so
AP1-reconfig is [MC] for repair, retire, add and copy at small bounds. `KSC_AMONO`, `_2W`,
`_2Ops` and `_L` hold `AP1C` and `AP2`. The controls `KSC_Bug_RetireNoGuard` (F1),
`_NoTombstone` (F2), `_FormerPrimaryCounts` (the third review) and `_NarrowAMONO` (A-MONO before
widening) each violate `AP1C`.

The Phase 8 independent review found the rule enforced for repair only: retiring the lost
witness while adding a new one (F1), or a witness retired earlier whose old state file was left
behind (F2), still reached G2. Both are now closed and [TEST] only: a retire needs the same
surviving recorded witness, and a retired replica that still exists is marked and refused from
then on (R3a; `review_f1_*`, `review_f2_*`, `crash_during_retirement_of_a_witness`). G3 breaks
the rule with an empty intersection (copies of `p` and `w`, originals retired): retiring both
originals is now refused, and retiring a reachable original marks it
(`g3_copy_and_retire_is_refused`). A second independent review then found three more
(A1-A3) and a lock-order deadlock (A4). A2 (retiring an intact witness never read it), A3 (v1
state files let any directory count as a recorded witness) and A4 are fixed [TEST]
(`rust/tests/phase8_review2.rs`). Not closed: a retired replica that could not be reached when
it was retired, if it ever returns; a former witness restored from a backup taken while it was
a witness (A1, pinned as a residual: it has no tombstone, and every present replica is stale); and a
whole-host clone (R3b, design only). A third review found that the former primary, configured
as a witness of a copy, counted as the surviving witness although A-MONO never covered it.
State files now record every replica ever recorded as the primary (format v3), which never
counts; files without roles count no witness (`rust/tests/phase8_review3.rs`). A fourth review
found that a pre-v3 backup of the primary erased the recorded primaries (now kept: every file's
recorded primaries are written back), and that a crash right after a retirement tombstone lost
the retired replica's merged state (now persisted to the configured replicas first)
(`rust/tests/phase8_review4.rs`, `crash_during_retirement_keeps_the_retired_evidence`). A1 is excluded by A-MONO as widened (a former witness is
never restored from a backup); its test pins what happens when that assumption fails.

**A-MONO, amended (Phase 8).** *Every witness is never rolled back; a witness may be lost. A
directory that was ever configured as a witness of the key (written to or not) stays covered after it is retired: it is never
restored from a backup.* The last sentence was added after the second review's A1. Loss
is a detected fault (a missing state file), not an undetected rollback. It used to read "at
least one replica is never rolled back"; the model's `AMONO` mode already fixed the designated
witness, so the change states what was checked. With several witnesses, any surviving one is
a replica of (a) and (b) above.

**Boundary (impossibility; PAPER, sketch).** Suppose every replica in the recorded set can be restored, at once or at different times, to contents it held at an earlier time τ₁. Then any recovery function that reads only replica contents violates AP1.

1. Take an execution in which, after τ₁, a leaf `n` is acknowledged.
2. Restore every replica to its τ₁ contents. This is an allowed behaviour when every replica can be rolled back.
3. The replica vector now equals a vector that was legitimately reached at τ₁. `Recover` gives the τ₁ result, and that result does not contain `n`.
4. No local check can tell the two states apart, because they are the same state.

AP1 can hold only if one of these holds:

- some component cannot be rolled back (A-MONO, a hardware monotonic counter, or a witness on an independent failure domain, **A-INDEP**);
- recovery consults an external monotone source that covers every acknowledged leaf.

Chain sync is such a source only for leaves already consumed on chain, and covers nothing else.

Rolling the replicas back one at a time is the same case. `protocol-spec.md` §7.3: "restoring one replica and later the other counts as rolling back every replica." A whole-machine clone (VM, container) that includes every replica is also the same case. It additionally creates a second store, which is ruled out by **A-ONESTORE**.

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `KS_ALL` (all replicas restored together) | AP1 violated | Phase 3: `KSS_ALL` violates `AP1` (trace 6) |
| `KS_PARTIAL` (replicas restored one at a time) | AP1 violated | Phase 3: `KSS_PARTIAL` violates `AP1` (trace 7) |
| `KS_SINGLE` (one replica) | AP1 violated | Phase 3: `KSS_SINGLE` violates `AP1` (trace 5) |
| `KS_RACE` (unserialised writes) | AP1 violated | Phase 3: `KSS_RACE` violates `AP1` (trace 9) |
| `KSS_Bug_AckEarly`: acknowledge after writing only the primary | AP1 violated under `RollbackMode = "AMONO"` | Phase 3: violates `AP1` (trace 5) |

**Acceptance:**

- **Phase 3 [MC]:** `AP1` and `AP1Bind` hold in every `KS_AMONO*`, `KS_INV*`, `KS_ROT*` and `KSF_AMONO_Small` configuration, and each control above violates `AP1`.
- **Phase 4 [TEST]:** the existing crash-injection suite asserts AP1 directly. That is, every leaf acknowledged before the crash is below the recovered `next`, at all 168 fault points and under every power-loss model.

**Phase 3 status (not met in full):**

- Every control violates `AP1`.
- `KSS_ROT_INV` holds `AP1` and `AP1Bind` [MC].
- `KSS_AMONO`, `KSS_AMONO_L`, `KSS_AMONO_noWB`, `KSS_INV`, `KSS_INV_ANY` and `KSS_ROT` reached the 30-minute budget with no violation. That is bounded evidence, not a completed check.
- `KSF_AMONO_Small` was not extended with `AP1`.
- With Rust bind semantics, `KSS_AMONO_Adopt` violates `AP1Bind`, through the model's post-Equivocation `Repair` (§12.1 step 4; `tla/README.md` §10).
- Phase 8: `KeyStoreMerge.tla` replaces that `Repair` with the Rust refusal and the Phase 4 merge rule. With `KSS_AMONO_Adopt`'s constants, `KSM_AMONO_Adopt` reached the 30-minute budget with no violation (106.4M states, every state to BFS depth 27, past the 22-state trace): bounded evidence. `KSM_Adopt_Small` and `KSM_Adopt_NoEquiv` hold `AP1` and `AP1Bind` [MC]. Restoring the old `Repair` (`KSM_Bug_RepairEquivocation`) brings back the `KSS_AMONO_Adopt` trace (`tla/README.md` §14).

**Phase 4 status:**

- [TEST] The crash suite asserts AP1 per leaf: every acknowledged leaf is below the recovered `next` and not free, after every crash (`check` in `rust/tests/keystore_crash.rs`; `crash_at_every_fault_point`, `crash_during_recovery`).
- The merge rule burns a leaf the replicas disagree on (`rust/src/keystore.rs` `merge`; spec §7.3). That removes the `KSS_AMONO_Adopt` trace, in which the primary is restored to genesis [TEST]. It does not remove a variant where the primary is restored to a backup that agrees with the witness on the leaf: that still ends in Equivocation, fail closed, with the witness never rolled back (`rollback_to_an_agreeing_backup_still_equivocates`, which pins the behaviour). Writing the witnesses before the primary would close it when a witness is the monotone replica. Phase 8 models it, but it is not implemented: with one witness, `KSW_TwoBackups` and `KSW_ThreeBackups` hold `NoEquivocation` and every safety property, and `KSW_Partial` loses it when the witness can be rolled back (`tla/README.md` §15). Phase 8: `KeyStoreMerge.tla` models the rule [MC]. With one backup, `KSM_Adopt_NoEquiv` holds `NoEquivocation` and `KSM_Bug_NoBurn` (the earlier rule) violates it. With two backups, `KSM_Can_Equivocation` reaches the agreeing-backup residual, fail closed (`tla/README.md` §14).

## 3. AP2: one-time signing safety

**Claim.** For every tree `t` and leaf `q`:

- the store binds `q` to at most one digest;
- at most one distinct signature value for `(t, q)` is ever **generated**.

**AP2-scope (Phase 8 amendment, approved).** The quantification is over every store that
holds `SEED_t`, for the whole lifetime of `t`, not only the modelled store. A-ONESTORE
excludes a second store made by a permitted procedure only where the store can refuse it: a
copied key directory that keeps the original witness is refused (`copy_instead_of_move_with_shared_witness_fails_closed`).
It cannot exclude a whole-host clone of every replica, which no local check can tell apart
(`whole_host_clone_is_indistinguishable_locally`), nor a copy whose originals could not be
reached when they were retired (they hold no tombstone). A copy whose originals were reachable
when retired is closed by the tombstone (G3, Phase 8 R3a).

Generation includes values that are never released. Stating the property over generation rather than observation makes it independent of the observation boundary: logs, crash dumps, temporary storage. What a compromised process sees cannot then be a second value.

```tla
Val(e)      == <<e.d, e.c, e.ctx>>          \* LM-OTS bytes are a function of (SEED_t, I_t, q, d, c, encoding)
AP2Bind     == P1Bound                      \* existing: <= 1 digest per leaf, ever
AP2         == \A t \in Trees, q \in Leaves :
                 Cardinality({Val(e) : e \in {x \in gen : x.t = t /\ x.q = q}}) <= 1

\* The regeneration rule (conditions 1-3 and 5), as a constraint on every new generation event:
AP2Gen == [][\A e \in gen' \ gen :
               /\ <<e.q, e.d>> \in ackBound                    \* 1: Bound(D) was acknowledged durable
               /\ e.c   = Cdet(e.t, e.q)                         \* 3: C deterministic in (SEED, I, q)
               /\ e.ctx = ctxRec(e.t)                            \* 5: context recorded and unchanged
             ]_allvars   \* every variable, including gen: a step that changes only gen is constrained too
\* Condition 2 (same D) follows from AP2Bind with the first conjunct.
```

**Correction made in Phase 3.** The Phase 2 text of `AP2Gen` read "`\A r \in Replicas : disk[r].bound[e.q] = e.d`". That required the binding to be on every replica *at generation time*. Under A-MONO the primary may be rolled back after a completed durable write, so a correct store would violate that formula. The condition the rule means is that the binding was **acknowledged durable** (`ackBound`): its write reached every replica before any bytes were generated. `tla/KeyStoreSig.tla` checks it in that form.

`AP2Gen ∧ AP2Bind ∧ A-DET ⇒ AP2`. Here A-DET says the implementation computes the same bytes from the same `(SEED, I, q, d, c, ctx)`. Condition 4 is the evidence for A-DET (acceptance, below).

`AP2` implies the message-level `P1` and `NoDoubleSign`. The converse fails: §3 of the mandate. The current models have no `c` and no `ctx`, so they cannot express the difference between the two. Phase 1, `research-baseline.md` §4, records this.

**Crash boundaries.** These are the five points of mandate §5. In every case the signer may **retransmit** bytes it holds, and **regenerate** only under `AP2Gen`.

| Crash point | State after restart | Retry for the same `D` | Request for another `D'` | Why AP2 holds |
|---|---|---|---|---|
| Before the binding write | Leaf `Reserved` (if the reservation was durable) or lost | Binds and generates | May bind the leaf (no value was ever generated for it) or a fresh one | `gen` has nothing for `q` |
| After the binding write, before it is durable on every replica | `Bound(D)` on some replicas or none | If recovered as `Bound(D)`: regenerate. If not: as the row above | Refused if any replica has `Bound(D)` (union on open). Otherwise as above | Generation requires durability on **all** replicas (`AP2Gen`), so no value exists yet |
| Durable, before generation | `Bound(D)` | Regenerate | Refused (`AP2Bind`) | First value is generated now |
| Between generation and release | `Bound(D)`; bytes lost or only in memory, logs or dumps | Regenerate: the same value | Refused | The regenerated value equals the lost one (`Cdet`, `ctx`, A-DET), so even an observed copy is not a second value |
| After release | `Bound(D)` | Retransmit or regenerate: the same value | Refused | As above |

**Why value uniqueness suffices (PAPER, sketch; to be written in full and reviewed in Phase 3).** Fix a key. If every generated LM-OTS signature for leaf `q` is the same string σ, the adversary's view of leaf `q` is a single signature, whatever number of copies it holds. The security of one LM-OTS signature (RFC 8554 §7, with the proof framework its Appendix A cites) assumes `C` is unpredictable when the message is chosen.

Under A-PRF, `C_q = Cdet(t, q)` is indistinguishable from uniform to anyone who lacks SEED. That includes an adversary holding signatures for other leaves. `C_q` is revealed only in σ, after `D` was bound. A hybrid argument therefore replaces `C_q` with a uniform value and reduces to the single-signature case.

What this loses compared with a fresh random `C`:

- **Fault resistance.** SP 800-208 footnote 9 warns about fault injection during regeneration. The Rust `sign()` verifies every signature before release (`SelfCheckFailed`), which stops an **invalid** faulty value from being released. It is still generated, though, and AP2 is about generation. Several faults yield a **valid** second value that the self-check cannot see (`threat-model.md` A-NOFAULT):
  - a fault in `C`;
  - a corrupted digest after the binding check;
  - a skipped binding comparison;
  - a fault that points the allocator at an already bound leaf.

  These remain **A-NOFAULT**.
- **SEED exposure** reveals every `C`. This is no new loss: SEED exposure already reveals every key.

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `C` drawn fresh on regeneration (`c ∈ CPool`, not `Cdet`) | `AP2` violated: two values for one leaf | Phase 3: `KSS_Bug_FreshC` violates `AP2` (trace 17) |
| Regeneration for another `D` without the binding check | `AP2` and `AP2Bind` violated | Phase 3: `KSS_Bug_BindNoCheck` violates `AP2` (trace 19; `AP2Bind` not checked in it) |
| **new** Generation before the binding is durable on every replica, then a crash that loses the binding, then a bind to `D'` | `AP2` violated | Phase 3: `KSS_Bug_GenEarly_Adopt` violates `AP2` (trace 12). It needs Rust bind semantics (`RustBind`): with the model's own client the bind to `D'` cannot happen. `KSS_Bug_GenEarly` violates `AP2Gen` (trace 7) |
| **new** `Upgrade` changes `ctxRun` (derivation or encoding) and the store regenerates without checking `ctxRec` | `AP2` violated | Phase 3: `KSS_Bug_UpgradeNoCheck` violates `AP2` (trace 18). This is the implementation at B, which records no context |
| `FS_Bug_ReleaseFirst`, `FS_Bug_ChainDerived`, `FS_Bug_Restore`, `FS_Bug_UnconsumeOnReorg` | `NoDoubleSign` violated (message level) | Yes |

**Acceptance:**

- **Phase 3 [MC]:** `AP2`, `AP2Bind` and `AP2Gen` hold in the `KS_AMONO*` and `KSF_AMONO_Small` configurations extended with `c` and `ctx`, and every new control violates `AP2`.
- **Phase 4 [TEST]:**
  - **Condition 4:** a test kills a real process (`SIGKILL`) at each persistence boundary of the table, and between generation and release. It reopens the store in a new process, re-requests the same `D`, and asserts byte-identical output. Every boundary is covered, not only one per run.
  - **Condition 5:** the durable binding (or immutable metadata authenticated with the key) records:
    - algorithm, LMS type and LM-OTS type;
    - tree identifier `I` and key id;
    - a SEED identity that does not expose SEED;
    - a randomiser-derivation identifier and a signature-encoding identifier.

    Opening a store whose recorded context the running implementation does not support **fails closed**. So does a context that is missing or ambiguous. A test covers each refusal. The `key.json` `version` field is checked. A leaf whose context cannot be established is burnt, never regenerated.
  - Cross-version byte identity: the committed vector file stays the regression oracle, and a vector for every supported context is added.
- **Phase 3 [PAPER]:** the value-uniqueness argument above, written in full and independently reviewed (§10).

**Phase 3 status (not met in full):**

- Every new control violates `AP2`, or `AP2Gen` for the rule itself.
- `KSS_ROT_INV` holds `AP2` and `AP2Gen` [MC], and the other positive `KSS_*` configurations reached the budget with no violation.
- These positive results assume `CtxCheck`, which the implementation at B does not have.
- `KSF_AMONO_Small` was not extended with `c` and `ctx`.
- The argument is §12.3. A cryptography reviewer read it in Phase 3, and their findings are applied.

**Phase 4 status:**

- **Condition 4** [TEST]: `rust/tests/kill_boundaries.rs` SIGKILLs a real `pqaa` process at each boundary, for all three signing commands (`sign`, `frame-sign --nonce`, `frame-sign --recovery-floor`). The boundaries are the 9 file-operation points of the bind (the request's only write), just before the value is computed, after it is computed, and after it is printed. At each one:
  - a new process re-requesting the digest returns bytes identical to an uninterrupted twin store;
  - just before the value is computed, the binding is on every replica (condition 1's order);
  - on a second store killed at the same point, another digest is refused, or for frame keys gets another leaf, exactly when some replica already holds the binding.

  The test fails if `C` is made non-deterministic, or if `window_sign` generates before its binding is durable (`rust/README.md`, "Sabotage checks"). SIGKILL keeps writes the kernel accepted, so it covers process death only. Lost and torn writes at power loss are the simulated crashes of `keystore_crash.rs`.
- **Condition 5** [TEST]: `key.json` version 2 records the identifiers `keyDerivation`, `randomiser`, `encoding` and `message`, and `knownAnswer`. `knownAnswer` is the hash of an LM-OTS signature under a fixed public test seed with the key's types, which open recomputes with the running code. Open refuses another `version` or `context` (`UnsupportedContext`), and a missing or malformed context (`Corrupt`), before reading state; `version` is checked.
  - A build whose randomiser differs, with its label unchanged, is refused on a key made by the earlier build. The identifiers alone would not catch that.
  - The LMS/HSS framing and the message mapping rest on their labels and on the committed vectors.
  - Version 1 keys are refused, with no migration, so no leaf of a key with an unknown context is ever regenerated.
  - SEED is tied to the public key per leaf: `sign` recomputes the leaf node from SEED before generating (`foreign_seed_is_refused_before_signing`).
  - No new SEED-keyed value is published.

  **Deviations from the acceptance above:**
  - the context is in `key.json`, which is not authenticated with the key; a tampered context can only cause refusal;
  - an unsupported context refuses the whole key rather than burning its bound leaves.
- **Not done:** a vector for every supported context (there is one context, and the committed vector file covers it); the other Phase 3 fault mitigations of §12.3, except the `window_sign` guard.

## 4. AP3: nonce confinement (EIP-8141 transaction authentication)

**Claim.** Within one tree and epoch (`t`, `n0`), distinct nonces have disjoint admissible leaf windows. Every leaf the signer hands out, and every leaf the verifier accepts, for nonce `n` lies in that nonce's window.

```tla
W(n0, K, h, n) == IF n >= n0 THEN {q \in 0 .. 2^h - 1 : K * (n - n0) <= q /\ q < K * (n - n0 + 1)}
                  ELSE {}
AP3Disjoint == \A n1, n2 \in Nat : n1 # n2 => W(n0, K, h, n1) \cap W(n0, K, h, n2) = {}
AP3Signer   == \A x \in handed : x[1] \in W(n0, K, h, NonceOf(x))            \* KSF InWindow
AP3Verifier == \A d : \A i \in 1 .. Len(chain[d]) :
                 ~chain[d][i].rot => chain[d][i].q \in W(N0(d), K, h, chain[d][i].n)   \* FS InRange
```

`AP3Disjoint` is arithmetic. In the model, `AP3Verifier` restates the admission rule (`InRange` in `FrameSigner.tla`'s `Admissible`), so it holds by construction whenever `RangeCheck` is on. Its control (`FSA_Bug_ReuseOld_NoRange`) shows it detects a verifier without the rule. It is not evidence about the implemented window arithmetic. The claim with content is that the **implemented** window functions agree with `W` for every permitted input, with no wrap-around. Phase 4 found that the Rust signer's agreement is not equality: it refuses the last window when `W` leaves it partial (`K` does not divide `2^h`). That is fail closed and costs at most `K − 1` leaves. The verifier equals `W`:

- Rust `FrameParams::window`;
- the Yul range check in `frame/yul/PqaaFrameAccount*.yul`.

The permitted inputs are:

- `n ∈ [0, 2^64 − 1)`;
- `n0 ≤ n` and `n < n0` (the second must give the empty set);
- `K ≥ 1`;
- `h ∈ {5, 10, 15, 20, 25}`.

`docs/stateful-signer-security.md` §4 gives the integer-representation argument [INSP].

**Fee replacement.** At most `K` distinct signatures exist per nonce. The `(K+1)`-th request for a nonce is refused (fail closed). It never spills into the next window.

**Boundary.** AP3 concerns operational (nonce) keys only:

- A recovery key's window is the account's `[floor, capacity)` (`windowBy: recoveryFloor`).
- ERC-1271 signatures have no protocol nonce.

Both are governed by AP4. Changing `K` in `key.json` (`KSF` `TamperK`) moves the signer's windows away from the verifier's. That costs liveness (signatures rejected) and is shown not to cost safety (`KSF_AMONO_Small` holds `P1` with `TamperOn`). `K` becomes part of `ctxRec` under AP2 condition 5.

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `FS_Bug_ReuseOld_NoRange` | `Authentic` violated | Yes |
| `KSF_Bug_LowerNext`, `KSF_Bug_LowerNext_Reuse` | `MonoNext` and `HandedOnce` violated | Yes |
| **new** Off-by-one window (`hi = K(n − n0 + 1) + 1`) | `AP3Disjoint` and `AP3Signer` violated | No |
| **new** Wrapping subtraction with no `n ≥ n0` check, in the model's integer domain (bounded) | `AP3Verifier` violated or empty, as `stateful-signer-security.md` §4 predicts | No |

**Acceptance:**

- **Phase 3 [MC]:** `AP3Signer` holds in `KSF_AMONO_Small` (it already holds as `InWindow`). `AP3Verifier` holds in `FS_Safe_A` and `FS_Safe_B`. The two new controls violate.
- **Phase 4 [TEST]:**
  - a property test of `FrameParams::window` against `W` over the boundary set: `n = n0`, `n = n0 + ⌊2^h/K⌋ − 1`, `n = n0 + ⌊2^h/K⌋`, `n = 2^64 − 2`, `n < n0`, `K = 1`, and the largest `K` allowed;
  - a differential test of the Yul range check against the same set, on EELS.

**Phase 4 status:**

- [TEST] `rust/tests/frame_window.rs`: `FrameParams::window` returns exactly `W` wherever it returns a window, and returns none only where `W` is empty or partial. This covers the boundary set (including `n = 2^64 − 2`), at `K` = 1, 2, 3, 7, `2^h/2`, `2^h − 1` and `2^h`, every `h`, `n0` up to `2^64 − 2`, and 20,000 random inputs. Windows of consecutive nonces are adjacent. Three of four mutations of `window` are caught (a capacity bound one too large, an offset `lo`, a narrowed window). The fourth (admitting `n = n0 − 1`) is equivalent in a release build, because the subtraction wraps out of the tree.
- [TEST] `frame/eels_window.py` on EELS @ `52ca4927`: `PqaaFrameAccount` (`n0 = 0`) and `PqaaFrameAccountR` (`n0` = 0, 3, `2^64 − 4`), `h` = 5 and 10, the boundary nonces including `2^64 − 2` and `n < n0`, leaves at each window's edges. All 100 cases agree with `W`: 32 inside are included, and 68 outside are rejected because VERIFY fails, which the script requires, not just any rejection. `K` is a code constant (4) in both accounts, so the `K` boundaries apply to the signer only.

## 5. AP4: namespace isolation

**Claim.** Independent signing purposes never share a one-time key. Each leaf is allocated in at most one namespace, and each frame key serves exactly one namespace.

```tla
\* **new** ghost: allocated \subseteq KeyIds \X Leaves \X Namespaces
Namespaces ==   [p : {"frame-op", "frame-recovery"}, chainId : ChainIds, account : Accounts]
            \cup [p : {"erc1271"}]   \* one ERC-1271 namespace per key, spanning the accounts that
                                     \* register it (protocol-spec.md §7.4)
AP4Leaf == \A k, q : Cardinality({ns : <<k, q, ns>> \in allocated}) <= 1
AP4Key  == \A k : Cardinality({ns : \E q : <<k, q, ns>> \in allocated}) <= 1
```

The namespaces the mandate lists map as follows:

| Purpose | Namespace |
|---|---|
| Chains, accounts | Distinct `frame-op` namespaces |
| Operational and recovery trees | `frame-op` and `frame-recovery` |
| Epochs | Distinct trees (`t`), so distinct keys |
| ERC-1271 signatures, and agent coordination (ERC-8001 and ERC-8107 consume ERC-1271 approvals) | `erc1271` |
| EIP-8141 transaction authentication | `frame-*` |
| Sponsored transactions | The sponsor signs with its own key in its own namespace |

A PQAA account acting as payer for *other* senders would need a per-sender namespace. That is not built, and is out of scope; the account refuses it (sender check, `stateful-signer-security.md` §9 M1).

**Why message-domain separation is not enough.** Two signatures on one leaf over different messages enable forgery, whatever their domains. The signature hash keeps messages apart, but it does not keep leaves apart. `FS_Bug_TwoChains_SeparateStores` shows this.

**Assumption.** Allocation for a key happens in exactly one store (**A-ONESTORE**). The store refuses a copied key directory, and a retire must mark every retired replica (G3 option A) and find it at its path (review finding R2: an empty directory such as a mount point is refused; so is any directory other than the one the store first wrote there, such as a stale copy, review findings R13 and R18), but no local check can detect a whole-machine clone, or a surviving medium the operator retires as destroyed (`--retire-destroyed-replica`; §2 boundary; `g3u_recreated_path_is_the_documented_limit`).

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `FS_Bug_TwoChains_SeparateStores` | `NoDoubleSign` violated | Yes |
| **new** One key served by both the ERC-1271 allocator and the frame allocator (purpose check removed) | `AP4Key` and `AP2` violated | No |
| **new** A frame key used for two `(chainId, account)` pairs | `AP4Key` violated | Phase 3: `FSF_SharedStore_AP4Key` (one tree, two domains, one shared store) violates `AP4Key`, while `AP4Leaf` holds in the same setting (`FSA_TwoChains_SharedStore`). A shared store keeps leaves apart; it does not keep keys apart |

In single-domain configurations `AP4Leaf` is vacuous: every message carries the same domain. Only the two-domain configurations give evidence for it.

**Acceptance:**

- **Phase 3 [MC]:** `AP4Leaf` and `AP4Key` hold in `FS_TwoChains_SharedStore` and in a new two-namespace `KeyStoreFrame` configuration, and the new controls violate.
- **[TEST]** (existing; Phase 5 re-runs): `one_purpose_per_key`, `copied_key_directory_is_refused`, both passing in the Phase 5 `cargo test --release`.

## 6. AP5: retired authority exclusion

**Claim, under a stated finality notion F.** Once the rotation that retires tree `t` in domain `d` is final under F, no transaction authenticated by `t` is ever admissible in `d` on any later canonical chain. A retired tree is never installed again.

```tla
RetiredAt(d, t)   == the position i with chain[d][i].rot that moved ActiveTree(d) past t
FinalF(d, i)      == F1: i <= Len(chain[d]) - MaxDepth   (N confirmations, under A-REORG(MaxDepth))
                     F2: i is at or below a finalised checkpoint (Casper FFG, under A-FFG)
AP5_F == \A d, t : [](FinalF(d, RetiredAt(d, t)) =>
                      [](\A j \in RetiredAt(d, t) + 1 .. Len(chain[d]) : chain[d][j].rot \/ chain[d][j].t # t))
AP5NoReinstall == no rotation installs a tree that was ever retired   \* PqaaFrameAccountR retired_slot
```

**What each finality notion buys:**

| Rotation state | Claim |
|---|---|
| Proposed (in the mempool) | None. The old tree is active |
| Included, not final | **None.** A reorg can drop the rotation. If the retired tree's secret has leaked, the adversary can use it on that fork (`FS_Bug_LeakBeforeFinal`) |
| Final under F1 | Holds while reorgs stay within `MaxDepth` (A-REORG). N confirmations are not protocol finality |
| Final under F2 | Holds unless finality itself is violated, which needs at least one third of stake to sign conflicting votes. That stake is slashable, except from 2027-01-07 until Izar, when [EIP-8560](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8560.md) pauses attester slashings ([threat-model.md](threat-model.md), A-FFG). **No claim is made under a finality violation** |
| Compromised retired tree (leaked secret) | Holds after finality under the same F. Before finality it does not hold |

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `FS_Bug_RotKeepsOld` (the verifier still accepts retired trees) | `Authentic` violated | Yes |
| `FS_Bug_LeakBeforeFinal` (leak before finality) | `Authentic` violated | Yes |
| **new** Re-installing a retired tree (no `retired_slot` check) | `AP5NoReinstall` violated | No. The TEST exists (`frame/ROTATION.md`). The model cannot express it: trees only increase |
| `FSF_Bug_ReorgPastFinal`: two reorgs, so a rotation that was final under F1 can be undone | `AP5` (with history) violated: a finality violation, about which AP5 makes no claim | Phase 3 |

**Two forms in the model.**
- `AP5F1` in `FrameSignerAP.tla` is a state predicate over the current chain. With `MaxReorgs ≤ 1` it holds by the admission rule alone (`tx.t = ActiveTree`), so it detects only a verifier that accepts retired trees (`FSA_Bug_RotKeepsOld`). It says nothing about finality.
- `AP5` in `FrameSignerFin.tla` remembers every rotation that was ever final (`everFinal`). That makes a finality violation visible.

**Acceptance:**

- **Phase 3 [MC]:** `AP5_F1` holds in `FS_Safe_A` and `FS_Safe_B` with `CompromiseRetired` and `LeakNeedsFinality`. The controls violate. F2 is not modelled; it is stated as **ASSUMED (A-FFG)**.
- **Phase 5 [TEST]:** a Nethermind reorg that drops a rotation.
  - **Done:** `frame/nethermind_engine.py reorg` and `rust-signer`, with blocks imported through the Engine API and EELS computing each one. At every head the authority state is the same on EELS and Nethermind.
  - **Also found:** orphaned rotation bytes are valid again wherever their nonce is open; the execution client follows a consensus client that moves finality backwards (AP5 after finality rests on A-FFG); a rotation moved to another nonce leaves the new key's `n0` wrong (liveness). See `docs/threat-model.md` T13.

## 7. AP6: recoverable authority

**Claim.** Exhausting or compromising the operational tree does not permanently prevent recovery, provided an independent recovery authority remains available and uncompromised. The claim has two parts, kept separate:

```tla
\* Existence (safety form): a valid recovery transaction can be built.
AP6Exists == [](\A d : (OpExhausted(d) \/ ActiveTree(d) \in leaked) /\ RecoveryUsable(d)
                       => ENABLED IncludeRot(d))
\* Execution (liveness form): it is eventually included, under the fairness below.
AP6Live   == \A d : (OpExhausted(d) \/ ActiveTree(d) \in leaked) /\ RecoveryUsable(d)
                    ~> ActiveTree(d) > old
RecoveryUsable(d) == recovery key uncompromised (C3) /\ recovery leaves remain /\ a fee payer exists
```

`AP6Live` assumes:

- **A-FAIR:** weak fairness of inclusion for an admissible rotation at a fee at or above the base fee;
- fees eventually fall back (`FeeFairness` in `FrameSigner`);
- no permanent censorship;
- a sponsor or the account's own balance can pay.

**Boundary.** None of the following is guaranteed:

- recovery after the recovery tree is exhausted;
- recovery after the recovery key is compromised, or after enough authority is compromised to defeat the recovery policy;
- recovery under permanent censorship;
- recovery when no party pays the fee.

The recovery tree is finite and cannot itself be rotated. That is Workstream B, which is deferred.

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `FS_Live_NoRot` | `Progress` violated | Yes |
| `FS_Live_NoFeeFairness` | `Progress` violated | Yes |
| `FSA_Live_NoMoreTrees`: no further tree can be installed (`MaxTrees` reached) | `Progress` violated. That is the boundary, not an AP6 violation: with no usable recovery, `AP6Live`'s antecedent is false. The model has no budget of recovery-key leaves, so exhaustion of the recovery tree itself is not modelled | Phase 3 |
| `RR_G5` (`RecoveryRace.tla`, finding G5): an attacker with more operational nonces than the owner has recovery leaves wins every race | `RecoveryUsable` violated: recovery exhausted before any rotation | Phase 8 (`RR_Bound`, `RR_Rebid_Bound` hold; `tla/README.md` §16) |

**Acceptance:**

- **Phase 3 [MC]:** `AP6Live` holds in `FS_Live_Rot`, and each control violates.
- **[TEST]** (existing): sponsored rotation on EELS and Nethermind, re-run in Phase 5.
  - Phase 5: `eels_rotation.py` gives 43 of 43 cases as expected, and its CSV output reproduced byte for byte.
  - `nethermind_run.py rotation` on a fresh node gives 43 cases and 66 transactions with no disagreement.
  - By direct block validation, `nethermind_engine.py rotation` gives 43 cases agreeing, including the final authority state.
  - `exhaustion` covers operational and recovery exhaustion on EELS and Nethermind.

## 8. AP7: bounded authorisation

**Claim.** No party can change an execution-relevant field of an included transaction beyond what the signer committed to.

**Limit (Phase 5 review, S1).** Under strategy A and on the rotation account, the bytes of an extra signature entry with an empty `msg` are not committed (the canonical hash replaces them by their length), yet execution can read them (`SIGDATACOPY`). A third party can rewrite them, which also changes the transaction hash. The accounts never read those entries, so their authority is unaffected. A frame that trusts such data is not covered by this claim (`frame/eels_phase5_review.py` A1).

**Phase 8.** Every frame account now refuses an empty-`msg` `ARBITRARY` entry after entry 0, which closes S1 (`frame/eels_phase8_s1.py`). S1b, found in Phase 8: under strategy B and on RB's operational path, `D` commits an explicit-`msg` `ARBITRARY` entry's length but not its bytes. B and RB therefore refuse every `ARBITRARY` entry after entry 0, whatever its `msg`. Under the canonical hash (A, R) an explicit-`msg` entry's bytes are committed and it stays allowed. The limit above no longer applies to any account.

```tla
AP7_S == \A d : \A i \in 1 .. Len(chain[d]) : LET tx == chain[d][i] IN
           tx.rot \/ \E it \in intents : Commit_S(tx) = Commit_S(it)
                                        /\ (S = "B" => tx.max_fee <= it.cap)
\* FrameSigner's Authentic is AP7 with fr standing for Commit_S minus the fees.
```

**`Commit_A`: strategy A, the canonical signature hash** (EIP-8141 @ `dc5d5fa6`, "Signature Hash"). This is `keccak(FRAME_TX_TYPE ‖ rlp(tx))` over every payload field:

- `chain_id`, `nonce`, `sender`;
- every frame: `mode`, `flags`, `target`, `limits.execution`, `limits.state`, `value`, `data`, including `VERIFY` frames;
- every signature entry: `scheme`, `signer`, `msg`, and `signature`. For entries with an empty `msg`, the raw bytes are replaced by their length;
- `fees`: `max_fee`, `max_priority_fee_per_gas`;
- `blob_versioned_hashes`.

**`Commit_A` on EIP-8141 master `d2bd6d42`** (merged, 2026-12-18) [SPEC]. The canonical signature hash is

```
elided   = tx with each proof frame's data replaced by [claim, len(proof)]
sig_hash = shake256(FRAME_TX_TYPE ‖ rlp(elided), 40);  its 32-byte form is the first 32 bytes
```

It covers `chain_id`, `nonce_keys` (required to be empty), `nonce`, `sender`, every frame, `fees` and
`blob_versioned_hashes`. For a proof frame it covers the verifier, the claim and the proof's length,
but not the proof's bytes. No frame can read a proof, so the S1 limit has no counterpart here either.
An account cannot read the hash (#12958 removed it from `TXPARAM`); it tests a claim whose zero `msg`
of 32 or 40 bytes stands for it. The binding rests on the collision resistance of SHAKE256 at that
output length, not on A-KECCAK: 160 bits for the 40-byte form, 128 for the 32-byte form. The claim
accounts of Phase 9 were tested against this rule ([phase9-measurements.md](phase9-measurements.md)). The accounts behind the
AP7 evidence still use `dc5d5fa6`, so the definition above stands for them.

**`Commit_A` under the SSZ signature hash (SPEC only: EIPs PR #12845, open as of 2026-12-09, head `2e99e895`).** The definition above is what the evidence tests, and it stays the definition until the accounts are rebuilt on a later revision. Three later changes alter it. Since `dc5d5fa6`, EIP-8141 has replaced signature entries with proof frames (`7188434f`), removed `PROOF_COMMIT_FLAG` (`6eb8de50`) and reserved `nonce_keys` (`d44d2fd4`). If #12845 is merged, the canonical signature hash becomes the [EIP-6493](https://eips.ethereum.org/EIPS/eip-6493) SSZ signature hash of the transaction payload, with `Hasher.sha256`: standard SSZ, tree-hashed with SHA-256 (`7a7ed504` on the PR branch; earlier heads used Keccak-256 and a `0x81` prefix):

```
sig_hash = sha256(hash_tree_root(tx.payload) ‖ DOMAIN_FRAME_TX ‖ 0^28),  DOMAIN_FRAME_TX = 0x06000008
tx_hash  = keccak(FRAME_TX_TYPE ‖ sha256(hash_tree_root(tx.payload) ‖ hash_tree_root(tx.proofs)))
```

Here `tx.payload` holds every field except the proofs, which are a list beside it. The hash then covers:

- `chain_id`, `nonce_keys` (required to be empty), `nonce`, `sender`;
- every frame, as one of three types, each with its type selector:
  - a basic frame: `mode`, `flags`, `target`, `limits.execution`, `limits.state`, `value`, `data`;
  - an implicit-target frame (target `tx.sender`): the same fields without `target`;
  - a proof frame: `mode`, `flags`, `target` (the verifier, always explicit), both limits, `claim.key`, `claim.msg`, `proof_length`. It has no `value` and no `data`;
- `fees`: `max_fee`, `max_priority_fee_per_gas`;
- `blob_versioned_hashes`.

Not committed: the bytes of each proof, only its length. This replaces the elision of empty-`msg` signature entries above. No frame can read a proof, so the S1 limit has no counterpart: an uncommitted proof cannot reach execution. Because each frame type has its own selector, an empty target and an explicit `tx.sender` are different commitments. The binding no longer rests on A-KECCAK. It rests on the collision resistance of SHA-256, as a Merkle tree and in the signing hash. A-HASH assumes only SHA-256 second-preimage resistance, so this would be a new assumption, the one the consensus layer's signing roots already make. EIP-8141 under #12845 never signs a root on its own: the signature hash appends the domain, and the transaction hash prefixes `FRAME_TX_TYPE` and is the only Keccak-256 step. None of this has been implemented or tested here.

*Update, 2026-12-19.* #12845 is still open. At head `28729d6a` it uses `Hasher.shake256_320` throughout,
so the two formulas above are superseded by

```
sig_hash = shake256(0x81 ‖ hash_tree_root(tx.payload) ‖ DOMAIN_FRAME_TX ‖ 0^36, 40)
tx_hash  = keccak(FRAME_TX_TYPE ‖ hash_tree_root(tx))
```

with 40-byte roots. The fields covered are the same. The assumption becomes SHAKE256/320 collision
resistance instead of SHA-256's. `frame/txid.py` reproduces all 90 fields of its vectors [TEST]; no account has been
built on it.

*Update, 2026-12-30.* #12845 merged as `b02c5f5f`. The signature hash formula above stands, with each proof's length after its claim in
the frame's `data`. The transaction hash changed: it is `sig_hash[:32]`, so it does not cover the proofs' bytes. Every frame
target is explicit, so there is no empty target to tell apart from `tx.sender` [SPEC].

**`Commit_B`: strategy B, the digest of `frame/STRATEGY_B.md` v1.** It covers:

- `TAG`, chain id, sender, nonce;
- the frame count, and for each frame: `mode`, `flags`, the resolved target, both gas limits, `value`, `keccak(data)`;
- the signature-entry count, and for each entry: `scheme`, `msg` (0 if empty), signature length;
- the blob hashes.

The cap lives in the account's `VERIFY` frame data, so it is committed, and the account enforces `max_fee ≤ cap`.

**Not committed under B:**

- `max_fee` (bounded by the cap);
- `max_priority_fee_per_gas` (bounded by `max_fee`);
- raw signature bytes (their length is committed);
- the `signer` field of entries (v1 refuses `scheme ≠ 0`);
- the difference between an empty target and an explicit one, and between an empty `msg` and a zero `msg`. On chain these are indistinguishable.

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| `FS_Bug_B_NoCap`, `FS_Bug_B_NoFrames` | `Authentic` violated | Yes |
| One mutation per committed field, each with a re-signed control | Rejected; the control is included | Yes in part: 18 Rust field changes, 10 EELS changes (`frame/STRATEGY_B.md` "Evidence"). Strategy A: per-field mutation is not yet enumerated (Phase 5) |

**Acceptance:**

- **Phase 3 [MC]:** `AP7_A` and `AP7_B` hold in `FS_Safe_A` and `FS_Safe_B`, and the controls violate.
- **Phase 5 [TEST]:** a mutation test for every field of `Commit_A` and `Commit_B` above, each with a valid re-signed control, on EELS and Nethermind. This is the deferred Workstream E evidence, recorded here only as the definition.

## 9. AP8: verification purity

**Claim.** A `VERIFY` frame changes no state except the protocol-defined effects of `APPROVE`:

- `sender_approved`;
- the sender's nonce increment;
- `payer`;
- the collection of `max_cost`;
- the account-creation charge for the sender.

No PQAA design relies on a write during `VERIFY`, and application signing state is never kept on chain.

```tla
AP8 == \A included tx, \A VERIFY frame f of tx :
         StateAfter(f) = ApplyApprovalEffects(StateBefore(f), f)
```

**Basis:**

- **SPEC (EIP-8141 @ `dc5d5fa6`):** a `VERIFY` frame executes as a `STATICCALL` "except for the protocol-defined effects of `APPROVE`", and `value` is restricted to `SENDER` frames.
- **INSP (`frame/yul/`):** the only `sstore` is in `PqaaFrameAccountR.yul` `rotate()`. It is reachable only in a `SENDER` frame, when `caller() == address()`.

This document makes no TLA+ claim for AP8. The property belongs to the protocol, and the models abstract `VERIFY` to an admissibility predicate.

**Negative controls:**

| Control | Expected | Exists |
|---|---|---|
| **new** EELS: an account whose `VERIFY` code executes `SSTORE`, `LOG` or a value `CALL` | The frame fails and the transaction is invalid, on EELS and on Nethermind | No (Phase 5, Workstream D) |

**Acceptance:**

- **Phase 5 [TEST]:** the control above, on EELS and Nethermind. **Done** (`frame/nethermind_engine.py verify-effects`): `SSTORE`, `TSTORE`, `LOG0`, a `CALL` with value, `CREATE`, `CREATE2` and `SELFDESTRUCT` in `VERIFY` each make the transaction invalid as a block on Nethermind and on EELS; the controls (`APPROVE` only, a `CALL` without value, a `CALL` or `DELEGATECALL` into a storage writer) are valid and write nothing. Nethermind's pool also refuses the value-free `CALL`, which consensus allows.
- **INSP** in every review (§10): no PQAA account's `VERIFY` path writes state.

## 10. Relation to `P1`–`P9` and the existing invariants

| AP | Implies or strengthens | Is implied by | Unrelated despite the name |
|---|---|---|---|
| AP1 | `MonoNext` (per replica), `I-01` `ConsumedMonotone` (frame abstraction) | — | ledger P1 is a consequence, not the same |
| AP2 | ledger P1, `P1`/`P1Bound`, `NoDoubleSign`, `I-02` | `AP2Gen ∧ AP2Bind ∧ A-DET` | ledger P2 (on-chain acceptance) |
| AP3 | `I-03` (with the signature hash), `InWindow` | — | ledger P3 (replay) |
| AP4 | `I-07` | — | ledger P3 is message-domain only |
| AP5 | `I-08` | — | ledger P5 (revocation of grants) is about the ERC-1271 account |
| AP6 | — | — | ledger P9 (trust liveness) |
| AP7 | `I-06`, `Authentic` | — | ledger P4 (bounded execution, ERC-1271 path) |
| AP8 | `I-05` | EIP-8141 (SPEC) | ledger P8 (atomic consumption) |

Evidence never transfers across a row without the stated relation.

## 11. Assumptions used, by property

The assumptions are defined in [`threat-model.md`](threat-model.md) §3. All are ASSUMED unless marked.

| AP | Assumptions |
|---|---|
| AP1 | A-MONO, A-INDEP, A-FSYNC, A-ONESTORE |
| AP2 | AP1's, plus A-DET (condition 4 is its evidence), A-NOFAULT, A-PRF (for security, not for uniqueness), A-HASH |
| AP3 | A-EVM; `n < 2^64 − 1` (SPEC) |
| AP4 | A-ONESTORE, A-KECCAK |
| AP5 | A-REORG(MaxDepth) for F1, or A-FFG for F2; C3 (recovery key safe) |
| AP6 | A-FAIR, A-REC (C3 plus leaves remaining), a fee payer exists |
| AP7 | A-KECCAK, C4 (the verifier checks `Msg(tx)`) |
| AP8 | A-EVM (clients implement `STATICCALL` per spec) |

## 12. Arguments (PAPER, Phase 3; not yet independently reviewed)

These are written arguments, not machine-checked proofs. Each states exactly what it assumes. Bounded model checking of the same statements is reported in `tla/README.md` §10–§11.

### 12.1 AP1: sufficiency

**Setting.**

- A store has a recorded replica set `R`. Each `r ∈ R` holds contents `σ_r = (next_r, bound_r)`.
- `Recover(σ) = (max_r next_r, ∪_r bound_r)` (`protocol-spec.md` §7.3).
- A leaf `n` enters `ack` only when a write whose snapshot has `next > n` has completed on **every** `r ∈ R` (§7.2).
- Transitions are serialised. Each takes its snapshot from in-memory state that is at least the replicas' maximum read under the lock or at open, and only increases while the process is up.

**Claim.** If some `w ∈ R` is never rolled back (A-MONO) and its completed writes survive (A-FSYNC), then `ack ⊆ Consumed(Recover(σ))` at every time.

**Argument.**

1. Take `n ∈ ack`. Some completed write `W` put a snapshot with `next > n` on `w` before `n` entered `ack`.
2. Afterwards, `next_w` changes only through later writes to `w`, or through a restore of `w`. A-MONO excludes the restore.
3. Every later write to `w` carries a snapshot taken from in-memory state. That state is at least the value written by `W`:
   - while the process is up, in-memory `next` never decreases;
   - after a crash, open sets it to `max_r next_r ≥ next_w`.

   So `next_w` never decreases after `W`. (The precondition fails when writes are not serialised: `KSS_RACE`.)
4. Hence `max_r next_r ≥ next_w > n`. The same reasoning applies to `bound`. `bound_w[n]` is never cleared, because no transition unbinds and a snapshot carries every binding of the state it was taken from. That uses one further fact: no leaf is ever bound to two digests (`P1Bound` / `AP2Bind`).
   - If two digests existed, open would report Equivocation.
   - The Rust store then refuses every operation and writes nothing.
   - `KeyStore.tla`'s `Repair` would instead write a merged state that picks one digest. That could overwrite the witness's binding, so the model relies on `P1Bound` (checked in the same configurations) to exclude the case. With Rust bind semantics `P1Bound` fails, and `KSS_AMONO_Adopt` reaches exactly this case: a crash, a primary restore and a leaf taken up by another request give Equivocation, and the model's `Repair` erases an acknowledged binding. The Rust store would halt with both bindings intact. `KeyStoreMerge.tla` models that refusal (`tla/README.md` §14).

   So the union contains every acknowledged binding. ∎

**What the argument uses:** acknowledgement after **every** replica has the write (without it, `KSS_Bug_AckEarly`), serialisation (without it, `KSS_RACE`), and `Recover` taking the maximum and the union.

It does not use the replicas' contents agreeing, or `RollbackDetected`.

### 12.2 AP1: impossibility when every replica can be rolled back

**Claim.** Suppose the adversary can set every `σ_r` back to the value it held at an earlier time τ₁. This may happen in one event or several, and A-MONO fails. Then any store that acknowledges at least one leaf, and recovers only from replica contents, violates AP1.

**Argument.**

1. Let τ₁ be any time before the first reservation of some leaf `n` that the store later acknowledges at τ₂ > τ₁. At τ₁, `n ∉ Consumed(Recover(σ(τ₁)))`, because a store whose initial state already counts every leaf as consumed can sign nothing.
2. After τ₂ the adversary restores every replica to `σ(τ₁)`.
3. Any recovery function of replica contents alone returns `Recover(σ(τ₁))`, which does not contain `n`, while `n ∈ ack`. ∎

The restored vector is a state the store legitimately held at τ₁, so no check of the contents can tell the two apart. The only escapes add information from outside the replicas:

- a component that cannot be rolled back (A-MONO; a hardware monotonic counter);
- an external monotone record consulted at recovery that covers every acknowledged leaf. Chain sync covers only leaves consumed on chain.

[MC] instances: `KSS_ALL` (one event), `KSS_PARTIAL` (successive partial restores), `KSS_SINGLE` (one replica).

### 12.3 AP2: one value per leaf suffices, under A-PRF

**Setting.**

- An LM-OTS signature on leaf `q` of tree `I` is `σ = Sig(x_q, I, q, D, C)`, where `x_q` is the leaf's secret derived from SEED (RFC 8554 Appendix A) and `D` is the message digest.
- The store guarantees `AP2`: every generated value for `(I, q)` is the same string σ_q, or none exists.
- Under option (a), `C_q = H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF) ‖ SEED)`.

**Claim.** Under A-PRF, an adversary's advantage in forging against the key is at most:

- its advantage against LMS in which every leaf secret `x_q[i]` and every randomiser `C_q` is independent and uniform (the setting of RFC 8554's security argument), with at most one signature per leaf,
- plus its advantage in distinguishing the whole SEED-keyed function `H(I ‖ u32(·) ‖ u16(·) ‖ u8(·) ‖ SEED)` from a random function on the inputs used.

This bound inherits whatever RFC 8554's own argument loses: the multi-leaf and multi-tree loss, the Merkle tree, and A-HASH. The outer digest `D` (Keccak, EIP-712) must be collision resistant on its own (A-KECCAK). `C` does not protect that layer.

**Argument.**

- **(i)** By `AP2`, every copy of a signature for `q` the adversary holds is σ_q: released, retransmitted, regenerated after a crash, or exposed in a log or dump. Copies of one string give no more information than one copy. The adversary's view of leaf `q` is therefore that of an adversary that saw one signature on `D_q`.
- **(ii)** `C_q` depends only on `(I, q, SEED)`, not on `D_q`. It is revealed only inside σ_q, which is generated after `D_q` is bound (`AP2Gen`). In the single-signature game, `D_q` is fixed before `C_q` is revealed, as when `C` is drawn at random.
- **(iii)** One hybrid replaces **every** SEED-keyed output at once, every `x_q[i]` and every `C_q`, by independent uniform values. Replacing only the `C_q` would not work, because the reduction must still compute the chain values and the public key, and those need the same key.

  The inputs are distinct:
  - `x_q[i]` uses `I ‖ u32(q) ‖ u16(i) ‖ u8(0xFF)` with `i < p ≤ 265`.
  - `C_q` uses `I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF)`. `0xFFFD` is not a valid `i` and differs from every `D_*` constant (RFC 8554 §9.1).

  So a distinguisher between the two worlds is a distinguisher for the keyed function on distinct inputs, which is A-PRF. A-PRF is the same assumption on which RFC 8554 Appendix A's derivation of `x` already rests, extended to one more input format. That format is not one of the formats §9.1 lists, although it is distinct from all of them.

  In the uniform world, with (i) and (ii), the game is LMS with random secrets, random `C` and one signature per leaf.

  **Model of `H`.** RFC 8554 §9 proves LMS secure in the random-oracle model ([Katz16]; [Fluhrer17] treats the compression function as a random oracle). If `H` is modelled that way, A-PRF holds for the 55-byte, one-block input unless SEED is guessed. If `H` is assumed to be only a PRF, the random-oracle proof does not apply as it stands. The argument then gives the reduction above to LMS with random secrets, and nothing more. ∎

**Why (ii) matters.** RFC 8554 §9 asks of the hash only second-preimage resistance. If `C` were known before the message was chosen, an attacker could choose both messages offline, and a collision (about 2^128 work) would suffice. Hiding `C` until after `D` is fixed forces a search after the message is fixed. `AP2Gen` gives that order: the binding is acknowledged before `C` is ever revealed.

**Not covered:**

- **Faults (A-NOFAULT).** A fault during generation can produce a value other than σ_q, which breaks the hypothesis of (i).
  - The Rust `sign()` verifies before release. It stops invalid values from leaving the process, but they were still generated.
  - It cannot see a faulty value that is still valid (§3, "Fault resistance").
  - Candidate mitigations for Phase 4:
    - record `H(σ_q)` or `H(C_q)` with the binding at first generation, and compare before any regenerated value is released;
    - recompute `C_q` independently and compare it with the signature's `C`;
    - sign and verify against the digest read from the store's state, not from the caller;
    - make binding an already bound leaf an error.
- **Values outside `Val = (d, c, ctx)`.** Faults and breaks of A-DET produce bytes that the model's notion of a value does not capture. Type fields belong in `ctx`. Leaf secrets `x_q[i]` do not depend on the LM-OTS type, and chain inputs do not depend on `w`. A second value on one leaf under another `w` would therefore expose chain positions from the same secrets. Today that is prevented only because verification uses the recorded public key.
- **SEED exposure** reveals every `C_q` and every `x_q`. That is no new loss.
- **Standards conformance.** This argument justifies the derivation cryptographically under A-PRF. It does not make it conform to SP 800-208 §6.1 or §8.1 (see the owner decision at the top of this document).
