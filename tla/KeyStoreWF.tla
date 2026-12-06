------------------------------- MODULE KeyStoreWF -------------------------------
(***************************************************************************)
(* Witness-first persistence, evaluated as a variant (Phase 8 plan §6     *)
(* item 3).  KeyStoreMerge.tla with one change: when WitnessFirst holds,   *)
(* every durable write reaches the witness before the primary.  This      *)
(* covers both the operations' writes (WriteReplica) and the repair after *)
(* an open (Repair).  Nothing else changes.  KeyStoreMerge.tla and its    *)
(* results are unchanged; with WitnessFirst = FALSE this module is        *)
(* KeyStoreMerge.tla.                                                      *)
(*                                                                         *)
(* The claim under evaluation (docs/threat-model.md §5, rust/README.md     *)
(* "Equivocation"): writing the witnesses before the primary closes the    *)
(* agreeing-backup residual of the Phase 4 merge rule when a witness is   *)
(* the monotone replica.  Nothing here assumes the claim; NoEquivocation   *)
(* is checked, and so is every safety property of KeyStoreMerge.tla.       *)
(*                                                                         *)
(* Not implemented in Rust: the Rust store writes the replicas in a fixed *)
(* order that starts with the primary.  This module is design evidence    *)
(* only.                                                                   *)
(***************************************************************************)
EXTENDS KeyStoreMerge

CONSTANT WitnessFirst   \* TRUE: the primary is written only after the witness

ASSUME WitnessFirst \in BOOLEAN

\* The primary may be written only once the witness has the same write.
WriteReplicaW(o, r) ==
    /\ (WitnessFirst /\ r = Primary) => Witness \notin req[o].todo
    /\ WriteReplica(o, r)

RepairW(r) ==
    /\ (WitnessFirst /\ r = Primary) => Witness \notin wb
    /\ Repair(r)

\* KeyStoreMerge.tla's BaseM with the ordered writes.
BaseW ==
    \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWrite(o)
                      \/ WriteFails(o) \/ BindNoCheck(o) \/ Adopt(o)
    \/ \E o \in Ops, r \in Replicas : WriteReplicaW(o, r)
    \/ Crash \/ OpenM
    \/ \E r \in Replicas : RepairW(r) \/ Backup(r) \/ Outage(r) \/ Heal(r)
    \/ \E S \in AllowedRestoreSets, b \in backups : Restore(S, b)
    \/ \E n \in Leaves : Include(n)
    \/ ChainSync

NextW ==
    \/ BaseW /\ AckStep /\ UNCHANGED <<gen, ctxRun, upgrades, regen>>
    \/ \E o \in Ops : Generate(o) \/ Release(o) \/ GenEarly(o)
    \/ Upgrade

SpecW == InitSig /\ [][NextW]_allvars

\* Canary (expected to be violated): both operations' signatures are released,
\* so the ordering does not stop the store from signing.
Can_BothReleased == ~\A o \in Ops : \E n \in Leaves : <<n, o>> \in released
=============================================================================
