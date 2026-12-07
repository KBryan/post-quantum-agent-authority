------------------------------- MODULE KeyStoreG1 -------------------------------
(***************************************************************************)
(* Phase 8 stage 2, Step 3: the G1 design (docs/phase8-g1-g4-design.md). *)
(* KeyStoreMerge.tla with an open that repairs Equivocation by burning.   *)
(* KeyStoreMerge.tla is unchanged; this module extends it and replaces    *)
(* only the open.                                                          *)
(*                                                                         *)
(* G1 (docs/phase5-review-findings.md): when the replicas bind one leaf   *)
(* to two digests, the Rust open fails with Equivocation and the store    *)
(* refuses every operation for good.  For a recovery key that is the loss *)
(* of recovery, because the recovery tree cannot be replaced on chain.    *)
(*                                                                         *)
(* Design (BurnOnEquivocation = TRUE):                                    *)
(*  1. A leaf with two digests is burnt: the open writes the Burn mark to *)
(*     every replica (write-back, before the store is Ready) and the leaf *)
(*     is never bound, reserved or signed again.  Every other leaf is     *)
(*     merged as before.                                                   *)
(*  2. The mark is sticky: in every later merge a Burn on any replica      *)
(*     wins over a digest on another.  Without this a restored backup     *)
(*     could bring one of the two digests back.                           *)
(*  The store is not halted.                                               *)
(*                                                                         *)
(* AP1Bind says every acknowledged binding survives.  A burnt leaf keeps   *)
(* no binding, by design: its operation signs again with a new leaf.      *)
(* AP1BindB therefore accepts a burnt leaf in place of the binding.  The  *)
(* safety properties that matter for one-time use, P1 (one released      *)
(* digest per leaf) and AP2 (one generated value per leaf), are unchanged.*)
(*                                                                         *)
(* Controls (each FALSE in a correct configuration):                       *)
(*  BugFreeConflict    the conflicting leaf is cleared (NoOp) instead of  *)
(*                     burnt, so it is Reserved again and can be adopted  *)
(*  BugBurnNotSticky   rule 2 left out: a digest on one replica wins over *)
(*                     the Burn mark on another (KeyStoreMerge's merge)   *)
(* KeyStoreMerge's BugRepairEquivocation (pick one digest) is the third.  *)
(***************************************************************************)
EXTENDS KeyStoreMerge

CONSTANTS
    BurnOnEquivocation,  \* TRUE: the G1 design
    BugFreeConflict,     \* TRUE: clear the conflicting leaf instead of burning it
    BugBurnNotSticky     \* TRUE: a digest on another replica wins over Burn

ASSUME BurnOnEquivocation \in BOOLEAN /\ BugFreeConflict \in BOOLEAN /\ BugBurnNotSticky \in BOOLEAN

Equiv(n)   == Cardinality(MDigs(n)) > 1
BurnRec(n) == \E r \in Replicas : disk[r].bound[n] = Burn

MergedG1 ==
    [Merged EXCEPT !.bound =
        [n \in Leaves |->
            IF Equiv(n) THEN (IF BugFreeConflict THEN NoOp ELSE Burn)
            ELSE IF BurnRec(n) /\ ~BugBurnNotSticky THEN Burn
            ELSE Merged.bound[n]]]

OpenG1 ==
    /\ ~up /\ wb = {}
    /\ ~Conflict \/ BurnOnEquivocation \/ BugRepairEquivocation
    /\ mem' = IF BurnOnEquivocation THEN MergedG1 ELSE Merged
    /\ halted' = IF BurnOnEquivocation THEN halted ELSE (halted \/ Conflict)
    /\ rollbackDetected' = (rollbackDetected \/ Cardinality({disk[r].next : r \in Replicas}) > 1)
    /\ wb' = IF WriteBackOnOpen THEN {r \in Replicas : disk[r] # mem'} ELSE {}
    /\ up' = TRUE
    /\ UNCHANGED <<req, lock, env, counts, lost, skipped, jumped, everBound, everRestored, withdrawn>>

\* KeyStoreMerge.tla's BaseM with OpenG1 for OpenM.
BaseG1 ==
    \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWrite(o)
                      \/ WriteFails(o) \/ BindNoCheck(o) \/ Adopt(o)
    \/ \E o \in Ops, r \in Replicas : WriteReplica(o, r)
    \/ Crash \/ OpenG1
    \/ \E r \in Replicas : Repair(r) \/ Backup(r) \/ Outage(r) \/ Heal(r)
    \/ \E S \in AllowedRestoreSets, b \in backups : Restore(S, b)
    \/ \E n \in Leaves : Include(n)
    \/ ChainSync

NextG1 ==
    \/ BaseG1 /\ AckStep /\ UNCHANGED <<gen, ctxRun, upgrades, regen>>
    \/ \E o \in Ops : Generate(o) \/ Release(o) \/ GenEarly(o)
    \/ Upgrade

SpecG1 == InitSig /\ [][NextG1]_allvars

(* ======================= Properties ======================================= *)

\* AP1Bind, with a burnt leaf accepted in place of the acknowledged binding.
AP1BindB == \A x \in ackBound : x[2] \in RecDigs(x[1]) \/ Burn \in RecDigs(x[1])

\* Canary (expected to be violated): the store burnt a leaf that held an
\* acknowledged binding (only the equivocation repair does that), and then
\* released a signature at a higher leaf: it works again after Equivocation.
Can_SignedAboveBurnt ==
    ~\E x \in ackBound, y \in released :
        /\ up /\ mem.bound[x[1]] = Burn
        /\ y[1] > x[1]

\* Canary (expected to be violated): the open repaired an Equivocation.
Can_RepairedEquivocation == ~(up /\ wb = {} /\ \E x \in ackBound : mem.bound[x[1]] = Burn)
=============================================================================
