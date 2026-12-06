---------------------------- MODULE KeyStoreRepair ----------------------------
(***************************************************************************)
(* KeyStoreSig.tla with lost state files and their repair (Phase 8, G2 and *)
(* R2).  KeyStore.tla and KeyStoreSig.tla are unchanged; this module       *)
(* extends them.                                                           *)
(*                                                                         *)
(* KeyStore.tla's open reads every replica and its replicas never lose     *)
(* their state, so it has no counterpart of the Rust                       *)
(* `repair_missing_replicas` option, the transition behind G2/G2b.  Here:  *)
(*  - Witnesses: the replicas the amended A-MONO covers ("every witness is *)
(*    never rolled back; a witness may be lost").  Restores under          *)
(*    RollbackMode "AMONO" exclude every witness (RestoreR);               *)
(*  - Wipe(r): replica r loses its state file (disk[r] is reset and r is   *)
(*    `missing`).  It happens while the process is down: a running Rust    *)
(*    store re-reads every replica in each transaction and refuses as soon *)
(*    as a state file is gone, so a wipe while up is the same as a wipe    *)
(*    followed by a crash, for every step that could still reach a         *)
(*    replica;                                                             *)
(*  - KeyStore.tla's Open needs every state file (missing = {}): without   *)
(*    the option the Rust open fails with ReplicaStateMissing;             *)
(*  - OpenRepair: the open with the option.  It merges the replicas that   *)
(*    are present and rewrites every missing one (and every one that       *)
(*    differs) before any operation, as Open does.  R2: it is enabled only *)
(*    if some witness is present.  BugRepairFromPrimary drops that         *)
(*    condition (the behaviour before R2: the negative control);           *)
(*  - a repaired replica is no longer missing; a crash during the repair   *)
(*    leaves the rest missing, and the operator opens with the option      *)
(*    again (always offered: the worst case).                              *)
(*                                                                         *)
(* Not modelled: a replica set that changes (adding or retiring a          *)
(* replica, copying a store: R3), and the Rust rule that a replica the     *)
(* state files do not record (a witness just added) may be initialised     *)
(* from any present replica.  Every replica here is recorded.              *)
(***************************************************************************)
EXTENDS KeyStoreSig

CONSTANTS
    Witnesses,            \* the replicas A-MONO covers; Witness is one of them
    MaxWipes,             \* bound on Wipe steps
    BugRepairFromPrimary  \* TRUE: OpenRepair needs no present witness (before R2)

ASSUME Witness \in Witnesses /\ Witnesses \subseteq Replicas
ASSUME BugRepairFromPrimary \in BOOLEAN

VARIABLES
    missing,  \* replicas without a state file
    wipes     \* Wipe steps taken

repvars == <<missing, wipes>>
rallvars == <<allvars, repvars>>

TypeOKR == TypeOKSig /\ missing \subseteq Replicas /\ wipes \in 0 .. MaxWipes

InitR == InitSig /\ missing = {} /\ wipes = 0

Present == Replicas \ missing

\* R2: a repairing open needs a witness that still has its state file.
RepairAllowed == Present \cap Witnesses # {} \/ BugRepairFromPrimary

Wipe(r) ==
    /\ ~up /\ wb = {} /\ wipes < MaxWipes
    /\ r \in Present /\ Present \ {r} # {}
    /\ disk' = [disk EXCEPT ![r] = Genesis]
    /\ missing' = missing \cup {r}
    /\ wipes' = wipes + 1
    /\ UNCHANGED <<proc, backups, unreach, released, onchain, counts, ghost, sigvars>>

\* KeyStore.tla's Open, merging only the present replicas.
OpenRepair ==
    /\ ~up /\ wb = {} /\ missing # {} /\ RepairAllowed
    /\ LET nexts == {disk[r].next : r \in Present}
           digs(n) == {disk[r].bound[n] : r \in Present} \ {NoOp}
           merged == [next |-> Max(nexts),
                      floor |-> Max({disk[r].floor : r \in Present}),
                      bound |-> [n \in Leaves |-> IF digs(n) = {} THEN NoOp
                                                  ELSE CHOOSE d \in digs(n) : TRUE]]
       IN /\ mem' = merged
          /\ halted' = (halted \/ \E n \in Leaves : Cardinality(digs(n)) > 1)
          /\ rollbackDetected' = TRUE
          /\ wb' = missing \cup {r \in Present : disk[r] # merged}
    /\ up' = TRUE
    /\ UNCHANGED <<req, lock, env, counts, lost, skipped, jumped, everBound, everRestored,
                   withdrawn, sigvars, repvars>>

\* A restore brings a state file back; under "AMONO" it never touches a witness.
AllowedRestoreSetsR ==
    IF RollbackMode = "AMONO" THEN (SUBSET (Replicas \ Witnesses)) \ {{}}
    ELSE AllowedRestoreSets

Ack == AckStep /\ UNCHANGED <<gen, ctxRun, upgrades, regen>>

NextR ==
    \/ /\ \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWrite(o)
                              \/ WriteFails(o) \/ BindNoCheck(o) \/ Adopt(o)
          \/ \E o \in Ops, r \in Replicas : WriteReplica(o, r)
          \/ Crash
          \/ missing = {} /\ Open
          \/ \E r \in Replicas : Outage(r) \/ Heal(r)
          \/ \E r \in Present : Backup(r)
          \/ \E n \in Leaves : Include(n)
          \/ ChainSync
       /\ Ack /\ UNCHANGED repvars
    \/ \E r \in Replicas : Repair(r) /\ Ack /\ missing' = missing \ {r} /\ UNCHANGED wipes
    \/ \E S \in AllowedRestoreSetsR, b \in backups :
         Restore(S, b) /\ Ack /\ missing' = missing \ S /\ UNCHANGED wipes
    \/ \E o \in Ops : (Generate(o) \/ Release(o) \/ GenEarly(o)) /\ UNCHANGED repvars
    \/ Upgrade /\ UNCHANGED repvars
    \/ \E r \in Replicas : Wipe(r)
    \/ OpenRepair

SpecR == InitR /\ [][NextR]_rallvars

(* ======================= Properties ======================================= *)

\* AP1 and AP1Bind (KeyStoreSig.tla) over what a permitted open would read: every
\* replica, or the present ones when a repairing open is allowed.  When no open
\* is allowed the store refuses, and nothing is claimed.
CanOpen   == missing = {} \/ RepairAllowed
RecNextR  == Max({disk[r].next : r \in Present})
RecDigsR(n) == {disk[r].bound[n] : r \in Present} \ {NoOp}
AP1R      == CanOpen /\ Present # {} => \A n \in ack : n < RecNextR
AP1BindR  == CanOpen /\ Present # {} => \A x \in ackBound : x[2] \in RecDigsR(x[1])

\* Canary (expected to be violated): a lost state file is repaired, so the
\* repairing open is reachable under R2 and the positive results are not vacuous.
Can_Repaired == wipes = 0 \/ missing # {}

\* MonoNext with lost replicas excluded (a wipe is a loss, not a rollback).
MonoNextR ==
    [][ /\ \A r \in Replicas \ (everRestored' \cup missing \cup missing') :
              disk'[r].next >= disk[r].next
        /\ (up /\ up') => mem'.next >= mem.next ]_rallvars
=============================================================================
