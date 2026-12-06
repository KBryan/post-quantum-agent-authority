--------------------------- MODULE KeyStoreReconfig ---------------------------
(***************************************************************************)
(* KeyStoreRepair.tla with a replica set that changes (Phase 8 plan §6.1,  *)
(* item 1).  KeyStore.tla, KeyStoreSig.tla and KeyStoreRepair.tla are       *)
(* unchanged; this module extends them and replaces the actions that read  *)
(* or write "every replica".                                               *)
(*                                                                         *)
(* Replicas is now the set of DIRECTORIES that may ever hold the key's     *)
(* state.  Which of them are configured is a variable:                     *)
(*  - cfgP, cfgW: the primary and the witnesses key.json names.  Reconfig  *)
(*    (an operator edit, while the process is down) picks any primary that *)
(*    holds the seed (`seeded`) and any non-empty witness set;              *)
(*  - CopyStore(s, d): copies directory s (seed, key.json, state file) to  *)
(*    d, which can then be configured as the primary;                      *)
(*  - every state file records, like the Rust format v3, the replica set   *)
(*    it was written to (rep), every replica ever recorded as the primary  *)
(*    (prim), and whether it is a retirement tombstone (tomb): dmeta[d];   *)
(*  - Wipe(d): d loses its state file (also a tombstone: deleting it);     *)
(*  - OpenC: the Rust open (transact_inner) with the repair option always  *)
(*    offered and any retire set Ret (the worst case).  It merges the      *)
(*    configured replicas present and the retired ones that hold state,    *)
(*    and is enabled only if:                                              *)
(*      no configured replica is a tombstone (ReplicaRetired);             *)
(*      Ret is recorded, and nothing recorded is neither configured nor    *)
(*      retired (ReplicaDropped);                                          *)
(*      if a recorded configured replica is missing, or Ret # {}, a        *)
(*      recorded witness that was never recorded as the primary is         *)
(*      present (R2, review F1, third review);                             *)
(*    the merge is written to every configured replica, still recording   *)
(*    Ret; then each retired directory becomes a tombstone (R3a); then the *)
(*    configured replicas are rewritten with the smaller replica set       *)
(*    (fourth review: tombstones only after the merge is durable);         *)
(*  - A-MONO (widened): a directory ever configured as a witness is never  *)
(*    restored from a backup, and never overwritten by CopyStore.          *)
(*                                                                         *)
(* Negative controls, each dropping one rule (NarrowAMONO instead weakens  *)
(* the assumption: a retired witness may be restored, second review A1):   *)
(*  BugRepairFromPrimary     a lost replica is repaired with no surviving  *)
(*                           witness (before R2)                           *)
(*  BugRetireNoGuard         a retire needs no surviving witness (F1)      *)
(*  BugNoTombstone           a retired directory is not tombstoned (F2)    *)
(*  BugFormerPrimaryCounts   a former primary counts as a surviving        *)
(*                           witness (third review)                        *)
(*                                                                         *)
(* Not modelled: state files of format v1/v2 (no recorded set or roles);   *)
(* retiring a directory that cannot be reached (it is always reachable     *)
(* here: outages are 0 in every configuration); a whole-host clone (two    *)
(* processes); torn files.  Like KeyStoreRepair.tla, opens check the       *)
(* replicas once, while the process is down: Wipe, Reconfig and CopyStore  *)
(* happen only then (a running Rust store re-reads every replica in each   *)
(* transaction).  Restore may happen at any time, as in KeyStore.tla.      *)
(***************************************************************************)
EXTENDS KeyStoreRepair

CONSTANTS
    InitP,                  \* the primary directory at key generation
    InitW,                  \* the witness directories at key generation
    MaxReconfigs,           \* bound on Reconfig steps
    MaxCopies,              \* bound on CopyStore steps
    BugRetireNoGuard, BugNoTombstone, BugFormerPrimaryCounts,
    NarrowAMONO             \* TRUE: A-MONO before it was widened: only a directory
                            \* configured as a witness NOW is never restored

ASSUME InitP \in Replicas /\ InitW \subseteq Replicas /\ InitW # {} /\ InitP \notin InitW
ASSUME \A b \in {BugRetireNoGuard, BugNoTombstone, BugFormerPrimaryCounts, NarrowAMONO} :
         b \in BOOLEAN

Dirs == Replicas
Meta == [rep : SUBSET Dirs, prim : SUBSET Dirs, tomb : BOOLEAN]
NoMeta == [rep |-> {}, prim |-> {}, tomb |-> FALSE]

VARIABLES
    cfgP, cfgW,   \* configured primary and witnesses (key.json)
    dmeta,        \* [Dirs -> Meta]: what each state file records (meaningless if missing)
    mmeta,        \* [rep, prim]: what this process lifetime writes
    cbackups,     \* offline backups of state files: <<State, Meta>>
    seeded,       \* directories holding the seed (may be the primary)
    everW,        \* ghost: directories ever configured as a witness (A-MONO scope)
    nreconf, ncopies

cvars == <<cfgP, cfgW, dmeta, mmeta, cbackups, seeded, everW, nreconf, ncopies>>
xvars == <<rallvars, cvars>>

Cfg == {cfgP} \cup cfgW

TypeOKC ==
    /\ TypeOKR
    /\ cfgP \in Dirs /\ cfgW \subseteq Dirs /\ cfgP \notin cfgW
    /\ dmeta \in [Dirs -> Meta]
    /\ mmeta \in [rep : SUBSET Dirs, prim : SUBSET Dirs]
    /\ cbackups \subseteq (State \X Meta)
    /\ seeded \subseteq Dirs /\ everW \subseteq Dirs

InitC ==
    /\ InitSig
    /\ missing = Dirs \ ({InitP} \cup InitW) /\ wipes = 0
    /\ cfgP = InitP /\ cfgW = InitW
    /\ dmeta = [d \in Dirs |-> IF d \in {InitP} \cup InitW
                               THEN [rep |-> {InitP} \cup InitW, prim |-> {InitP}, tomb |-> FALSE]
                               ELSE NoMeta]
    /\ mmeta = [rep |-> {InitP} \cup InitW, prim |-> {InitP}]
    /\ cbackups = {<<Genesis, dmeta[InitP]>>}   \* a backup right after key generation
    /\ seeded = {InitP} /\ everW = InitW
    /\ nreconf = 0 /\ ncopies = 0

AckC == Ack   \* AckStep, generation ghosts unchanged

(* ------------------------ the process -------------------------------- *)

\* KeyStore.tla's StartWrite, writing to the configured replicas only.
StartWriteC(o) ==
    /\ Ready /\ req[o].pc \in {"wrsv", "wbind"} /\ ~req[o].writing
    /\ SerializeWrites => lock = NoOp
    /\ lock' = IF SerializeWrites THEN o ELSE lock
    /\ req' = [req EXCEPT ![o].snap = mem, ![o].todo = Cfg, ![o].writing = TRUE]
    /\ UNCHANGED <<up, halted, mem, wb, env, counts, ghost>>

WrittenMeta == [rep |-> mmeta.rep, prim |-> mmeta.prim, tomb |-> FALSE]

WriteReplicaC(o, r) ==
    /\ WriteReplica(o, r)
    /\ dmeta' = [dmeta EXCEPT ![r] = WrittenMeta]

\* The open.  Ret: the replicas named by --retire-replica.
OpenC ==
    /\ ~up /\ wb = {}
    /\ \E Ret \in SUBSET (Dirs \ Cfg) :
       LET Pres  == Cfg \ missing
           RetEv == {d \in Ret : d \notin missing /\ ~dmeta[d].tomb}
           Ev    == Pres \cup RetEv
           rec   == UNION {dmeta[d].rep : d \in Ev}
           prims == UNION {dmeta[d].prim : d \in Ev}
           lostR == (Cfg \cap missing) \cap rec
           ws    == \E w \in cfgW \cap Pres :
                       w \in rec /\ (w \notin prims \/ BugFormerPrimaryCounts)
           nexts == {disk[d].next : d \in Ev}
           digs(n) == {disk[d].bound[n] : d \in Ev} \ {NoOp}
           merged == [next |-> Max(nexts),
                      floor |-> Max({disk[d].floor : d \in Ev}),
                      bound |-> [n \in Leaves |-> IF digs(n) = {} THEN NoOp
                                                  ELSE CHOOSE x \in digs(n) : TRUE]]
           tombs == IF BugNoTombstone THEN {} ELSE Ret
       IN /\ Ev # {}
          /\ \A d \in Pres : ~dmeta[d].tomb                       \* ReplicaRetired
          /\ Ret \subseteq rec                                    \* InvalidArgument
          /\ rec \subseteq Cfg \cup Ret                           \* ReplicaDropped
          /\ lostR # {} => (ws \/ BugRepairFromPrimary)            \* NoSurvivingWitness (R2)
          /\ Ret # {} => (ws \/ BugRetireNoGuard)                 \* NoSurvivingWitness (F1)
          /\ mem' = merged
          /\ halted' = (halted \/ \E n \in Leaves : Cardinality(digs(n)) > 1)
          /\ rollbackDetected' = (rollbackDetected \/ Cardinality(nexts) > 1 \/ lostR # {})
          \* First the merge to every configured replica, still recording Ret; then the
          \* tombstones (wb \ Cfg); then the smaller replica set (TombC).
          /\ mmeta' = [rep |-> IF tombs = {} THEN Cfg ELSE rec \cup Cfg,
                       prim |-> prims \cup {cfgP}]
          /\ wb' = Cfg \cup tombs
    /\ up' = TRUE
    /\ UNCHANGED <<req, lock, env, counts, lost, skipped, jumped, everBound, everRestored,
                   withdrawn, sigvars, repvars, cfgP, cfgW, dmeta, cbackups, seeded, everW,
                   nreconf, ncopies>>

\* Write the merged state to a configured replica.
RepairC(r) ==
    /\ r \in Cfg /\ Repair(r)
    /\ dmeta' = [dmeta EXCEPT ![r] = WrittenMeta]
    /\ missing' = missing \ {r}

\* Tombstone a retired directory, once every configured replica holds the merge.
\* The last one switches the recorded set to the configured replicas and
\* rewrites them.
TombC(d) ==
    /\ up /\ d \in wb \ Cfg /\ wb \cap Cfg = {} /\ d \notin unreach
    /\ dmeta' = [dmeta EXCEPT ![d] = [NoMeta EXCEPT !.tomb = TRUE]]
    /\ disk' = [disk EXCEPT ![d] = Genesis]
    /\ missing' = missing \ {d}
    /\ IF wb = {d}
       THEN /\ wb' = Cfg
            /\ mmeta' = [mmeta EXCEPT !.rep = Cfg]
       ELSE /\ wb' = wb \ {d}
            /\ UNCHANGED mmeta
    /\ UNCHANGED <<up, halted, mem, req, lock, backups, unreach, released, onchain, counts,
                   ghost, wipes>>

(* ------------------------ the operator and the environment ------------ *)

\* key.json edited while the process is down.
Reconfig ==
    /\ ~up /\ wb = {} /\ nreconf < MaxReconfigs
    /\ \E p \in seeded, W \in (SUBSET Dirs) \ {{}} :
         /\ p \notin W
         /\ cfgP' = p /\ cfgW' = W
         /\ everW' = everW \cup W
    /\ nreconf' = nreconf + 1
    /\ UNCHANGED <<allvars, repvars, dmeta, mmeta, cbackups, seeded, ncopies>>

\* Copy a seeded directory to another (never onto a directory ever configured
\* as a witness: that would restore it, which A-MONO excludes).
CopyStore(s, d) ==
    /\ ~up /\ wb = {} /\ ncopies < MaxCopies
    /\ s \in seeded /\ s \notin missing /\ d # s /\ d \notin everW \cup seeded
    /\ disk' = [disk EXCEPT ![d] = disk[s]]
    /\ dmeta' = [dmeta EXCEPT ![d] = dmeta[s]]
    /\ missing' = missing \ {d}
    /\ seeded' = seeded \cup {d}
    /\ ncopies' = ncopies + 1
    /\ UNCHANGED <<proc, backups, unreach, released, onchain, counts, ghost, sigvars, wipes,
                   cfgP, cfgW, mmeta, cbackups, everW, nreconf>>

WipeC(d) ==
    /\ ~up /\ wb = {} /\ wipes < MaxWipes /\ d \notin missing
    /\ disk' = [disk EXCEPT ![d] = Genesis]
    /\ dmeta' = [dmeta EXCEPT ![d] = NoMeta]
    /\ missing' = missing \cup {d}
    /\ wipes' = wipes + 1
    /\ UNCHANGED <<proc, backups, unreach, released, onchain, counts, ghost, sigvars,
                   cfgP, cfgW, mmeta, cbackups, seeded, everW, nreconf, ncopies>>

BackupC(d) ==
    /\ nbackups < MaxBackups /\ d \notin missing
    /\ cbackups' = cbackups \cup {<<disk[d], dmeta[d]>>}
    /\ nbackups' = nbackups + 1
    /\ UNCHANGED <<proc, env, crashes, restores, outages, ghost, sigvars, repvars,
                   cfgP, cfgW, dmeta, mmeta, seeded, everW, nreconf, ncopies>>

\* Restore under the widened A-MONO: never a directory ever configured as a witness
\* (NarrowAMONO: never one configured as a witness now).
RestoreC(S, b) ==
    /\ restores < MaxRestores
    /\ S # {} /\ S \cap (IF NarrowAMONO THEN cfgW ELSE everW) = {}
    /\ disk' = [d \in Dirs |-> IF d \in S THEN b[1] ELSE disk[d]]
    /\ dmeta' = [d \in Dirs |-> IF d \in S THEN b[2] ELSE dmeta[d]]
    /\ missing' = missing \ S
    /\ restores' = restores + 1
    /\ everRestored' = everRestored \cup S
    /\ UNCHANGED <<proc, backups, unreach, released, onchain, crashes, nbackups, outages,
                   lost, skipped, jumped, everBound, rollbackDetected, withdrawn, sigvars,
                   wipes, cfgP, cfgW, mmeta, cbackups, seeded, everW, nreconf, ncopies>>

NextC ==
    \/ /\ \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWriteC(o)
                              \/ WriteFails(o) \/ BindNoCheck(o) \/ Adopt(o)
          \/ Crash
          \/ \E d \in Dirs : Outage(d) \/ Heal(d)
          \/ \E n \in Leaves : Include(n)
          \/ ChainSync
       /\ AckC /\ UNCHANGED <<repvars, cvars>>
    \/ \E o \in Ops, r \in Dirs :
         WriteReplicaC(o, r) /\ AckC
         /\ UNCHANGED <<repvars, cfgP, cfgW, mmeta, cbackups, seeded, everW, nreconf, ncopies>>
    \/ \E r \in Dirs :
         RepairC(r) /\ AckC
         /\ UNCHANGED <<wipes, cfgP, cfgW, mmeta, cbackups, seeded, everW, nreconf, ncopies>>
    \/ \E d \in Dirs : TombC(d) /\ AckC
         /\ UNCHANGED <<cfgP, cfgW, cbackups, seeded, everW, nreconf, ncopies>>
    \/ \E o \in Ops : (Generate(o) \/ Release(o) \/ GenEarly(o)) /\ UNCHANGED <<repvars, cvars>>
    \/ Upgrade /\ UNCHANGED <<repvars, cvars>>
    \/ OpenC
    \/ Reconfig
    \/ \E s, d \in Dirs : CopyStore(s, d)
    \/ \E d \in Dirs : WipeC(d) \/ BackupC(d)
    \/ \E S \in SUBSET Dirs, b \in cbackups : RestoreC(S, b)

SpecC == InitC /\ [][NextC]_xvars

(* ======================= Properties ======================================= *)

\* AP1 at the point of use: once an open has finished (Ready) and the store
\* signs (not halted), the process holds every acknowledged consumption and
\* binding, whatever the replica set has become.
AP1C     == Ready /\ ~halted => \A n \in ack : n < mem.next
AP1BindC == Ready /\ ~halted => \A x \in ackBound : mem.bound[x[1]] = x[2]

\* Canaries (expected to be violated): the new transitions are reachable.
Can_Retired    == ~\E d \in Dirs : dmeta[d].tomb /\ Ready
Can_Moved      == ~(cfgP # InitP /\ Ready /\ ack # {})
Can_RepairedC  == ~(wipes > 0 /\ Ready /\ Cfg \cap missing = {} /\ ack # {})
=============================================================================
