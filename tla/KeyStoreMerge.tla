----------------------------- MODULE KeyStoreMerge -----------------------------
(***************************************************************************)
(* KeyStoreSig.tla with the Phase 4 merge rule of the Rust store           *)
(* (rust/src/keystore.rs `merge`; protocol-spec.md §7.3).  Phase 8 plan    *)
(* §6 item 2.  KeyStore.tla and KeyStoreSig.tla are unchanged; this module *)
(* extends them and replaces only Open.                                    *)
(*                                                                         *)
(* KeyStore.tla's Open differs from the Rust merge in two ways:            *)
(*  1. Equivocation.  Open picks one digest with CHOOSE, halts, and its    *)
(*     Repair writes that digest to every replica, which can erase an      *)
(*     acknowledged binding (KSS_AMONO_Adopt, tla/README.md §10).  The     *)
(*     Rust merge returns Err(Equivocation) before any repair and writes   *)
(*     nothing: the open fails and the store refuses every operation.      *)
(*     Here OpenM is not enabled while the replicas hold two digests for   *)
(*     one leaf, so the process stays down and nothing is written.  The    *)
(*     store is not marked halted for good: Rust keeps no such mark, and a *)
(*     later permitted restore (never of the witness under A-MONO) that    *)
(*     removes the conflict lets an open succeed again.  Operator          *)
(*     resolution of Equivocation (editing a state file) is not modelled.  *)
(*  2. Ambiguous reservations.  KeyStore.tla keeps a leaf reservable when  *)
(*     one replica has it Reserved and another Free.  The Rust merge keeps *)
(*     a leaf Reserved only if every replica has it Reserved; a leaf that  *)
(*     is unbound everywhere, below the merged next, and Free or Burnt on  *)
(*     some replica is burnt, never reassigned.                            *)
(*                                                                         *)
(* Burnt leaves.  KeyStore.tla's State has no reserved set: a leaf is      *)
(* Reserved when it is below next, at or above floor, and unbound.  A leaf *)
(* the merge burns is marked with the model value Burn in `bound`, so it   *)
(* is not NoOp and cannot be bound (CanBind, Adopt) or reserved (Reserve   *)
(* takes only next).  Writes copy the mark with the rest of the state, as  *)
(* the Rust store writes its reserved set.  A replica that holds the mark  *)
(* has the leaf Burnt, which is what Rust records by leaving it out of the *)
(* reserved set.  Leaves below floor are burnt by chain sync as before.    *)
(*                                                                         *)
(* Controls (each FALSE in a correct configuration):                       *)
(*  BugRepairEquivocation  KeyStore.tla's Open on Equivocation: pick one   *)
(*                         digest, halt, and repair every replica with it  *)
(*  BugNoBurn              the merge rule before Phase 4: an ambiguous     *)
(*                         reservation stays reservable                    *)
(*                                                                         *)
(* Same abstraction as KeyStoreSig.tla: the merge runs at open (Rust also  *)
(* re-reads the replicas in each transaction), and every replica is read   *)
(* (lost state files: KeyStoreRepair.tla, whose OpenRepair still uses the  *)
(* earlier rule).                                                          *)
(***************************************************************************)
EXTENDS KeyStoreSig

CONSTANTS
    Burn,                   \* model value: leaf burnt by the merge
    BugRepairEquivocation,  \* TRUE: KeyStore.tla's Open + Repair on Equivocation
    BugNoBurn               \* TRUE: the merge rule before Phase 4

ASSUME Burn \notin Ops \cup {NoOp}
ASSUME BugRepairEquivocation \in BOOLEAN /\ BugNoBurn \in BOOLEAN

StateM == [next : 0 .. N, floor : 0 .. N, bound : [Leaves -> Ops \cup {NoOp, Burn}]]

TypeOKM ==
    /\ disk \in [Replicas -> StateM]
    /\ backups \subseteq StateM
    /\ up \in BOOLEAN /\ halted \in BOOLEAN
    /\ mem \in StateM
    /\ wb \subseteq Replicas /\ unreach \subseteq Replicas
    /\ \A o \in Ops : req[o].pc \in PCs \cup {"gen"} /\ req[o].leaf \in Leaves
                     /\ req[o].snap \in StateM /\ req[o].todo \subseteq Replicas
    /\ lock \in Ops \cup {NoOp}
    /\ released \subseteq (Leaves \X Ops)
    /\ onchain \subseteq Leaves
    /\ gen \subseteq [q : Leaves, d : Ops, c : Leaves \cup CPool, x : Contexts]
    /\ ctxRun \in Contexts /\ upgrades \in 0 .. MaxUpgrades
    /\ ack \subseteq Leaves /\ ackBound \subseteq (Leaves \X Ops)
    /\ regen \in BOOLEAN

(* ---------------------------------------------------------------------- *)
(* The merge (Rust `merge`), over every replica.                           *)
(* ---------------------------------------------------------------------- *)
MDigs(n)     == {disk[r].bound[n] : r \in Replicas} \ {NoOp, Burn}
Conflict     == \E n \in Leaves : Cardinality(MDigs(n)) > 1
MNext        == Max({disk[r].next : r \in Replicas})
MFloor       == Max({disk[r].floor : r \in Replicas})
\* Leaf n is Reserved on replica r.
ResOn(r, n)  == n < disk[r].next /\ n >= disk[r].floor /\ disk[r].bound[n] = NoOp
\* Unbound everywhere, below the merged next and floor-free, and not Reserved on
\* every replica: Free or Burnt somewhere.  The Rust merge burns it.
Ambiguous(n) == /\ MDigs(n) = {}
                /\ n < MNext /\ n >= MFloor
                /\ \E r \in Replicas : ~ResOn(r, n)
Merged ==
    [next  |-> MNext,
     floor |-> MFloor,
     bound |-> [n \in Leaves |->
                  IF MDigs(n) # {} THEN CHOOSE d \in MDigs(n) : TRUE
                  ELSE IF Ambiguous(n) /\ ~BugNoBurn THEN Burn
                  ELSE NoOp]]

(* §7.3 open.  With two digests for one leaf the Rust open fails with      *)
(* Equivocation and writes nothing: OpenM is not enabled and the process   *)
(* stays down.  BugRepairEquivocation restores KeyStore.tla's behaviour.   *)
OpenM ==
    /\ ~up /\ wb = {}
    /\ ~Conflict \/ BugRepairEquivocation
    /\ mem' = Merged
    /\ halted' = (halted \/ Conflict)
    /\ rollbackDetected' = (rollbackDetected \/ Cardinality({disk[r].next : r \in Replicas}) > 1)
    /\ wb' = IF WriteBackOnOpen THEN {r \in Replicas : disk[r] # Merged} ELSE {}
    /\ up' = TRUE
    /\ UNCHANGED <<req, lock, env, counts, lost, skipped, jumped, everBound, everRestored, withdrawn>>

\* KeyStoreSig.tla's Base with OpenM for Open.
BaseM ==
    \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWrite(o)
                      \/ WriteFails(o) \/ BindNoCheck(o) \/ Adopt(o)
    \/ \E o \in Ops, r \in Replicas : WriteReplica(o, r)
    \/ Crash \/ OpenM
    \/ \E r \in Replicas : Repair(r) \/ Backup(r) \/ Outage(r) \/ Heal(r)
    \/ \E S \in AllowedRestoreSets, b \in backups : Restore(S, b)
    \/ \E n \in Leaves : Include(n)
    \/ ChainSync

NextM ==
    \/ BaseM /\ AckStep /\ UNCHANGED <<gen, ctxRun, upgrades, regen>>
    \/ \E o \in Ops : Generate(o) \/ Release(o) \/ GenEarly(o)
    \/ Upgrade

SpecM == InitSig /\ [][NextM]_allvars

(* ======================= Properties ======================================= *)

\* KeyStoreSig.tla's AP1, AP1Bind, AP2, AP2Gen, P1, CrashWaste and MonoNext
\* apply unchanged.  A leaf burnt by the merge is not in CrashWaste's Burnt (its
\* bound is Burn, not NoOp): the merge burns leaves because of a rollback, not a
\* crash, and CrashWaste does not bound them.

\* A leaf the merge burnt stays burnt while the process is up.
BurnFinal ==
    [][(up /\ up') => \A n \in Leaves : mem.bound[n] = Burn => mem'.bound[n] = Burn]_allvars

\* The replicas hold two digests for one leaf while the store is down: every
\* open would fail with Equivocation.  As an invariant it says Equivocation is
\* unreachable at the configuration's bounds.
NoEquivocation == ~(~up /\ wb = {} /\ Conflict)

\* Canary (expected to be violated): the merge burns a leaf.
Can_Burnt == \A n \in Leaves : mem.bound[n] # Burn
=============================================================================
