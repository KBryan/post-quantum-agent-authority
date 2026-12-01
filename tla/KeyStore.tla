------------------------------- MODULE KeyStore -------------------------------
(***************************************************************************)
(* Signer-side LMS key store, docs/protocol-spec.md §7.                     *)
(*                                                                         *)
(* One LMS key with leaves 0..N-1.  A client asks the store to sign a set  *)
(* of operations Ops concurrently.  The EIP-712 digest of an operation     *)
(* commits to its nonce, which equals the leaf (§6.1 step 4), so the digest*)
(* signed on leaf n for operation o is modelled as the pair <<n, o>>.  Two *)
(* released signatures <<n, o1>>, <<n, o2>> with o1 # o2 are two different*)
(* digests on one leaf: the OTS break that property P1 rules out.          *)
(*                                                                         *)
(* Modelled:                                                               *)
(*  - leaf state machine Free -> Reserved -> Bound(D) (§7.1);              *)
(*  - persistent state per replica (primary + witness), volatile in-memory *)
(*    state, durable writes that go to every replica (§7.2), each replica  *)
(*    write atomic (tmp + fsync + rename + dir fsync), replicas written in *)
(*    any order;                                                           *)
(*  - concurrent requests (one per op) interleaving at every step;         *)
(*  - crash at any step (§7.3), recovery = max(next) + union of bindings,  *)
(*    Equivocation and RollbackDetected (§7.3);                            *)
(*  - offline backups and restore-from-backup of any allowed replica       *)
(*    subset (RollbackMode), the optional chain-sync step (§7.3);          *)
(*  - an adversarial relayer that learns every released signature and may *)
(*    include any of them on chain, or withhold them forever.              *)
(*                                                                         *)
(* Abstractions: one key; the digest is <<leaf, op>>; file-system writes   *)
(* to one replica are atomic (rename semantics) - torn files are not       *)
(* modelled; fsync is assumed honest; bounded crashes/restores/backups.    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Replicas,         \* e.g. {"p", "w"}: primary and witness (§7.2)
    Witness,          \* the replica that A-MONO says is never rolled back
    N,                \* number of leaves
    Ops,              \* operations the client asks to have signed
    NoOp,             \* "no digest bound" marker (model value)
    MaxCrashes, MaxRestores, MaxBackups,
    RollbackMode,     \* "NONE" | "AMONO" | "PARTIAL" | "ANY"  (see Restore)
    SerializeWrites,  \* TRUE: at most one durable write in progress (lock)
    WriteBackOnOpen,  \* TRUE: recovery rewrites the merged state to every replica
    ChainSyncOn       \* TRUE: the optional chain-sync step is enabled

ASSUME RollbackMode \in {"NONE", "AMONO", "PARTIAL", "ANY"}
ASSUME Witness \in Replicas /\ NoOp \notin Ops

Leaves  == 0 .. N-1
State   == [next : 0 .. N, bound : [Leaves -> Ops \cup {NoOp}]]
Genesis == [next |-> 0, bound |-> [n \in Leaves |-> NoOp]]
Max(S)  == CHOOSE x \in S : \A y \in S : y <= x

\* Request program counters.
\*  idle  : not started (or restarted after a crash)
\*  wrsv  : leaf reserved in memory; durable write of the reservation pending
\*  bind  : reservation durable; binding not yet recorded
\*  wbind : binding recorded in memory; durable write pending
\*  sign  : binding durable; signature may leave the process
\*  done  : signature released
PCs == {"idle", "wrsv", "bind", "wbind", "sign", "done"}
NoReq == [pc |-> "idle", leaf |-> 0, snap |-> Genesis, todo |-> {}, writing |-> FALSE]

VARIABLES
    disk,             \* [Replicas -> State]     persistent state of each replica
    backups,          \* SUBSET State             offline snapshots (restore source)
    up,               \* process is running (recovery finished)
    halted,           \* Equivocation detected: store refuses to sign
    mem,              \* State                    volatile in-memory state
    wb,               \* replicas still to be written back after recovery
    req,              \* [Ops -> request record]
    lock,             \* op holding the durable-write lock, or NoOp
    released,         \* signatures that left the process: set of <<leaf, op>>
    onchain,          \* leaves consumed on chain (relayer included a signature)
    crashes, restores, nbackups,
    lostAtCrash,      \* ghost: leaves in flight at some crash
    skipped,          \* ghost: leaves skipped by chain sync
    everBound,        \* ghost: every <<leaf, op>> ever bound in memory
    rollbackDetected, \* §7.3 RollbackDetected was reported at some recovery
    everRestored      \* ghost: replicas restored from a backup at least once

vars == <<disk, backups, up, halted, mem, wb, req, lock, released, onchain,
          crashes, restores, nbackups, lostAtCrash, skipped, everBound,
          rollbackDetected, everRestored>>

TypeOK ==
    /\ disk \in [Replicas -> State]
    /\ backups \subseteq State
    /\ up \in BOOLEAN /\ halted \in BOOLEAN
    /\ mem \in State
    /\ wb \subseteq Replicas
    /\ \A o \in Ops : req[o].pc \in PCs /\ req[o].leaf \in Leaves
                     /\ req[o].snap \in State /\ req[o].todo \subseteq Replicas
    /\ lock \in Ops \cup {NoOp}
    /\ released \subseteq (Leaves \X Ops)
    /\ onchain \subseteq Leaves

Init ==
    /\ disk = [r \in Replicas |-> Genesis]
    /\ backups = {Genesis}          \* a backup taken right after key generation
    /\ up = TRUE /\ halted = FALSE
    /\ mem = Genesis
    /\ wb = {}
    /\ req = [o \in Ops |-> NoReq]
    /\ lock = NoOp
    /\ released = {} /\ onchain = {}
    /\ crashes = 0 /\ restores = 0 /\ nbackups = 0
    /\ lostAtCrash = {} /\ skipped = {} /\ everBound = {}
    /\ rollbackDetected = FALSE
    /\ everRestored = {}

Ready == up /\ wb = {}

(* ---------------------------------------------------------------------- *)
(* §7.1 reserve(): n = next; next := n+1 (in memory), then a durable write. *)
(* A request whose op is already Bound(D) after recovery resumes at sign   *)
(* (deterministic C makes the retry idempotent, §3.3).                     *)
(* ---------------------------------------------------------------------- *)
Reserve(o) ==
    /\ Ready /\ req[o].pc = "idle"
    /\ IF \E n \in Leaves : n < mem.next /\ mem.bound[n] = o
       THEN LET n == CHOOSE n \in Leaves : n < mem.next /\ mem.bound[n] = o
            IN  /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "sign", !.leaf = n]]
                /\ UNCHANGED mem
       ELSE /\ mem.next < N
            /\ mem' = [mem EXCEPT !.next = mem.next + 1]
            /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "wrsv", !.leaf = mem.next]]
    /\ UNCHANGED <<disk, backups, up, halted, wb, lock, released, onchain, crashes,
                   restores, nbackups, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

\* §7.1 bind(n, D): allowed iff n is Reserved, or Bound(D) with the same D.
Bind(o) ==
    /\ Ready /\ req[o].pc = "bind"
    /\ mem.bound[req[o].leaf] \in {NoOp, o}
    /\ mem' = [mem EXCEPT !.bound[req[o].leaf] = o]
    /\ everBound' = everBound \cup {<<req[o].leaf, o>>}
    /\ req' = [req EXCEPT ![o].pc = "wbind"]
    /\ UNCHANGED <<disk, backups, up, halted, wb, lock, released, onchain, crashes,
                   restores, nbackups, lostAtCrash, skipped, rollbackDetected, everRestored>>

(* §7.2 durable write: snapshot the in-memory state, then write it to every *)
(* replica (each replica write atomic), in any order.  With               *)
(* SerializeWrites the snapshot+write-all is protected by a lock.         *)
StartWrite(o) ==
    /\ Ready /\ req[o].pc \in {"wrsv", "wbind"} /\ ~req[o].writing
    /\ SerializeWrites => lock = NoOp
    /\ lock' = IF SerializeWrites THEN o ELSE lock
    /\ req' = [req EXCEPT ![o].snap = mem, ![o].todo = Replicas, ![o].writing = TRUE]
    /\ UNCHANGED <<disk, backups, up, halted, mem, wb, released, onchain, crashes,
                   restores, nbackups, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

WriteReplica(o, r) ==
    /\ Ready /\ req[o].writing /\ r \in req[o].todo
    /\ disk' = [disk EXCEPT ![r] = req[o].snap]
    /\ LET rest == req[o].todo \ {r}
           nextPc == IF req[o].pc = "wrsv" THEN "bind" ELSE "sign"
       IN  IF rest = {}
           THEN /\ req' = [req EXCEPT ![o].todo = {}, ![o].writing = FALSE, ![o].pc = nextPc]
                /\ lock' = IF lock = o THEN NoOp ELSE lock
           ELSE /\ req' = [req EXCEPT ![o].todo = rest]
                /\ UNCHANGED lock
    /\ UNCHANGED <<backups, up, halted, mem, wb, released, onchain, crashes,
                   restores, nbackups, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

\* §7.1 sign(n, D): only for a leaf in state Bound(D); the adversary learns it.
Sign(o) ==
    /\ Ready /\ ~halted /\ req[o].pc = "sign"
    /\ mem.bound[req[o].leaf] = o
    /\ released' = released \cup {<<req[o].leaf, o>>}
    /\ req' = [req EXCEPT ![o].pc = "done"]
    /\ UNCHANGED <<disk, backups, up, halted, mem, wb, lock, onchain, crashes,
                   restores, nbackups, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

(* §7.3 crash at any point: volatile state and in-flight requests are lost. *)
InFlight == {o \in Ops : req[o].pc \in {"wrsv", "bind", "wbind", "sign"}}
Crash ==
    /\ up \/ wb # {}
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ up' = FALSE /\ wb' = {}
    /\ lostAtCrash' = lostAtCrash \cup {req[o].leaf : o \in InFlight}
    /\ req' = [o \in Ops |-> IF req[o].pc = "done" THEN req[o] ELSE NoReq]
    /\ lock' = NoOp
    /\ mem' = Genesis      \* irrelevant while down; reset to keep the state space small
    /\ UNCHANGED <<disk, backups, halted, released, onchain, restores, nbackups,
                   skipped, everBound, rollbackDetected, everRestored>>

(* §7.3 open/recovery: next = max(next_r); bindings = union of replicas;  *)
(* different digests for one leaf => Equivocation (refuse to sign);       *)
(* disagreement on next => RollbackDetected, continue from the maximum.   *)
Open ==
    /\ ~up /\ wb = {}
    /\ LET nexts == {disk[r].next : r \in Replicas}
           digs(n) == {disk[r].bound[n] : r \in Replicas} \ {NoOp}
           merged == [next |-> Max(nexts),
                      bound |-> [n \in Leaves |-> IF digs(n) = {} THEN NoOp
                                                  ELSE CHOOSE d \in digs(n) : TRUE]]
       IN /\ mem' = merged
          /\ halted' = (halted \/ \E n \in Leaves : Cardinality(digs(n)) > 1)
          /\ rollbackDetected' = (rollbackDetected \/ Cardinality(nexts) > 1)
    /\ up' = TRUE
    /\ wb' = IF WriteBackOnOpen THEN Replicas ELSE {}
    /\ UNCHANGED <<disk, backups, req, lock, released, onchain, crashes, restores,
                   nbackups, lostAtCrash, skipped, everBound, everRestored>>

WriteBack(r) ==
    /\ up /\ r \in wb
    /\ disk' = [disk EXCEPT ![r] = mem]
    /\ wb' = wb \ {r}
    /\ UNCHANGED <<backups, up, halted, mem, req, lock, released, onchain, crashes,
                   restores, nbackups, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

(* Operator actions: take an offline backup of a replica; restore a set of *)
(* replicas from a backup (rollback).  RollbackMode:                       *)
(*   NONE    no restores;                                                  *)
(*   AMONO   any subset that excludes Witness (A-MONO, §7.3);              *)
(*   PARTIAL any strict subset per restore event (each event is partial,   *)
(*           but successive events may cover every replica);               *)
(*   ANY     any non-empty subset, including all replicas (violates A-MONO)*)
Backup(r) ==
    /\ nbackups < MaxBackups
    /\ backups' = backups \cup {disk[r]}
    /\ nbackups' = nbackups + 1
    /\ UNCHANGED <<disk, up, halted, mem, wb, req, lock, released, onchain, crashes,
                   restores, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

AllowedRestoreSets ==
    CASE RollbackMode = "NONE"    -> {}
      [] RollbackMode = "AMONO"   -> (SUBSET (Replicas \ {Witness})) \ {{}}
      [] RollbackMode = "PARTIAL" -> (SUBSET Replicas) \ {{}, Replicas}
      [] RollbackMode = "ANY"     -> (SUBSET Replicas) \ {{}}

Restore(S, b) ==
    /\ restores < MaxRestores
    /\ disk' = [r \in Replicas |-> IF r \in S THEN b ELSE disk[r]]
    /\ restores' = restores + 1
    /\ everRestored' = everRestored \cup S
    /\ UNCHANGED <<backups, up, halted, mem, wb, req, lock, released, onchain, crashes,
                   nbackups, lostAtCrash, skipped, everBound, rollbackDetected>>

(* Adversarial relayer: may include any released signature whose leaf is  *)
(* still unused on chain (on-chain single use, P2), or withhold it.        *)
Include(n) ==
    /\ n \notin onchain
    /\ \E o \in Ops : <<n, o>> \in released
    /\ onchain' = onchain \cup {n}
    /\ UNCHANGED <<disk, backups, up, halted, mem, wb, req, lock, released, crashes,
                   restores, nbackups, lostAtCrash, skipped, everBound, rollbackDetected, everRestored>>

\* §7.3 chain sync: next := max(next, maxUsedNonceOnChain + 1)
ChainSync ==
    /\ ChainSyncOn /\ Ready /\ onchain # {}
    /\ Max(onchain) + 1 > mem.next
    /\ mem' = [mem EXCEPT !.next = Max(onchain) + 1]
    /\ skipped' = skipped \cup {n \in Leaves : mem.next <= n /\ n <= Max(onchain)}
    /\ UNCHANGED <<disk, backups, up, halted, wb, req, lock, released, onchain, crashes,
                   restores, nbackups, lostAtCrash, everBound, rollbackDetected, everRestored>>

Next ==
    \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ StartWrite(o) \/ Sign(o)
    \/ \E o \in Ops, r \in Replicas : WriteReplica(o, r)
    \/ Crash \/ Open
    \/ \E r \in Replicas : WriteBack(r) \/ Backup(r)
    \/ \E S \in AllowedRestoreSets, b \in backups : Restore(S, b)
    \/ \E n \in Leaves : Include(n)
    \/ ChainSync

Spec == Init /\ [][Next]_vars

(* ======================= Properties ======================================= *)

\* P1 (§8): no leaf is released for two different digests.
P1 == \A x, y \in released : x[1] = y[1] => x[2] = y[2]

\* P1 strengthened (§7.1 "Bound(D) never changes to Bound(D')"): no leaf is
\* ever bound, even only in memory, to two different digests.
P1Bound == \A x, y \in everBound : x[1] = y[1] => x[2] = y[2]

\* §7.3 "a crash loses at most the in-flight leaf": every burnt leaf
\* (below next, unbound, not held by a live request) was in flight at a crash
\* (or was skipped by chain sync).  Each crash adds at most |Ops| leaves
\* (one per concurrent request) to lostAtCrash.
Held == {req[o].leaf : o \in InFlight}
Burnt == {n \in Leaves : n < mem.next /\ mem.bound[n] = NoOp /\ n \notin Held}
CrashWaste == Ready => Burnt \subseteq (lostAtCrash \cup skipped)
CrashWasteCount == Cardinality(lostAtCrash) <= crashes * Cardinality(Ops)

\* Under A-MONO, chain sync never needs to skip anything.
NoSyncSkip == skipped = {}

\* "next never decreases on any replica that is never rolled back", and the
\* in-memory cursor never decreases while the process stays up.
MonoNext ==
    [][ /\ \A r \in Replicas \ everRestored' : disk'[r].next >= disk[r].next
        /\ (up /\ up') => mem'.next >= mem.next ]_vars
=============================================================================
