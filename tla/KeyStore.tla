------------------------------- MODULE KeyStore -------------------------------
(***************************************************************************)
(* Signer-side LMS key store, docs/protocol-spec.md §7 (research/v0.1).    *)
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
(*  - crash at any step; a durable reservation MAY survive the restart     *)
(*    (reserve and sign in separate processes, §7.3) or be lost;           *)
(*  - recovery = max(next) + union of bindings, Equivocation,              *)
(*    RollbackDetected, repair of differing replicas before any further    *)
(*    operation (§7.3);                                                    *)
(*  - unreachable replicas: a write to one fails the operation, the store  *)
(*    never writes to fewer replicas (§7.3);                               *)
(*  - offline backups and restore-from-backup of an allowed replica        *)
(*    subset (RollbackMode); chain sync with its burnt floor (§7.3);       *)
(*  - an adversarial relayer that learns every released signature and may *)
(*    include any of them on chain, or withhold them forever;              *)
(*  - Invalidate (§6.3, §7.3): one operation, Invalidator, whose digest    *)
(*    names target leaves InvTargets.  To the store it is an operation     *)
(*    like any other; when it is included, the chain marks its targets     *)
(*    used too, whether or not the store ever issued them.  InvPolicy      *)
(*    "ISSUED" is the client following §7.3 (bind it only when every       *)
(*    target is below next); "ANY" is a client that does not;              *)
(*  - the exhaustion reserve (§7.3): ordinary reservations stop R leaves   *)
(*    short of N; only the Rotate operation, Rotator, may take the last R  *)
(*    leaves (reserve_for_rotation).  Like the implementation, a Rotate    *)
(*    takes next, so it uses an ordinary leaf while one is left.           *)
(*                                                                         *)
(* Abstractions: one key; the digest is <<leaf, op>>; file-system writes   *)
(* to one replica are atomic (rename semantics) - torn files are not       *)
(* modelled; fsync is honest; bounded crashes/restores/backups/outages;    *)
(* no deadlines, so §7.3's advice on the last reserved leaf's deadline is  *)
(* not modelled.                                                           *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Replicas,         \* e.g. {"p", "w"}: primary and witness (§7.2)
    Witness,          \* the replica that A-MONO says is never rolled back
    N,                \* number of leaves
    Ops,              \* operations the client asks to have signed
    NoOp,             \* "no digest bound" marker (model value)
    MaxCrashes, MaxRestores, MaxBackups, MaxOutages,
    RollbackMode,     \* "NONE" | "AMONO" | "PARTIAL" | "ANY"  (see Restore)
    SerializeWrites,  \* TRUE: at most one durable write in progress (lock)
    WriteBackOnOpen,  \* TRUE: differing replicas are repaired before any operation
    ChainSyncOn,      \* TRUE: the optional chain-sync step is enabled
    Invalidator,      \* the op in Ops that is an Invalidate, or NoOp for none
    InvTargets,       \* the leaves Invalidator's digest names (targetNonces)
    InvPolicy,        \* "ISSUED" | "ANY"  (see InvOk)
    R,                \* exhaustion reserve: the last R leaves are for Rotate
    Rotator,          \* the op in Ops that is a Rotate, or NoOp for none
    BugNoTail         \* TRUE: ordinary reservations ignore the reserve (a bug)

ASSUME RollbackMode \in {"NONE", "AMONO", "PARTIAL", "ANY"}
ASSUME Witness \in Replicas /\ NoOp \notin Ops
ASSUME Invalidator \in Ops \cup {NoOp} /\ InvPolicy \in {"ISSUED", "ANY"}
ASSUME R \in 0 .. N /\ Rotator \in Ops \cup {NoOp} /\ (Rotator = NoOp \/ Rotator # Invalidator)

Leaves  == 0 .. N-1
\* floor: leaves < floor are burnt by chain sync and can never be bound (§7.3)
State   == [next : 0 .. N, floor : 0 .. N, bound : [Leaves -> Ops \cup {NoOp}]]
Genesis == [next |-> 0, floor |-> 0, bound |-> [n \in Leaves |-> NoOp]]
Max(S)  == CHOOSE x \in S : \A y \in S : y <= x

\* Leaves that including op o's signature marks used on chain besides its own.
Targets(o) == IF o = Invalidator THEN InvTargets ELSE {}

\* §7.3 exhaustion reserve: the leaves held back for Rotate, and how far each
\* op's reserve() may go (reserve_for_rotation for the Rotate, reserve otherwise).
Tail     == (N - R) .. (N - 1)
Limit(o) == IF o = Rotator \/ BugNoTail THEN N ELSE N - R

\* Request program counters.
\*  idle  : not started (or failed / lost in a crash; the client retries)
\*  wrsv  : leaf reserved in memory; durable write of the reservation pending
\*  bind  : reservation durable (reserve() returned n to the client)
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
    wb,               \* replicas still to be repaired after recovery
    req,              \* [Ops -> request record]
    lock,             \* op holding the durable-write lock, or NoOp
    unreach,          \* replicas currently unreachable
    released,         \* signatures that left the process: set of <<leaf, op>>
    onchain,          \* leaves consumed on chain (relayer included a signature)
    crashes, restores, nbackups, outages,
    lost,             \* ghost: leaves held by a request when it crashed or failed
    skipped,          \* ghost: leaves burnt by chain sync (skipped or Reserved <= max used)
    jumped,           \* ghost: leaves the chain-sync jump moved next past
    everBound,        \* ghost: every <<leaf, op>> ever bound in memory
    rollbackDetected, \* §7.3 RollbackDetected was reported at some recovery
    everRestored,     \* ghost: replicas restored from a backup at least once
    withdrawn         \* ghost: leaves an included Invalidate burnt while still unused on chain

proc   == <<up, halted, mem, wb, req, lock>>
env    == <<disk, backups, unreach, released, onchain>>
counts == <<crashes, restores, nbackups, outages>>
ghost  == <<lost, skipped, jumped, everBound, rollbackDetected, everRestored, withdrawn>>
vars   == <<proc, env, counts, ghost>>

TypeOK ==
    /\ disk \in [Replicas -> State]
    /\ backups \subseteq State
    /\ up \in BOOLEAN /\ halted \in BOOLEAN
    /\ mem \in State
    /\ wb \subseteq Replicas /\ unreach \subseteq Replicas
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
    /\ wb = {} /\ unreach = {}
    /\ req = [o \in Ops |-> NoReq]
    /\ lock = NoOp
    /\ released = {} /\ onchain = {}
    /\ crashes = 0 /\ restores = 0 /\ nbackups = 0 /\ outages = 0
    /\ lost = {} /\ skipped = {} /\ jumped = {} /\ everBound = {}
    /\ rollbackDetected = FALSE
    /\ everRestored = {}
    /\ withdrawn = {}

\* §7.3 "Replicas that differ are repaired before any further operation":
\* request steps wait until the repair (wb) is complete.
Ready == up /\ wb = {}

(* ---------------------------------------------------------------------- *)
(* §7.1 reserve(): n = next; next := n+1 (in memory), then a durable write. *)
(* A request whose op is already Bound(D) resumes with a durable write and  *)
(* then signs (deterministic C makes the retry idempotent, §3.3).  The      *)
(* write matters when the binding is only in memory, after a failed write:  *)
(* the implementation's sign() rewrites the merged state to every replica  *)
(* before it signs, so it never signs a binding that is not durable.       *)
(* ---------------------------------------------------------------------- *)
Reserve(o) ==
    /\ Ready /\ req[o].pc = "idle"
    /\ IF \E n \in Leaves : n < mem.next /\ mem.bound[n] = o
       THEN LET n == CHOOSE n \in Leaves : n < mem.next /\ mem.bound[n] = o
            IN  /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "wbind", !.leaf = n]]
                /\ UNCHANGED mem
       ELSE /\ mem.next < Limit(o)
            /\ mem' = [mem EXCEPT !.next = mem.next + 1]
            /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "wrsv", !.leaf = mem.next]]
    /\ UNCHANGED <<up, halted, wb, lock, env, counts, ghost>>

\* §7.1 bind(n, D): allowed iff n is Reserved (below next, no digest, not
\* burnt by chain sync) or already Bound(D) with the same D.
CanBind(o) == LET n == req[o].leaf IN
                 \/ mem.bound[n] = o
                 \/ mem.bound[n] = NoOp /\ n < mem.next /\ n >= mem.floor
\* §7.3 "targetNonces SHOULD be leaves the store has already issued (< next)":
\* under "ISSUED" the client asks to bind its Invalidate only when they are.
InvOk(o) == InvPolicy = "ANY" \/ \A t \in Targets(o) : t < mem.next
Bind(o) ==
    /\ Ready /\ req[o].pc = "bind" /\ CanBind(o) /\ InvOk(o)
    /\ mem' = [mem EXCEPT !.bound[req[o].leaf] = o]
    /\ everBound' = everBound \cup {<<req[o].leaf, o>>}
    /\ req' = [req EXCEPT ![o].pc = "wbind"]
    /\ UNCHANGED <<up, halted, wb, lock, env, counts, lost, skipped, jumped, rollbackDetected, everRestored, withdrawn>>

\* bind() refused (e.g. a surviving reservation that chain sync burnt): the
\* client gets an error and starts over; the leaf stays burnt.
BindRefused(o) ==
    /\ Ready /\ req[o].pc = "bind" /\ ~CanBind(o)
    /\ req' = [req EXCEPT ![o] = NoReq]
    /\ lost' = lost \cup {req[o].leaf}
    /\ UNCHANGED <<up, halted, mem, wb, lock, env, counts, skipped, jumped, everBound, rollbackDetected, everRestored, withdrawn>>

(* §7.2 durable write: snapshot the in-memory state, then write it to every *)
(* replica (each replica write atomic), in any order.  With               *)
(* SerializeWrites the snapshot+write-all is protected by a lock.         *)
StartWrite(o) ==
    /\ Ready /\ req[o].pc \in {"wrsv", "wbind"} /\ ~req[o].writing
    /\ SerializeWrites => lock = NoOp
    /\ lock' = IF SerializeWrites THEN o ELSE lock
    /\ req' = [req EXCEPT ![o].snap = mem, ![o].todo = Replicas, ![o].writing = TRUE]
    /\ UNCHANGED <<up, halted, mem, wb, env, counts, ghost>>

WriteReplica(o, r) ==
    /\ Ready /\ req[o].writing /\ r \in req[o].todo /\ r \notin unreach
    /\ disk' = [disk EXCEPT ![r] = req[o].snap]
    /\ LET rest == req[o].todo \ {r}
           nextPc == IF req[o].pc = "wrsv" THEN "bind" ELSE "sign"
       IN  IF rest = {}
           THEN /\ req' = [req EXCEPT ![o].todo = {}, ![o].writing = FALSE, ![o].pc = nextPc]
                /\ lock' = IF lock = o THEN NoOp ELSE lock
           ELSE /\ req' = [req EXCEPT ![o].todo = rest]
                /\ UNCHANGED lock
    /\ UNCHANGED <<up, halted, mem, wb, backups, unreach, released, onchain, counts, ghost>>

\* §7.3 unreachable replica: the operation fails (it never completes on
\* fewer replicas).  In-memory state keeps the change; the client retries.
WriteFails(o) ==
    /\ Ready /\ req[o].writing /\ req[o].todo \cap unreach # {}
    /\ req' = [req EXCEPT ![o] = NoReq]
    /\ lock' = IF lock = o THEN NoOp ELSE lock
    /\ lost' = lost \cup {req[o].leaf}
    /\ UNCHANGED <<up, halted, mem, wb, env, counts, skipped, jumped, everBound, rollbackDetected, everRestored, withdrawn>>

\* §7.1 sign(n, D): only for a leaf in state Bound(D); the adversary learns it.
Sign(o) ==
    /\ Ready /\ ~halted /\ req[o].pc = "sign"
    /\ mem.bound[req[o].leaf] = o
    /\ released' = released \cup {<<req[o].leaf, o>>}
    /\ req' = [req EXCEPT ![o].pc = "done"]
    /\ UNCHANGED <<up, halted, mem, wb, lock, disk, backups, unreach, onchain, counts, ghost>>

(* §7.3 crash at any point.  Volatile state is lost.  A client that already *)
(* received a durable reservation (pc bind/wbind) MAY keep it across the   *)
(* restart and call bind(n, D) again later (reserve and sign as separate   *)
(* processes); every other in-flight request is lost and retried.          *)
InFlight == {o \in Ops : req[o].pc \in {"wrsv", "bind", "wbind", "sign"}}
Crash ==
    /\ up \/ wb # {}
    /\ crashes < MaxCrashes
    /\ \E keep \in SUBSET {o \in Ops : req[o].pc \in {"bind", "wbind"}} :
         /\ req' = [o \in Ops |-> IF req[o].pc = "done" THEN req[o]
                                  ELSE IF o \in keep THEN [NoReq EXCEPT !.pc = "bind", !.leaf = req[o].leaf]
                                  ELSE NoReq]
         /\ lost' = lost \cup {req[o].leaf : o \in InFlight \ keep}
    /\ crashes' = crashes + 1
    /\ up' = FALSE /\ wb' = {}
    /\ lock' = NoOp
    /\ mem' = Genesis      \* irrelevant while down; reset to keep the state space small
    /\ UNCHANGED <<halted, env, restores, nbackups, outages, skipped, jumped, everBound, rollbackDetected, everRestored, withdrawn>>

(* §7.3 open/recovery: next = max(next_r); bindings = union of replicas;  *)
(* different digests for one leaf => Equivocation (refuse to sign);       *)
(* disagreement on next => RollbackDetected, continue from the maximum.   *)
Open ==
    /\ ~up /\ wb = {}
    /\ LET nexts == {disk[r].next : r \in Replicas}
           digs(n) == {disk[r].bound[n] : r \in Replicas} \ {NoOp}
           merged == [next |-> Max(nexts),
                      floor |-> Max({disk[r].floor : r \in Replicas}),
                      bound |-> [n \in Leaves |-> IF digs(n) = {} THEN NoOp
                                                  ELSE CHOOSE d \in digs(n) : TRUE]]
       IN /\ mem' = merged
          /\ halted' = (halted \/ \E n \in Leaves : Cardinality(digs(n)) > 1)
          /\ rollbackDetected' = (rollbackDetected \/ Cardinality(nexts) > 1)
          \* §7.3 repair: every replica that differs from the merged state
          /\ wb' = IF WriteBackOnOpen THEN {r \in Replicas : disk[r] # merged} ELSE {}
    /\ up' = TRUE
    /\ UNCHANGED <<req, lock, env, counts, lost, skipped, jumped, everBound, everRestored, withdrawn>>

Repair(r) ==
    /\ up /\ r \in wb /\ r \notin unreach
    /\ disk' = [disk EXCEPT ![r] = mem]
    /\ wb' = wb \ {r}
    /\ UNCHANGED <<up, halted, mem, req, lock, backups, unreach, released, onchain, counts, ghost>>

(* Operator / environment actions.                                        *)
(*  Backup(r): take an offline snapshot of a replica.                     *)
(*  Restore(S, b): roll the replicas in S back to snapshot b.             *)
(*  RollbackMode:                                                         *)
(*   NONE    no restores;                                                 *)
(*   AMONO   any subset that excludes Witness (A-MONO, §7.3);             *)
(*   PARTIAL any strict subset per restore event (each event is partial,  *)
(*           but successive events may cover every replica);              *)
(*   ANY     any non-empty subset, including all replicas (violates A-MONO)*)
Backup(r) ==
    /\ nbackups < MaxBackups
    /\ backups' = backups \cup {disk[r]}
    /\ nbackups' = nbackups + 1
    /\ UNCHANGED <<proc, disk, unreach, released, onchain, crashes, restores, outages, ghost>>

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
    /\ UNCHANGED <<proc, backups, unreach, released, onchain, crashes, nbackups, outages,
                   lost, skipped, jumped, everBound, rollbackDetected, withdrawn>>

Outage(r) ==
    /\ outages < MaxOutages /\ r \notin unreach
    /\ unreach' = unreach \cup {r}
    /\ outages' = outages + 1
    /\ UNCHANGED <<proc, disk, backups, released, onchain, crashes, restores, nbackups, ghost>>

Heal(r) ==
    /\ r \in unreach
    /\ unreach' = unreach \ {r}
    /\ UNCHANGED <<proc, disk, backups, released, onchain, counts, ghost>>

(* Adversarial relayer: may include any released signature whose leaf is  *)
(* still unused on chain (on-chain single use, P2), or withhold it.  An    *)
(* included Invalidate also marks its targets used; targets already used   *)
(* are skipped (§6.3), the rest are withdrawn.                             *)
Include(n) ==
    /\ n \notin onchain
    /\ \E o \in Ops :
         /\ <<n, o>> \in released
         /\ onchain' = onchain \cup {n} \cup Targets(o)
         /\ withdrawn' = withdrawn \cup (Targets(o) \ (onchain \cup {n}))
    /\ UNCHANGED <<proc, disk, backups, unreach, released, counts,
                   lost, skipped, jumped, everBound, rollbackDetected, everRestored>>

\* §7.3 chain sync: next := max(next, maxUsedNonceOnChain + 1); leaves skipped
\* by the jump and Reserved leaves <= maxUsedNonceOnChain become burnt
\* (floor) and can never be bound.  Persisted by the next durable write.
ChainSync ==
    /\ ChainSyncOn /\ Ready /\ onchain # {}
    /\ LET m == Max(onchain) IN
       /\ m + 1 > mem.floor
       /\ mem' = [mem EXCEPT !.next = IF m + 1 > @ THEN m + 1 ELSE @, !.floor = m + 1]
       /\ skipped' = skipped \cup {n \in Leaves : n <= m /\ mem.bound[n] = NoOp}
       /\ jumped' = jumped \cup {n \in Leaves : mem.next <= n /\ n <= m}
    /\ UNCHANGED <<up, halted, wb, req, lock, env, counts, lost, everBound, rollbackDetected, everRestored, withdrawn>>

Next ==
    \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWrite(o)
                      \/ WriteFails(o) \/ Sign(o)
    \/ \E o \in Ops, r \in Replicas : WriteReplica(o, r)
    \/ Crash \/ Open
    \/ \E r \in Replicas : Repair(r) \/ Backup(r) \/ Outage(r) \/ Heal(r)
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

\* §7.3 "a crash loses at most the in-flight leaf": every burnt leaf (below
\* next, unbound, not held by a live request) was held by a request that
\* crashed or failed, or was burnt by chain sync.  Each crash or failure adds
\* at most one leaf per concurrent request (|Ops|) to `lost`.
Held == {req[o].leaf : o \in InFlight}
Burnt == {n \in Leaves : n < mem.next /\ mem.bound[n] = NoOp /\ n \notin Held}
CrashWaste == Ready => Burnt \subseteq (lost \cup skipped)

\* Under A-MONO the chain-sync jump never moves next (every leaf used on
\* chain is already below next); it only burns surviving reservations.
\* With Invalidate this needs InvPolicy = "ISSUED".
NoSyncJump == jumped = {}

\* Canary (expected to be violated): a signature for an ordinary op is
\* released, and an included Invalidate then withdraws its leaf.
Can_Withdrawn == ~\E x \in released : x[2] # Invalidator /\ x[1] \in withdrawn

\* §7.3 exhaustion reserve: no leaf of the reserve is ever bound, even only in
\* memory, to anything but the Rotate.
TailForRotate == \A x \in everBound : x[1] \in Tail => x[2] = Rotator

\* ... and on chain a leaf of the reserve is only ever used by the Rotate's own
\* signature: never by another op, and never withdrawn by an Invalidate
\* (§7.3 "a master MUST NOT invalidate the leaves held back for Rotate").
TailOnChain == \A n \in onchain \cap Tail : <<n, Rotator>> \in released /\ n \notin withdrawn

\* Canary (expected to be violated): the Rotate is signed on a reserved leaf.
Can_RotateInTail == ~\E x \in released : x[2] = Rotator /\ x[1] \in Tail

\* "next never decreases on any replica that is never rolled back", and the
\* in-memory cursor never decreases while the process stays up.
MonoNext ==
    [][ /\ \A r \in Replicas \ everRestored' : disk'[r].next >= disk[r].next
        /\ (up /\ up') => mem'.next >= mem.next ]_vars
=============================================================================
