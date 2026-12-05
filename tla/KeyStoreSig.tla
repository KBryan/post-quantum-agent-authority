----------------------------- MODULE KeyStoreSig -----------------------------
(***************************************************************************)
(* KeyStore.tla with signature VALUES, for AP1 and AP2                     *)
(* (docs/authority-properties.md §2, §3).  KeyStore.tla is unchanged; this *)
(* module extends it.                                                      *)
(*                                                                         *)
(* KeyStore.tla signs and releases in one step and records a signature as  *)
(* <<leaf, op>>, so it can express only the message-level P1.  Here:       *)
(*  - Sign is split into Generate (the bytes exist in the process; the     *)
(*    event goes into the ghost `gen`) and Release (they leave it).  A     *)
(*    crash between the two loses the request; its retry finds the leaf    *)
(*    Bound(D) and generates again (§7.1 resume);                          *)
(*  - a generated value is [q, d, c, x]: leaf, digest (op), the LM-OTS     *)
(*    randomiser C, and the cryptographic context x (derivation, encoding, *)
(*    parameters) the running implementation uses.  The LM-OTS bytes are   *)
(*    a function of these and the key, so two different tuples for one    *)
(*    leaf are two different signature values;                             *)
(*  - CMode "DET": C = Cdet(q), the seed-derived randomiser of             *)
(*    protocol-spec.md §3.3 (A-PRF is irrelevant to uniqueness and is not  *)
(*    modelled).  CMode "FRESH": every generation draws C from CPool       *)
(*    (negative control);                                                  *)
(*  - the context recorded with the key is CtxRec.  Between process        *)
(*    lifetimes, Upgrade may change the running context ctxRun.  With      *)
(*    CtxCheck the store generates only when ctxRun = CtxRec (fail closed, *)
(*    AP2 condition 5); without it, it generates under whatever runs;      *)
(*  - ghosts ack / ackBound: leaves whose reservation, and <<leaf, op>>    *)
(*    whose binding, reached every replica and was acknowledged (the write *)
(*    completed: wrsv -> bind, wbind -> sign).                             *)
(*                                                                         *)
(* Negative controls (each FALSE in a correct configuration):              *)
(*  AckEarly       acknowledge as soon as the primary has the write        *)
(*  BugBindNoCheck a request may bind ANY leaf below next, bound or not    *)
(*                 (sign(n, D') without the Bound(D) check)                *)
(*  BugGenEarly    generate while the binding is only in memory            *)
(*                                                                         *)
(* RustBind: the client side of the Rust API.  KeyStore.tla's client binds *)
(* a kept reservation only to its own request's digest.  The Rust bind(n,  *)
(* D) accepts ANY digest on a Reserved leaf, so a client may take up a     *)
(* Reserved, unbound leaf that no live request holds (a reservation number *)
(* kept across a crash, or another client) and bind it to its own digest   *)
(* (Adopt).  With RustBind, P1Bound (which counts bindings that were only  *)
(* ever in memory) is stricter than what the implementation guarantees;    *)
(* P1 (released) and AP2 (generated) are the relevant properties.          *)
(***************************************************************************)
EXTENDS KeyStore

CONSTANTS
    CMode,          \* "DET" | "FRESH"
    CPool,          \* randomiser values a FRESH generation may draw (numbers >= N)
    Contexts,       \* contexts an implementation may run with
    CtxRec,         \* the context recorded with the key (key.json), in Contexts
    MaxUpgrades,    \* bound on Upgrade steps
    CtxCheck,       \* TRUE: generate only under the recorded context
    AckEarly, BugBindNoCheck, BugGenEarly,
    RustBind        \* TRUE: Adopt is enabled (Rust bind semantics)

ASSUME CMode \in {"DET", "FRESH"} /\ CtxRec \in Contexts /\ \A c \in CPool : c \in Nat /\ c >= N
ASSUME \A b \in {CtxCheck, AckEarly, BugBindNoCheck, BugGenEarly, RustBind} : b \in BOOLEAN

VARIABLES
    gen,        \* ghost: every generation event [q, d, c, x], released or not
    ctxRun,     \* context of the running implementation
    upgrades,   \* Upgrade steps taken
    ack,        \* ghost: acknowledged consumed leaves
    ackBound,   \* ghost: acknowledged bindings <<leaf, op>>
    regen       \* ghost: some leaf was generated a second time (a retry)

sigvars == <<gen, ctxRun, upgrades, ack, ackBound, regen>>
allvars == <<vars, sigvars>>

\* C values are numbers so TLC can compare them: Cdet(q) is the leaf index
\* (one fixed value per leaf); CPool (FRESH) holds values above any leaf.
Cdet(q)  == q
CVals(q) == IF CMode = "DET" THEN {Cdet(q)} ELSE CPool
Primary  == CHOOSE r \in Replicas : r # Witness \/ Replicas = {Witness}

\* KeyStore.tla's TypeOK with pc "gen" added, plus the new variables.
TypeOKSig ==
    /\ disk \in [Replicas -> State]
    /\ backups \subseteq State
    /\ up \in BOOLEAN /\ halted \in BOOLEAN
    /\ mem \in State
    /\ wb \subseteq Replicas /\ unreach \subseteq Replicas
    /\ \A o \in Ops : req[o].pc \in PCs \cup {"gen"} /\ req[o].leaf \in Leaves
                     /\ req[o].snap \in State /\ req[o].todo \subseteq Replicas
    /\ lock \in Ops \cup {NoOp}
    /\ released \subseteq (Leaves \X Ops)
    /\ onchain \subseteq Leaves
    /\ gen \subseteq [q : Leaves, d : Ops, c : Leaves \cup CPool, x : Contexts]
    /\ ctxRun \in Contexts /\ upgrades \in 0 .. MaxUpgrades
    /\ ack \subseteq Leaves /\ ackBound \subseteq (Leaves \X Ops)
    /\ regen \in BOOLEAN

InitSig ==
    /\ Init
    /\ gen = {} /\ ctxRun = CtxRec /\ upgrades = 0
    /\ ack = {} /\ ackBound = {} /\ regen = FALSE

(* ---------------------------------------------------------------------- *)
(* Acknowledgement.  A step acknowledges a request's reservation (pc wrsv) *)
(* or binding (pc wbind) when its durable write completes; under AckEarly, *)
(* when the primary's replica write lands.                                 *)
(* ---------------------------------------------------------------------- *)
Completed(o) == \/ req[o].pc = "wrsv"  /\ req'[o].pc = "bind"
                \/ req[o].pc = "wbind" /\ req'[o].pc = "sign"
EarlyAck(o)  == /\ AckEarly /\ req[o].pc \in {"wrsv", "wbind"} /\ req[o].writing
                /\ Primary \in req[o].todo /\ Primary \notin req'[o].todo
                /\ req'[o].writing                \* a replica write; not the last (Completed),
                                                  \* not WriteFails or Crash (both reset it)
Acked(o)     == Completed(o) \/ EarlyAck(o)
AckStep ==
    /\ ack' = ack \cup {req[o].leaf : o \in {x \in Ops : Acked(x)}}
    /\ ackBound' = ackBound \cup {<<req[o].leaf, o>> : o \in {x \in Ops : Acked(x) /\ req[x].pc = "wbind"}}

(* ---------------------------------------------------------------------- *)
(* Signing, split.  Generate needs Bound(D) in memory and a completed      *)
(* durable write of it (pc "sign" is reached only by that), exactly as     *)
(* KeyStore.tla's Sign.                                                    *)
(* ---------------------------------------------------------------------- *)
Generate(o) ==
    /\ Ready /\ ~halted /\ req[o].pc = "sign"
    /\ mem.bound[req[o].leaf] = o
    /\ CtxCheck => ctxRun = CtxRec
    /\ \E c \in CVals(req[o].leaf) :
         gen' = gen \cup {[q |-> req[o].leaf, d |-> o, c |-> c, x |-> ctxRun]}
    /\ regen' = (regen \/ \E e \in gen : e.q = req[o].leaf)
    /\ req' = [req EXCEPT ![o].pc = "gen"]
    /\ UNCHANGED <<up, halted, mem, wb, lock, env, counts, ghost, ctxRun, upgrades, ack, ackBound>>

Release(o) ==
    /\ up /\ req[o].pc = "gen"
    /\ released' = released \cup {<<req[o].leaf, o>>}
    /\ req' = [req EXCEPT ![o].pc = "done"]
    /\ UNCHANGED <<up, halted, mem, wb, lock, disk, backups, unreach, onchain, counts, ghost,
                   gen, ctxRun, upgrades, ack, ackBound, regen>>

\* Negative control: generate while the binding is only in memory.
GenEarly(o) ==
    /\ BugGenEarly /\ Ready /\ ~halted /\ req[o].pc = "wbind"
    /\ mem.bound[req[o].leaf] = o
    /\ CtxCheck => ctxRun = CtxRec
    /\ \E c \in CVals(req[o].leaf) :
         gen' = gen \cup {[q |-> req[o].leaf, d |-> o, c |-> c, x |-> ctxRun]}
    /\ UNCHANGED <<vars, ctxRun, upgrades, ack, ackBound, regen>>

\* Negative control: bind any leaf below next to this request's op, whatever
\* it is bound to (no Bound(D) check).  The request then signs that leaf.
BindNoCheck(o) ==
    /\ BugBindNoCheck /\ Ready /\ req[o].pc = "bind"
    /\ \E n \in Leaves :
         /\ n < mem.next
         /\ mem' = [mem EXCEPT !.bound[n] = o]
         /\ everBound' = everBound \cup {<<n, o>>}
         /\ req' = [req EXCEPT ![o].pc = "wbind", ![o].leaf = n]
    /\ UNCHANGED <<up, halted, wb, lock, env, counts, lost, skipped, jumped, rollbackDetected,
                   everRestored, withdrawn>>

\* Rust bind semantics: an idle request takes up a Reserved, unbound leaf
\* that no live request holds (floor <= n < next) and will bind it to its own
\* digest.
Adopt(o) ==
    /\ RustBind /\ Ready /\ req[o].pc = "idle"
    /\ \E n \in Leaves :
         /\ mem.floor <= n /\ n < mem.next /\ mem.bound[n] = NoOp
         /\ n \notin {req[x].leaf : x \in {y \in Ops : req[y].pc \in {"wrsv", "bind", "wbind", "sign", "gen"}}}
         /\ req' = [req EXCEPT ![o] = [NoReq EXCEPT !.pc = "bind", !.leaf = n]]
    /\ UNCHANGED <<up, halted, mem, wb, lock, env, counts, ghost>>

\* A software change between process lifetimes (derivation, encoding, parameters).
Upgrade ==
    /\ ~up /\ upgrades < MaxUpgrades
    /\ \E x \in Contexts \ {ctxRun} : ctxRun' = x
    /\ upgrades' = upgrades + 1
    /\ UNCHANGED <<vars, gen, ack, ackBound, regen>>

\* KeyStore.tla's Next without Sign.
Base ==
    \/ \E o \in Ops : Reserve(o) \/ Bind(o) \/ BindRefused(o) \/ StartWrite(o)
                      \/ WriteFails(o) \/ BindNoCheck(o) \/ Adopt(o)
    \/ \E o \in Ops, r \in Replicas : WriteReplica(o, r)
    \/ Crash \/ Open
    \/ \E r \in Replicas : Repair(r) \/ Backup(r) \/ Outage(r) \/ Heal(r)
    \/ \E S \in AllowedRestoreSets, b \in backups : Restore(S, b)
    \/ \E n \in Leaves : Include(n)
    \/ ChainSync

NextSig ==
    \/ Base /\ AckStep /\ UNCHANGED <<gen, ctxRun, upgrades, regen>>
    \/ \E o \in Ops : Generate(o) \/ Release(o) \/ GenEarly(o)
    \/ Upgrade

SpecSig == InitSig /\ [][NextSig]_allvars

(* ======================= Properties ======================================= *)

RecNext     == Max({disk[r].next : r \in Replicas})
RecDigs(n)  == {disk[r].bound[n] : r \in Replicas} \ {NoOp}

\* AP1: every acknowledged consumption is in what recovery would compute.
AP1     == \A n \in ack : n < RecNext
\* ... and every acknowledged binding survives (a second digest on another
\* replica makes the store refuse to sign: Equivocation, fail closed).
AP1Bind == \A x \in ackBound : x[2] \in RecDigs(x[1])

\* AP2: at most one signature value is ever generated per leaf.
Val(e) == <<e.d, e.c, e.x>>
AP2    == \A q \in Leaves : Cardinality({Val(e) : e \in {y \in gen : y.q = q}}) <= 1

\* AP2Gen: the regeneration rule, as a constraint on every step that adds a
\* NEW generated value (a regeneration of an identical tuple adds nothing and
\* is unconstrained; it is harmless to AP2, and Generate needs pc "sign",
\* which only a completed durable write of the binding reaches):
\* the binding was acknowledged durable (conditions 1, 2), C = Cdet (3) and
\* the context is the recorded one (5).
AP2Gen == [][\A e \in gen' \ gen : /\ <<e.q, e.d>> \in ackBound
                                   /\ e.c = Cdet(e.q)
                                   /\ e.x = CtxRec]_allvars

\* Canary (expected to be violated): some leaf is generated a second time,
\* i.e. the regeneration path (crash between Generate and Release, retry) is
\* reachable.  Under DET + CtxCheck the second generation is the same value.
Can_Regenerated == ~regen
=============================================================================
