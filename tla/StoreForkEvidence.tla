------------------------------ MODULE StoreForkEvidence ------------------------------
(***************************************************************************)
(* Review finding R2 (docs/phase8-r2-design.md), on StoreFork.tla: a       *)
(* retire must find evidence of the replica (this key's state file or its  *)
(* tombstone) unless the operator names it destroyed.  An unmounted disk   *)
(* usually leaves an empty mount point: RecreateDir models it, and here it *)
(* needs no operator act.  StoreFork.tla is unchanged.                     *)
(*                                                                         *)
(* Phase 8, the open part of G3 (docs/phase8-g3-design.md): two stores of  *)
(* one key, made by copying, and replica directories that cannot always be *)
(* reached (an unmounted disk, another host).  KeyStoreReconfig.tla has    *)
(* one process and every directory reachable, so it cannot show this.      *)
(*                                                                         *)
(* Abstraction (one recovery key, R2 and R3a as in rust/src/keystore.rs):  *)
(*  - A path's directory is visible ("orig"), detached ("none"), or, with  *)
(*    Recreate, a new empty directory made at the path while the original  *)
(*    is detached ("alt").  Attach makes the original visible again and    *)
(*    hides the new one, as a disk mounted over a directory would.         *)
(*  - A directory holds nothing, a state [next, rec] (rec: the replica set *)
(*    it was written to) or a tombstone.                                   *)
(*  - Store 1 is configured on p with witnesses; Copy makes store 2 on p2  *)
(*    by copying p and w (the witness) to p2 and w2.  Reconfig edits a     *)
(*    store's witnesses (key.json, --witness).                             *)
(*  - Sign(s, Ret) is one open with retire set Ret, then one signature.    *)
(*    It applies the open's rules: every configured replica visible with a *)
(*    state; every recorded replica either configured or retired           *)
(*    (ReplicaDropped); a retire needs a recorded witness that stays       *)
(*    configured (R2; witnesses are never primaries here).  Each retired   *)
(*    replica that is visible becomes a tombstone (R3a).  With RuleA (the  *)
(*    fix), every retired replica must be visible, so that it is marked.   *)
(*  - Each signature is for a new digest: a leaf handed out twice is an    *)
(*    equivocation, two signatures from one LM-OTS key.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Leaves,     \* leaves 0 .. Leaves - 1
          MaxOps,     \* bound on detach, attach, recreate and reconfig steps
          RuleA,      \* the fix: retire only what can be marked
          Recreate,   \* an empty directory can appear at a detached path (a mount point)
          RuleB,      \* the fix: a plain retire needs this key's state file or tombstone
          Destroyed   \* the operator may retire an empty directory as a destroyed medium

Paths == {"p", "w", "p2", "w2"}
None == [k |-> "none"]
Tomb == [k |-> "tomb"]
St(n, r) == [k |-> "state", next |-> n, rec |-> r]

VARIABLES orig, alt, vis, prim, wit, copied, issued, ops

vars == <<orig, alt, vis, prim, wit, copied, issued, ops>>

Init == /\ orig = [d \in Paths |-> IF d \in {"p", "w"} THEN St(0, {"p", "w"}) ELSE None]
        /\ alt = [d \in Paths |-> None]
        /\ vis = [d \in Paths |-> IF d \in {"p", "w"} THEN "orig" ELSE "none"]
        /\ prim = <<"p", "p2">>
        /\ wit = <<{"w"}, {}>>
        /\ copied = FALSE
        /\ issued = [l \in 0 .. Leaves - 1 |-> 0]
        /\ ops = 0

View(d) == CASE vis[d] = "orig" -> orig[d] [] vis[d] = "alt" -> alt[d] [] OTHER -> None
Visible(d) == vis[d] # "none"
SetView(d, c) == IF vis[d] = "alt" THEN <<orig, [alt EXCEPT ![d] = c]>> ELSE <<[orig EXCEPT ![d] = c], alt>>

Stores == IF copied THEN {1, 2} ELSE {1}
Cfg(s) == {prim[s]} \cup wit[s]

\* Copy the key and its witness: p -> p2, w -> w2 (both must be visible, the targets new).
Copy == /\ ~copied /\ Visible("p") /\ Visible("w") /\ vis["p2"] = "none" /\ vis["w2"] = "none"
        /\ orig' = [orig EXCEPT !["p2"] = View("p"), !["w2"] = View("w")]
        /\ vis' = [vis EXCEPT !["p2"] = "orig", !["w2"] = "orig"]
        /\ wit' = [wit EXCEPT ![2] = wit[1]]        \* the copy's key.json names the same witnesses
        /\ copied' = TRUE
        /\ UNCHANGED <<alt, prim, issued, ops>>

Detach(d) == /\ ops < MaxOps /\ Visible(d) /\ vis' = [vis EXCEPT ![d] = "none"] /\ ops' = ops + 1
             /\ UNCHANGED <<orig, alt, prim, wit, copied, issued>>
Attach(d) == /\ ops < MaxOps /\ vis[d] # "orig" /\ orig[d] # None
             /\ vis' = [vis EXCEPT ![d] = "orig"] /\ ops' = ops + 1
             /\ UNCHANGED <<orig, alt, prim, wit, copied, issued>>
RecreateDir(d) == /\ Recreate /\ ops < MaxOps /\ vis[d] = "none" /\ orig[d] # None
                  /\ alt' = [alt EXCEPT ![d] = None] /\ vis' = [vis EXCEPT ![d] = "alt"] /\ ops' = ops + 1
                  /\ UNCHANGED <<orig, prim, wit, copied, issued>>
Reconfig(s, W) == /\ ops < MaxOps /\ s \in Stores /\ W # {} /\ prim[s] \notin W /\ W # wit[s]
                  /\ wit' = [wit EXCEPT ![s] = W] /\ ops' = ops + 1
                  /\ UNCHANGED <<orig, alt, vis, prim, copied, issued>>

\* One open with retire set Ret, then one signature, on store s.
Sign(s, Ret, Dest) ==
    LET C == Cfg(s)
        Rec == UNION {View(d).rec : d \in C}
        merged == {View(d).next : d \in C} \cup {View(d).next : d \in {r \in Ret : Visible(r) /\ View(r).k = "state"}}
        n == CHOOSE m \in merged : \A x \in merged : x <= m
    IN /\ s \in Stores
       /\ \A d \in C : Visible(d) /\ View(d).k = "state"          \* else ReplicaRetired / ReplicaStateMissing
       /\ Ret \subseteq Rec \ C /\ Rec \ C \subseteq Ret            \* InvalidArgument / ReplicaDropped
       /\ Ret # {} => \E x \in wit[s] : x \in Rec                   \* R2: a recorded witness stays configured
       /\ RuleA => \A r \in Ret : Visible(r)                        \* option A: a retire must mark
       /\ Dest \subseteq Ret /\ (Dest # {} => Destroyed)
       /\ RuleB => \A r \in Ret \ Dest : View(r).k \in {"state", "tomb"}  \* R2 fix: evidence
       /\ \A r \in Dest : View(r).k = "none"                        \* --retire-destroyed-replica: empty only
       /\ n < Leaves
       /\ issued' = [issued EXCEPT ![n] = @ + 1]
       /\ LET marked == {r \in Ret : Visible(r)}
              o1 == [d \in Paths |-> IF vis[d] = "orig" /\ d \in C THEN St(n + 1, C)
                                      ELSE IF vis[d] = "orig" /\ d \in marked THEN Tomb ELSE orig[d]]
              a1 == [d \in Paths |-> IF vis[d] = "alt" /\ d \in C THEN St(n + 1, C)
                                      ELSE IF vis[d] = "alt" /\ d \in marked THEN Tomb ELSE alt[d]]
          IN /\ orig' = o1 /\ alt' = a1
       /\ UNCHANGED <<vis, prim, wit, copied, ops>>

Next == \/ Copy
        \/ \E d \in Paths : Detach(d) \/ Attach(d) \/ RecreateDir(d)
        \/ \E s \in {1, 2}, W \in SUBSET Paths : Reconfig(s, W)
        \/ \E s \in {1, 2}, Ret \in SUBSET Paths, Dest \in SUBSET Paths : Sign(s, Ret, Dest)

Spec == Init /\ [][Next]_vars

TypeOK == /\ vis \in [Paths -> {"orig", "alt", "none"}] /\ ops \in 0 .. MaxOps
          /\ issued \in [0 .. Leaves - 1 -> Nat] /\ copied \in BOOLEAN

\* No leaf is handed out twice (AP2 across stores: no two stores of one seed).
NoFork == \A l \in 0 .. Leaves - 1 : issued[l] <= 1

\* Canary: a move completes. Both originals are tombstones and the copy has signed twice.
Can_Moved == ~(orig["p"] = Tomb /\ orig["w"] = Tomb /\ copied /\ orig["p2"].k = "state" /\ orig["p2"].next >= 2)
=============================================================================
