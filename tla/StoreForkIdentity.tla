------------------------------ MODULE StoreForkIdentity ------------------------------
(***************************************************************************)
(* Review findings R13 and R18 (docs/phase8-r13-r18-design.md), on         *)
(* StoreForkEvidence.tla (R2), which is unchanged.                         *)
(*                                                                         *)
(* R13: R2's evidence rule accepts any state file of this key at the path. *)
(* A stale copy of the directory hidden beneath a mounted medium (left by  *)
(* copying the replica to that medium, or by a repair made while it was    *)
(* unmounted) is shown when the medium is unmounted, and a plain retire    *)
(* accepts it and marks it: the original, mounted again, is unmarked.      *)
(* StoreForkEvidence cannot show this: its recreated directory is always   *)
(* empty.  Here ShadowCopy/Reveal add it (the independent reviewer's       *)
(* mutant SFES), and RuleId is the fix: each replica path's directory      *)
(* identity is recorded once, when the store first writes it, never        *)
(* changed, and a plain retire needs the directory at the path to be that  *)
(* one.  Refresh is the rejected variant that re-records it on every       *)
(* write.                                                                  *)
(*                                                                         *)
(* R18: the retire checks the directory, then writes the tombstone by      *)
(* path.  With Split, the check (Check) and the writes (Commit) are two    *)
(* steps, and a retired path may be unmounted and show another directory   *)
(* in between (a forced or lazy unmount; the configured replicas are       *)
(* locked and stay).  RuleHandle is the fix: the tombstone is read back    *)
(* through one handle, and the open aborts, before the new replica set is  *)
(* written, unless it is on the directory that was checked.                *)
(*                                                                         *)
(* Abstraction: as StoreForkEvidence.  A path's directory is the original  *)
(* ("orig"), another directory at the path ("alt": an empty mount point,   *)
(* or with Shadow the stale copy beneath a medium), or none.  Identities   *)
(* are "orig" and "alt" per path; two different alt directories at one     *)
(* path share an identity, which can only hide a violation (a retire of    *)
(* one would match a record of the other).  A store's identity records     *)
(* live in its state files; one record per store over-approximates the     *)
(* merge.  As in the code, a retire needs a recorded witness that no       *)
(* state records as a former primary (third review); StoreForkEvidence     *)
(* leaves this out, as no primary there can fall behind its path.          *)
(* A-MONO: a configured witness always shows the original; with            *)
(* AMonoAll FALSE only the original store's do (the copy may be given a    *)
(* stale copy as a witness, as a restored backup would be).                *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Leaves, MaxOps, RuleA, Recreate, RuleB, Destroyed,
          Shadow,     \* a medium can hide an older copy of the directory beneath it
          RuleId,     \* R13 fix: a plain retire needs the recorded directory identity
          Refresh,    \* rejected variant: the identity is re-recorded on every write
          Split,      \* R18: the retire's check and its writes are separate steps
          RuleHandle, \* R18 fix: abort unless the tombstone is on the checked directory
          AMonoAll    \* A-MONO for every store's witnesses (FALSE: only the original's)

Paths == {"p", "w", "p2", "w2"}
None == [k |-> "none"]
Tomb == [k |-> "tomb"]
St(n, r, pr) == [k |-> "state", next |-> n, rec |-> r, prims |-> pr]
NoPend == [s |-> 0]

VARIABLES orig, alt, vis, prim, wit, copied, issued, ops, rid, pend

vars == <<orig, alt, vis, prim, wit, copied, issued, ops, rid, pend>>

Init == /\ orig = [d \in Paths |-> IF d \in {"p", "w"} THEN St(0, {"p", "w"}, {"p"}) ELSE None]
        /\ alt = [d \in Paths |-> None]
        /\ vis = [d \in Paths |-> IF d \in {"p", "w"} THEN "orig" ELSE "none"]
        /\ prim = <<"p", "p2">>
        /\ wit = <<{"w"}, {}>>
        /\ copied = FALSE
        /\ issued = [l \in 0 .. Leaves - 1 |-> 0]
        /\ ops = 0
        /\ rid = <<[d \in Paths |-> IF d \in {"p", "w"} THEN "orig" ELSE "unset"], [d \in Paths |-> "unset"]>>
        /\ pend = NoPend

View(d) == CASE vis[d] = "orig" -> orig[d] [] vis[d] = "alt" -> alt[d] [] OTHER -> None
Visible(d) == vis[d] # "none"
Stores == IF copied THEN {1, 2} ELSE {1}
Cfg(s) == {prim[s]} \cup wit[s]
Locked == IF pend = NoPend THEN {} ELSE Cfg(pend.s)

Copy == /\ ~copied /\ pend = NoPend /\ Visible("p") /\ Visible("w") /\ vis["p2"] = "none" /\ vis["w2"] = "none"
        /\ orig' = [orig EXCEPT !["p2"] = View("p"), !["w2"] = View("w")]
        /\ vis' = [vis EXCEPT !["p2"] = "orig", !["w2"] = "orig"]
        /\ wit' = [wit EXCEPT ![2] = wit[1]]
        /\ rid' = [rid EXCEPT ![2] = rid[1]]          \* the copied state files carry the records
        /\ copied' = TRUE
        /\ UNCHANGED <<alt, prim, issued, ops, pend>>

Detach(d) == /\ ops < MaxOps /\ Visible(d) /\ d \notin Locked
             /\ vis' = [vis EXCEPT ![d] = "none"] /\ ops' = ops + 1
             /\ UNCHANGED <<orig, alt, prim, wit, copied, issued, rid, pend>>
Attach(d) == /\ ops < MaxOps /\ vis[d] # "orig" /\ orig[d] # None /\ d \notin Locked
             /\ vis' = [vis EXCEPT ![d] = "orig"] /\ ops' = ops + 1
             /\ UNCHANGED <<orig, alt, prim, wit, copied, issued, rid, pend>>
RecreateDir(d) == /\ Recreate /\ ops < MaxOps /\ vis[d] = "none" /\ orig[d] # None
                  /\ alt' = [alt EXCEPT ![d] = None] /\ vis' = [vis EXCEPT ![d] = "alt"] /\ ops' = ops + 1
                  /\ UNCHANGED <<orig, prim, wit, copied, issued, rid, pend>>
\* The reviewer's mutant: a medium mounted over the path hides a copy of its directory (once
\* per path), and an unmount shows it.
ShadowCopy(d) == /\ Shadow /\ ops < MaxOps /\ vis[d] = "orig" /\ alt[d] = None /\ orig[d].k = "state"
                 /\ alt' = [alt EXCEPT ![d] = orig[d]] /\ ops' = ops + 1
                 /\ UNCHANGED <<orig, vis, prim, wit, copied, issued, rid, pend>>
Reveal(d) == /\ Shadow /\ ops < MaxOps /\ vis[d] = "none" /\ alt[d] # None
             /\ vis' = [vis EXCEPT ![d] = "alt"] /\ ops' = ops + 1
             /\ UNCHANGED <<orig, alt, prim, wit, copied, issued, rid, pend>>
Reconfig(s, W) == /\ ops < MaxOps /\ pend = NoPend /\ s \in Stores /\ W # {} /\ prim[s] \notin W /\ W # wit[s]
                  /\ wit' = [wit EXCEPT ![s] = W] /\ ops' = ops + 1
                  /\ UNCHANGED <<orig, alt, vis, prim, copied, issued, rid, pend>>

\* Every directory the open reads that holds a state: the configured replicas and the visible
\* retired ones.  Former primaries are recorded in the states (format v3) and merged.
Read(s, Ret) == Cfg(s) \cup {r \in Ret : Visible(r) /\ View(r).k = "state"}
Prims(s, Ret) == UNION {View(d).prims : d \in Read(s, Ret)}

\* The open's checks on store s with retire set Ret (Dest retired as destroyed).
Ok(s, Ret, Dest) ==
    LET C == Cfg(s)
        Rec == UNION {View(d).rec : d \in C}
    IN /\ s \in Stores
       /\ \A d \in C : Visible(d) /\ View(d).k = "state"
       /\ (AMonoAll \/ s = 1) => \A d \in wit[s] : vis[d] = "orig"   \* A-MONO: no witness shows an older copy
       /\ Ret \subseteq Rec \ C /\ Rec \ C \subseteq Ret
       /\ Ret # {} => \E x \in wit[s] : x \in Rec /\ x \notin Prims(s, Ret)   \* R2, former-primary rule
       /\ RuleA => \A r \in Ret : Visible(r)
       /\ Dest \subseteq Ret /\ (Dest # {} => Destroyed)
       /\ RuleB => \A r \in Ret \ Dest : View(r).k \in {"state", "tomb"}
       /\ \A r \in Dest : View(r).k = "none"
       /\ RuleId => \A r \in Ret \ Dest : rid[s][r] = vis[r]       \* R13 fix

\* The merge is made when the replicas are read, at the check (the retired replicas' states
\* included, second review A2).
Merged(s, Ret) ==
    LET merged == {View(d).next : d \in Cfg(s)} \cup {View(d).next : d \in {r \in Ret : Visible(r) /\ View(r).k = "state"}}
    IN CHOOSE m \in merged : \A x \in merged : x <= m

\* The writes, after the checks: one signature at the merged next, configured replicas
\* rewritten, each retired path that shows a directory gets a tombstone in it (whichever
\* directory that is now).
Effects(s, Ret, n, pr) ==
    LET C == Cfg(s)
        marked == {r \in Ret : Visible(r)}
    IN /\ n < Leaves
       /\ issued' = [issued EXCEPT ![n] = @ + 1]
       /\ orig' = [d \in Paths |-> IF vis[d] = "orig" /\ d \in C THEN St(n + 1, C, pr \cup {prim[s]})
                                   ELSE IF vis[d] = "orig" /\ d \in marked THEN Tomb ELSE orig[d]]
       /\ alt' = [d \in Paths |-> IF vis[d] = "alt" /\ d \in C THEN St(n + 1, C, pr \cup {prim[s]})
                                  ELSE IF vis[d] = "alt" /\ d \in marked THEN Tomb ELSE alt[d]]
       /\ rid' = [rid EXCEPT ![s] = [d \in Paths |->
                    IF d \in C /\ (rid[s][d] = "unset" \/ Refresh) THEN vis[d] ELSE rid[s][d]]]

\* An open that retires nothing has no window (Sign even with Split).
Sign(s, Ret, Dest) == /\ (~Split \/ Ret = {}) /\ pend = NoPend /\ Ok(s, Ret, Dest) /\ Effects(s, Ret, Merged(s, Ret), Prims(s, Ret))
                      /\ UNCHANGED <<vis, prim, wit, copied, ops, pend>>
Check(s, Ret, Dest) == /\ Split /\ pend = NoPend /\ Ret # {} /\ Ok(s, Ret, Dest)
                       /\ pend' = [s |-> s, ret |-> Ret, at |-> [r \in Ret |-> vis[r]], n |-> Merged(s, Ret),
                                    pr |-> Prims(s, Ret)]
                       /\ UNCHANGED <<orig, alt, vis, prim, wit, copied, issued, ops, rid>>
\* A tombstone write to a path that shows no directory fails: the open returns an error before
\* the new replica set is written (Abort).  With RuleHandle it also aborts unless every retired
\* path still shows the directory that was checked.
CanCommit == /\ \A r \in pend.ret : Visible(r)
             /\ RuleHandle => \A r \in pend.ret : vis[r] = pend.at[r]
Commit == /\ pend # NoPend /\ CanCommit /\ Effects(pend.s, pend.ret, pend.n, pend.pr)
          /\ pend' = NoPend /\ UNCHANGED <<vis, prim, wit, copied, ops>>
Abort == /\ pend # NoPend /\ ~CanCommit /\ pend' = NoPend
         /\ UNCHANGED <<orig, alt, vis, prim, wit, copied, issued, ops, rid>>

Next == \/ Copy
        \/ \E d \in Paths : Detach(d) \/ Attach(d) \/ RecreateDir(d) \/ ShadowCopy(d) \/ Reveal(d)
        \/ \E s \in {1, 2}, W \in SUBSET Paths : Reconfig(s, W)
        \/ \E s \in {1, 2}, Ret \in SUBSET Paths, Dest \in SUBSET Paths : Sign(s, Ret, Dest) \/ Check(s, Ret, Dest)
        \/ Commit \/ Abort

Spec == Init /\ [][Next]_vars

TypeOK == /\ vis \in [Paths -> {"orig", "alt", "none"}] /\ ops \in 0 .. MaxOps
          /\ issued \in [0 .. Leaves - 1 -> Nat] /\ copied \in BOOLEAN
          /\ \A s \in {1, 2} : rid[s] \in [Paths -> {"orig", "alt", "unset"}]

NoFork == \A l \in 0 .. Leaves - 1 : issued[l] <= 1

Can_Moved == ~(orig["p"] = Tomb /\ orig["w"] = Tomb /\ copied /\ orig["p2"].k = "state" /\ orig["p2"].next >= 2)
=============================================================================
