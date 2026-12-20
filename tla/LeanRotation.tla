----------------------------- MODULE LeanRotation -----------------------------
(***************************************************************************)
(* PqaaLeanAccount's rotation (docs/sponsor-sent-rotation-design.md).      *)
(* The recovery key signs <new key, epoch, deadline>; anyone can submit it *)
(* any number of times.  A chain is the sequence of rotations applied.     *)
(*                                                                         *)
(* The thief holds every operational key that was ever installed, and      *)
(* submits whatever the rules accept.                                      *)
(*                                                                         *)
(* Bind, what a signature is valid for: "epoch" the account's epoch, "key" *)
(* the current operational key (control), "none" (control).                *)
(* UseDeadline: the account refuses a rotation after its deadline.         *)
(* OpRotates: the operational key can also rotate (control).               *)
(* OwnerWaits, when the owner signs again at the same epoch: "final" once  *)
(* a final block is past the deadline, "head" once the head is (control),  *)
(* "no" at any time (control).                                             *)
(* Time is in blocks; a block at time t can be replaced until t is final.  *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Keys, MaxSigs, MaxTime, Life, MaxReorgs, Bind, UseDeadline, OpRotates, OwnerWaits

ASSUME Bind \in {"epoch", "key", "none"} /\ OwnerWaits \in {"final", "head", "no"}
ASSUME UseDeadline \in BOOLEAN /\ OpRotates \in BOOLEAN

VARIABLES
    sigs,     \* sequence of signed rotations [new, epoch, cur, deadline]; the index identifies a signature
    chain,    \* sequence of applied rotations [id, new, at]; id 0 is one signed by an operational key
    dropped,  \* signatures the owner has given up and replaced
    time, final, reorgs

vars == <<sigs, chain, dropped, time, final, reorgs>>

K0 == CHOOSE k \in Keys : TRUE
Epoch == Len(chain) + 1
Cur == IF chain = <<>> THEN K0 ELSE chain[Len(chain)].new

Init == sigs = <<>> /\ chain = <<>> /\ dropped = {} /\ time = 0 /\ final = 0 /\ reorgs = 0

\* Signatures that could still land, as the owner sees it at the head.
Open == {i \in 1 .. Len(sigs) : sigs[i].epoch = Epoch /\ i \notin dropped}
Expired(i) == CASE OwnerWaits = "final" -> final > sigs[i].deadline
                [] OwnerWaits = "head"  -> time > sigs[i].deadline
                [] OTHER                -> TRUE

\* The owner signs for the next epoch only when the rotations before it are final.
Sign(k) ==
    /\ Len(sigs) < MaxSigs /\ k # Cur
    /\ \A i \in 1 .. Len(chain) : chain[i].at <= final
    /\ \A i \in Open : Expired(i)
    /\ sigs' = Append(sigs, [new |-> k, epoch |-> Epoch, cur |-> Cur, deadline |-> time + Life])
    /\ dropped' = dropped \cup Open
    /\ UNCHANGED <<chain, time, final, reorgs>>

Accepts(s) ==
    /\ UseDeadline => time <= s.deadline
    /\ CASE Bind = "epoch" -> s.epoch = Epoch [] Bind = "key" -> s.cur = Cur [] OTHER -> TRUE

Submit(i) ==
    /\ Accepts(sigs[i]) /\ Len(chain) < MaxSigs + 1
    /\ chain' = Append(chain, [id |-> i, new |-> sigs[i].new, at |-> time])
    /\ UNCHANGED <<sigs, dropped, time, final, reorgs>>

ThiefRotates(k) ==
    /\ OpRotates /\ k # Cur /\ Len(chain) < MaxSigs + 1
    /\ chain' = Append(chain, [id |-> 0, new |-> k, at |-> time])
    /\ UNCHANGED <<sigs, dropped, time, final, reorgs>>

Tick == time < MaxTime /\ time' = time + 1 /\ UNCHANGED <<sigs, chain, dropped, final, reorgs>>
Finalize == final < time /\ final' = final + 1 /\ UNCHANGED <<sigs, chain, dropped, time, reorgs>>

\* Back to a block at t, not before the final one. Signatures are not forgotten.
Reorg(t) ==
    /\ reorgs < MaxReorgs /\ final <= t /\ t < time
    /\ time' = t /\ reorgs' = reorgs + 1
    /\ chain' = SelectSeq(chain, LAMBDA r : r.at <= t)
    /\ UNCHANGED <<sigs, dropped, final>>

Next == \/ \E k \in Keys : Sign(k) \/ ThiefRotates(k)
        \/ \E i \in 1 .. Len(sigs) : Submit(i)
        \/ Tick \/ Finalize
        \/ \E t \in 0 .. MaxTime : Reorg(t)

Spec == Init /\ [][Next]_vars

TypeOK == time \in 0 .. MaxTime /\ final \in 0 .. time /\ reorgs \in 0 .. MaxReorgs /\ dropped \subseteq 1 .. Len(sigs)

\* Every rotation on the chain was signed by the recovery key.
OnlyRecovery == \A i \in 1 .. Len(chain) : chain[i].id # 0
\* No signature is used twice on one chain.
NoReplay == \A i, j \in 1 .. Len(chain) : (chain[i].id = chain[j].id /\ chain[i].id # 0) => i = j
\* A signature the owner gave up is never the one that installed the current key.
NoDiscarded == chain # <<>> => chain[Len(chain)].id \notin dropped
\* The thief cannot cancel: a signature for this epoch, in time, is accepted, whatever was submitted before.
NotCancelled == \A i \in 1 .. Len(sigs) :
    (time <= sigs[i].deadline /\ ~ \E j \in 1 .. Len(chain) : chain[j].id # 0 /\ sigs[chain[j].id].epoch >= sigs[i].epoch)
        => Accepts(sigs[i])
\* Canaries: expected to be violated, so the interesting states are reached.
NeverTwo == Len(chain) < 2
NeverReturns == ~(Len(chain) >= 2 /\ Cur = K0)
=============================================================================
