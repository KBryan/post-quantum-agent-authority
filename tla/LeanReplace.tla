------------------------------ MODULE LeanReplace ------------------------------
(***************************************************************************)
(* `pqaa-lean sign --replace` (docs/lean-recovery-signer.md): the owner    *)
(* signs a rotation to a new key while earlier signatures can still land,  *)
(* and while the account's last rotation may not be final.                 *)
(*                                                                         *)
(* It signs the new key for every epoch from First to Last:                *)
(*   First "final" the epoch in the final block; "head" (control).         *)
(*   Last  "next" one past the last epoch of any live signature for        *)
(*         another key; "same" that epoch itself (control); "head" the     *)
(*         head's epoch only (control).                                    *)
(* Outlive: the new deadline is no earlier than that of any live           *)
(* signature for another key.  FALSE is a control.                         *)
(*                                                                         *)
(* Anyone submits any signature at any time.  The owner signs from a state *)
(* fetched earlier (`snap`).  Time is in blocks; a block at time t can be  *)
(* replaced until t is final.  The account accepts as PqaaLeanAccount      *)
(* does: the signature's epoch is the account's, and the deadline has not  *)
(* passed (see LeanRotation.tla).                                          *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Keys, MaxSigns, MaxTime, Life, MaxReorgs, First, Last, Outlive

VARIABLES sigs, chain, want, until, signs, snap, time, final, reorgs
vars == <<sigs, chain, want, until, signs, snap, time, final, reorgs>>

K0 == CHOOSE k \in Keys : TRUE
Max(S) == CHOOSE x \in S : \A y \in S : y <= x
EpochAt(t) == 1 + Len(SelectSeq(chain, LAMBDA r : r.at <= t))
Epoch == Len(chain) + 1
Cur == IF chain = <<>> THEN K0 ELSE chain[Len(chain)].new
Now == [finalTime |-> final, finalEpoch |-> EpochAt(final), epoch |-> Epoch]

Init == /\ sigs = {} /\ chain = <<>> /\ want = K0 /\ until = 0 /\ signs = 0
        /\ time = 0 /\ final = 0 /\ reorgs = 0 /\ snap = Now

Fetch == snap # Now /\ snap' = Now /\ UNCHANGED <<sigs, chain, want, until, signs, time, final, reorgs>>

\* Signatures for other keys than k that can still land, as the snapshot tells.
Others(k) == {s \in sigs : s.new # k /\ s.epoch >= snap.finalEpoch /\ snap.finalTime <= s.deadline}

Replace(k) ==
    LET o  == Others(k)
        lo == IF First = "final" THEN snap.finalEpoch ELSE snap.epoch
        hi == Max({snap.epoch} \cup
                  CASE Last = "next" -> {s.epoch + 1 : s \in o}
                    [] Last = "same" -> {s.epoch : s \in o}
                    [] OTHER         -> {})
        dl == Max({time + Life} \cup IF Outlive THEN {s.deadline : s \in o} ELSE {})
    IN /\ signs < MaxSigns /\ k # want
       /\ sigs' = sigs \cup {[new |-> k, epoch |-> x, deadline |-> dl] : x \in lo .. hi}
       /\ want' = k /\ until' = dl /\ signs' = signs + 1
       /\ UNCHANGED <<chain, snap, time, final, reorgs>>

Live(s) == s.epoch = Epoch /\ time <= s.deadline
Submit(s) == /\ Live(s)
             /\ chain' = Append(chain, [new |-> s.new, at |-> time])
             /\ UNCHANGED <<sigs, want, until, signs, snap, time, final, reorgs>>

Tick == time < MaxTime /\ time' = time + 1 /\ UNCHANGED <<sigs, chain, want, until, signs, snap, final, reorgs>>
Finalize == final < time /\ final' = final + 1 /\ UNCHANGED <<sigs, chain, want, until, signs, snap, time, reorgs>>
Reorg(t) == /\ reorgs < MaxReorgs /\ final <= t /\ t < time
            /\ time' = t /\ reorgs' = reorgs + 1
            /\ chain' = SelectSeq(chain, LAMBDA r : r.at <= t)
            /\ UNCHANGED <<sigs, want, until, signs, snap, final>>

Next == \/ Fetch \/ Tick \/ Finalize
        \/ \E k \in Keys : Replace(k)
        \/ \E s \in sigs : Submit(s)
        \/ \E t \in 0 .. MaxTime : Reorg(t)
Spec == Init /\ [][Next]_vars

TypeOK == time \in 0 .. MaxTime /\ final \in 0 .. time /\ want \in Keys

\* A signature for another key that can land now or later on this chain.
Threat == \E s \in sigs : s.new # want /\ s.epoch >= Epoch /\ time <= s.deadline
\* As long as another key could still be installed, the owner can act: a signature for the
\* newest key is good at the account's epoch.
Covered == Threat => \E s \in sigs : s.new = want /\ Live(s)
\* The same while another key is installed, until the newest signatures expire (`until`).
CanFinish == (signs > 0 /\ Cur # want /\ time <= until)
                => \E s \in sigs : s.new = want /\ Live(s)
\* Canary: the newest key is displaced by an older signature. Expected to be reached.
NeverDisplaced == ~(Len(chain) >= 2 /\ chain[Len(chain) - 1].new = want /\ Cur # want)
=============================================================================
