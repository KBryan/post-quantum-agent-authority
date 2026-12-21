----------------------------- MODULE ClaimRotation -----------------------------
(***************************************************************************)
(* PqaaClaimAccountR's rotation (docs/sponsor-sent-rotation-lms-alternative *)
(* .md §3.3, frame/yul/claim_account_r.yul).  The recovery key signs       *)
(* <new tree, slot 0, n0, deadline>; anyone can submit it any number of    *)
(* times.  A chain is the sequence of rotations applied.  Built on         *)
(* LeanRotation.tla, with slot 0 in place of the epoch, the account's      *)
(* refusal of the current and retired trees, and n0.                       *)
(*                                                                         *)
(* BindSlot0: the digest holds slot 0, the tree being replaced (control:   *)
(* FALSE).  UseDeadline: the account refuses a rotation after its deadline *)
(* (control: FALSE).  RefuseRetired: it refuses the current tree and every *)
(* retired one (control: FALSE).  MonoN0: it also requires n0 >= the       *)
(* current n0, the check §3.3 says must not be added (control: TRUE).      *)
(* The owner may sign any tree but the current one, with n0 = the nonce or *)
(* one too high (a mistake).  OwnerWaits: it signs again at the same slot  *)
(* 0 only once a final block is past the open signatures' deadlines and    *)
(* the rotations before are final; FALSE: at any time.  The thief takes    *)
(* nonces with the first tree; a tree the recovery key installed takes the *)
(* next nonce once nonce >= its n0.  Time is in blocks; a block at time t  *)
(* can be replaced until t is final.  A reorg does not restore the nonce,  *)
(* so the n0 properties are checked with MaxReorgs = 0 (StartNonce.tla     *)
(* models n0 under reorgs).                                                *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Trees, MaxSigs, MaxTime, Life, MaxReorgs, MaxNonce, BindSlot0, UseDeadline, RefuseRetired, MonoN0, OwnerWaits

ASSUME {BindSlot0, UseDeadline, RefuseRetired, MonoN0, OwnerWaits} \subseteq BOOLEAN

VARIABLES
    sigs,     \* sequence of signed rotations [new, base, n0, deadline]; the index identifies a signature
    chain,    \* sequence of applied rotations [id, new, n0, at]
    dropped,  \* signatures the owner has given up and replaced
    nonce,    \* the account's nonce at the head
    time, final, reorgs

vars == <<sigs, chain, dropped, nonce, time, final, reorgs>>

T0 == CHOOSE t \in Trees : TRUE
Cur == IF chain = <<>> THEN T0 ELSE chain[Len(chain)].new
CurN0 == IF chain = <<>> THEN 0 ELSE chain[Len(chain)].n0
\* The trees replaced so far: every one current before Cur.
Retired == IF chain = <<>> THEN {} ELSE {T0} \cup {chain[i].new : i \in 1 .. Len(chain) - 1}

Init == sigs = <<>> /\ chain = <<>> /\ dropped = {} /\ nonce = 0 /\ time = 0 /\ final = 0 /\ reorgs = 0

\* Signatures that could still land, as the owner sees it at the head.
Open == {i \in 1 .. Len(sigs) : sigs[i].base = Cur /\ i \notin dropped}

Sign(t, n0) ==
    /\ Len(sigs) < MaxSigs /\ t # Cur /\ n0 \in {nonce, nonce + 1}
    /\ OwnerWaits => /\ \A i \in 1 .. Len(chain) : chain[i].at <= final
                     /\ \A i \in Open : final > sigs[i].deadline
    /\ sigs' = Append(sigs, [new |-> t, base |-> Cur, n0 |-> n0, deadline |-> time + Life])
    /\ dropped' = dropped \cup Open
    /\ UNCHANGED <<chain, nonce, time, final, reorgs>>

Accepts(s) ==
    /\ UseDeadline => time <= s.deadline
    /\ BindSlot0 => s.base = Cur
    /\ RefuseRetired => s.new \notin Retired \cup {Cur}
    /\ MonoN0 => s.n0 >= CurN0

Submit(i) ==
    /\ Accepts(sigs[i]) /\ Len(chain) < MaxSigs
    /\ chain' = Append(chain, [id |-> i, new |-> sigs[i].new, n0 |-> sigs[i].n0, at |-> time])
    /\ UNCHANGED <<sigs, dropped, nonce, time, final, reorgs>>

\* The thief with the first tree, or the owner with an installed one from its n0 on.
Operate ==
    /\ nonce < MaxNonce /\ (Cur = T0 \/ nonce >= CurN0)
    /\ nonce' = nonce + 1
    /\ UNCHANGED <<sigs, chain, dropped, time, final, reorgs>>

Tick == time < MaxTime /\ time' = time + 1 /\ UNCHANGED <<sigs, chain, dropped, nonce, final, reorgs>>
Finalize == final < time /\ final' = final + 1 /\ UNCHANGED <<sigs, chain, dropped, nonce, time, reorgs>>

Reorg(t) ==
    /\ reorgs < MaxReorgs /\ final <= t /\ t < time
    /\ time' = t /\ reorgs' = reorgs + 1
    /\ chain' = SelectSeq(chain, LAMBDA r : r.at <= t)
    /\ UNCHANGED <<sigs, dropped, nonce, final>>

Next == \/ \E t \in Trees, n \in 0 .. MaxNonce + 1 : Sign(t, n)
        \/ \E i \in 1 .. Len(sigs) : Submit(i)
        \/ Operate \/ Tick \/ Finalize
        \/ \E t \in 0 .. MaxTime : Reorg(t)

Spec == Init /\ [][Next]_vars

TypeOK == time \in 0 .. MaxTime /\ final \in 0 .. time /\ reorgs \in 0 .. MaxReorgs /\ dropped \subseteq 1 .. Len(sigs)
          /\ nonce \in 0 .. MaxNonce

\* No signature is used twice on one chain.
NoReplay == \A i, j \in 1 .. Len(chain) : chain[i].id = chain[j].id => i = j
\* At most one rotation lands per tree replaced: a second signature made while the same tree was current does not land
\* after the first.
OnePerBase == \A i, j \in 1 .. Len(chain) : sigs[chain[i].id].base = sigs[chain[j].id].base => i = j
\* A tree that was replaced never becomes current again.
NoReturn == Cur \notin Retired
\* A signature the owner gave up is never the one that installed the current tree.
NoDiscarded == chain # <<>> => chain[Len(chain)].id \notin dropped
\* A locked account (its tree starts above the nonce, which nothing can then move) can be fixed: a rotation to a fresh tree
\* with n0 = the nonce is accepted, if a fresh tree is left.
Fixable == (Cur # T0 /\ CurN0 > nonce /\ Trees \ (Retired \cup {Cur}) # {}) =>
    \E t \in Trees \ (Retired \cup {Cur}) : Accepts([new |-> t, base |-> Cur, n0 |-> nonce, deadline |-> time])
\* Canaries: expected to be violated, so the interesting states are reached.
NeverLocked == ~(Cur # T0 /\ CurN0 > nonce)
NeverTwo == Len(chain) < 2
=============================================================================
