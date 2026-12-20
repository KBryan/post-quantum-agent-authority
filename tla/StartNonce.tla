------------------------------ MODULE StartNonce ------------------------------
(***************************************************************************)
(* A rotation sent by a sponsor (frame/results/sponsor-sender).  It does   *)
(* not use the account's nonce, and no opcode lets the account read that   *)
(* nonce, so the recovery key signs n0, the first nonce of the new tree,   *)
(* before it knows where the rotation lands.                               *)
(*                                                                         *)
(* An operational transaction at nonce n needs a leaf in                   *)
(* [K(n - n0), K(n - n0) + K), with n >= n0.  The thief (the holder of the *)
(* old key) can take nonces until the rotation lands, but the old tree has *)
(* windows only for nonces below OldEnd.                                   *)
(*                                                                         *)
(* Rule, the n0 the owner signs: "final" the finalized nonce, "head" the   *)
(* nonce at the head, "next" the head's nonce + 1 (right for a rotation    *)
(* that uses the nonce, as PqaaFrameAccountR's does).                      *)
(* WaitFinal: the new key signs only once the rotation is final.           *)
(* One rotation, one signed n0.  Fees and the mempool are not modelled.    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS K, OldEnd, NewCap, Final0, Head0, Rule, WaitFinal, MaxReorgs, MaxOps

ASSUME K \in Nat \ {0} /\ NewCap \in Nat \ {0} /\ MaxReorgs \in Nat /\ MaxOps \in Nat \ {0}
ASSUME Final0 \in Nat /\ Final0 <= Head0 /\ Head0 <= OldEnd
ASSUME Rule \in {"final", "head", "next"} /\ WaitFinal \in BOOLEAN

VARIABLES
    nonce,    \* the account's nonce at the head
    signed,   \* the recovery key has signed
    s,        \* the n0 it signed
    landed,   \* the rotation is included at the head
    landAt,   \* the account's nonce where it landed
    final,    \* the rotation is final: no reorg reaches below it
    next,     \* the new key's next leaf; never decreases, also across a reorg
    sigs,     \* the new key's signatures: <<leaf, sequence number>>
    reorgs

vars == <<nonce, signed, s, landed, landAt, final, next, sigs, reorgs>>

Init ==
    /\ nonce = Head0 /\ signed = FALSE /\ s = 0 /\ landed = FALSE /\ landAt = 0
    /\ final = FALSE /\ next = 0 /\ sigs = {} /\ reorgs = 0

Sign ==
    /\ ~signed /\ signed' = TRUE
    /\ s' = CASE Rule = "final" -> Final0 [] Rule = "head" -> nonce [] Rule = "next" -> nonce + 1
    /\ UNCHANGED <<nonce, landed, landAt, final, next, sigs, reorgs>>

ThiefTakes ==
    /\ ~landed /\ nonce < OldEnd /\ nonce' = nonce + 1
    /\ UNCHANGED <<signed, s, landed, landAt, final, next, sigs, reorgs>>

Land ==
    /\ signed /\ ~landed /\ landed' = TRUE /\ landAt' = nonce
    /\ UNCHANGED <<nonce, signed, s, final, next, sigs, reorgs>>

Finalize ==
    /\ landed /\ ~final /\ final' = TRUE
    /\ UNCHANGED <<nonce, signed, s, landed, landAt, next, sigs, reorgs>>

\* Back to a state before the rotation.  The same signature can land again.
Reorg ==
    /\ ~final /\ reorgs < MaxReorgs /\ reorgs' = reorgs + 1
    /\ nonce' \in Final0 .. (IF landed THEN landAt ELSE nonce)
    /\ landed' = FALSE /\ landAt' = 0
    /\ UNCHANGED <<signed, s, final, next, sigs>>

\* The new key signs at the current nonce and the transaction is included.
Lo == K * (nonce - s)
Operate ==
    /\ landed /\ (WaitFinal => final) /\ Cardinality(sigs) < MaxOps
    /\ nonce >= s /\ nonce - s < NewCap
    /\ LET l == IF next > Lo THEN next ELSE Lo
       IN /\ l < Lo + K
          /\ sigs' = sigs \cup {<<l, Cardinality(sigs)>>} /\ next' = l + 1
    /\ nonce' = nonce + 1
    /\ UNCHANGED <<signed, s, landed, landAt, final, reorgs>>

Next == Sign \/ ThiefTakes \/ Land \/ Finalize \/ Reorg \/ Operate

\* The thief and reorgs are not fair: they are bounded by OldEnd and MaxReorgs.
Spec == Init /\ [][Next]_vars /\ WF_vars(Sign) /\ WF_vars(Land) /\ WF_vars(Finalize) /\ WF_vars(Operate)

TypeOK ==
    /\ nonce \in Nat /\ s \in Nat /\ landAt \in Nat /\ next \in Nat /\ reorgs \in 0 .. MaxReorgs
    /\ {signed, landed, final} \subseteq BOOLEAN /\ sigs \subseteq (Nat \X Nat)

OneTimeUse == \A a, b \in sigs : a[1] = b[1] => a = b

\* Only the new key can advance the nonce once the rotation lands, so a nonce below n0 stays there.
NotLocked == landed => landAt >= s
\* The thief has not used up the new tree before it lands.
NotExhausted == landed => landAt < s + NewCap
\* The new key gets a transaction included.
Usable == <>(final /\ nonce > landAt)
=============================================================================
