---------------------------- MODULE RotationBindFrom ----------------------------
(***************************************************************************)
(* Phase 8 stage 2, review finding R3 (docs/phase8-r3-design.md): where   *)
(* the new operational key's n0 comes from.  RotationBind.tla binds       *)
(* startNonce to the chain's n0 by assumption; here the value comes from  *)
(* a source (BindFrom):                                                   *)
(*                                                                         *)
(*  "operator"    today: the first frame-sign --n0 N binds N.  The        *)
(*                operator may pass n0 or the rotation's own nonce        *)
(*                (n0 - 1, the review's off-by-one).                       *)
(*  "rotationTx"  the review's first suggestion: n0 = the nonce of the    *)
(*                rotation transaction the recovery key signed, + 1.       *)
(*  "log"         the design's option A: n0 from the Rotated event that   *)
(*                installed this key (its n0 topic), i.e. where the       *)
(*                rotation landed.                                         *)
(*                                                                         *)
(* RotationBind's actions are reused unchanged; BindStart is replaced by  *)
(* BindFromSource, which binds once (the signer binds in the same durable *)
(* write as the first leaf and never rebinds), and SignRecovery records   *)
(* the nonce the signed rotation transaction carries.  n0 + 1 is not      *)
(* modelled: the signer refuses nonce n0 under it without binding.        *)
(***************************************************************************)
EXTENDS RotationBind

CONSTANT BindFrom
ASSUME BindFrom \in {"operator", "rotationTx", "log"}

VARIABLE recNonce   \* the nonce in the last rotation transaction the recovery key signed

allVars == <<vars, recNonce>>

InitF == Init /\ recNonce = 0

SignRecoveryF == SignRecovery /\ recNonce' = nonce

Candidates ==
    CASE BindFrom = "operator"   -> {n0 - 1, n0}
      [] BindFrom = "rotationTx" -> {recNonce + 1}
      [] BindFrom = "log"        -> {n0}

BindFromSource ==
    /\ landed /\ ~bound /\ next = 0 /\ Bind = "late"
    /\ \E v \in Candidates : start' = v
    /\ bound' = TRUE
    /\ UNCHANGED <<nonce, landed, n0, recUsed, recAt, recAny, next, sigs, pending, drops, recNonce>>

Same(A) == A /\ UNCHANGED recNonce

NextF == SignRecoveryF \/ BindFromSource
         \/ Same(AttackerTakes) \/ Same(Land) \/ Same(SignOp) \/ Same(Include) \/ Same(Reject) \/ Same(Drop)

SpecF == InitF /\ [][NextF]_allVars

LiveSpecF == SpecF /\ WF_allVars(SignRecoveryF) /\ WF_allVars(Same(Land)) /\ WF_allVars(BindFromSource)
                   /\ WF_allVars(Same(SignOp)) /\ WF_allVars(Same(Include)) /\ WF_allVars(Same(Reject))
=============================================================================
