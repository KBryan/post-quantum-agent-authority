---------------------------- MODULE RecoveryRace ----------------------------
(***************************************************************************)
(* Phase 8, finding G5: an attacker holding the operational key races the *)
(* owner's recovery rotations of a PqaaFrameAccountR (frame/ROTATION.md).  *)
(*                                                                         *)
(* FrameSigner.tla cannot reach G5: it has no budget of recovery leaves    *)
(* (rotations rest on C3, RotTx has q = 0), and its adversary never holds  *)
(* the active tree.  This module models only what G5 needs, and is         *)
(* separate so that no recorded FrameSigner result changes.                *)
(*                                                                         *)
(* Abstraction (one account, one pending transaction per nonce):           *)
(*  - n: the account nonce.  The attacker's tree serves OpNonces nonces    *)
(*    (2^h_op / K - (n - n0) at the start); at n >= OpNonces it can no     *)
(*    longer sign an admissible operational transaction.                   *)
(*  - The owner holds RecLeaves recovery leaves (2^h_R - floor).  Every    *)
(*    rotation the owner signs uses a new leaf: its message commits to the *)
(*    nonce and the fees, and the key store never signs a leaf twice.      *)
(*  - top: the transaction for nonce n the builder will include, "none",   *)
(*    "rot" (the owner's rotation) or "op" (the attacker's).  A higher bid *)
(*    replaces the pending one (shown on Nethermind, nethermind_g5.py      *)
(*    race).  The attacker bids for free: it reuses its own leaf.          *)
(*  - The owner bids at most MaxBids times per nonce (1: never re-bids).   *)
(*  - The builder is adversarial in timing only: it includes top at some   *)
(*    point (IncludeTop), and the attacker may outbid before that.         *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS OpNonces,   \* nonces the attacker's operational tree still serves
          RecLeaves,  \* recovery leaves at or above the floor
          MaxBids     \* owner bids per nonce (1 = no re-bid)

ASSUME OpNonces \in Nat /\ RecLeaves \in Nat /\ MaxBids \in Nat \ {0}

VARIABLES n,        \* account nonce
          recUsed,  \* recovery leaves the owner has signed with
          bids,     \* owner bids at the current nonce
          top,      \* pending transaction for nonce n: "none" | "rot" | "op"
          rotated   \* a rotation was included: recovery succeeded

vars == <<n, recUsed, bids, top, rotated>>

Init == n = 0 /\ recUsed = 0 /\ bids = 0 /\ top = "none" /\ rotated = FALSE

\* The owner signs a rotation for nonce n with its next recovery leaf, as the
\* first bid or to outbid a pending attacker transaction.
OwnerBid ==
    /\ ~rotated /\ recUsed < RecLeaves /\ bids < MaxBids
    /\ top \in {"none", "op"}
    /\ top' = "rot" /\ recUsed' = recUsed + 1 /\ bids' = bids + 1
    /\ UNCHANGED <<n, rotated>>

\* The attacker outbids the pending rotation with an operational transaction
\* at the same nonce, if its tree still has a window for n.
AttackerBid ==
    /\ ~rotated /\ n < OpNonces /\ top = "rot"
    /\ top' = "op"
    /\ UNCHANGED <<n, recUsed, bids, rotated>>

\* The builder includes the pending transaction; nonce n is consumed.
IncludeTop ==
    /\ top # "none"
    /\ n' = n + 1 /\ bids' = 0 /\ top' = "none"
    /\ rotated' = (top = "rot")
    /\ UNCHANGED recUsed

Next == OwnerBid \/ AttackerBid \/ IncludeTop

Spec == Init /\ [][Next]_vars
\* The owner keeps trying while it has leaves; a pending transaction is
\* eventually included.  The attacker is not constrained.
LiveSpec == Spec /\ WF_vars(OwnerBid) /\ WF_vars(IncludeTop)

TypeOK ==
    /\ n \in 0 .. OpNonces + 1 /\ recUsed \in 0 .. RecLeaves /\ bids \in 0 .. MaxBids
    /\ top \in {"none", "rot", "op"} /\ rotated \in BOOLEAN

\* AP6's RecoveryUsable, as a safety property: until the account has rotated,
\* the owner still has a recovery leaf or a rotation pending.
RecoveryUsable == rotated \/ top = "rot" \/ recUsed < RecLeaves

\* AP6Live for this race: recovery eventually succeeds.
Progress == <>rotated
=============================================================================
