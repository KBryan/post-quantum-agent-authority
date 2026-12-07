---------------------------- MODULE RecoveryDrec ----------------------------
(***************************************************************************)
(* Phase 8, G5 option 3 (docs/phase8-g5-option3-design.md): the recovery   *)
(* path of PqaaFrameAccountR / RB verifies a digest Drec that leaves out   *)
(* the nonce and the fees (bounded by a signed cap) and names the          *)
(* operational tree being retired (slot 0).                                *)
(*                                                                         *)
(* RecoveryRace.tla (PR #56) models today's message only; RotationBind.tla *)
(* (PR #58) has the nonce-free message but no fee re-bids, no replay by    *)
(* third parties and a single rotation.  This module adds those, and is    *)
(* separate so that no recorded result changes.                            *)
(*                                                                         *)
(* Abstraction (one account, one pending transaction per nonce, as in      *)
(* RecoveryRace):                                                          *)
(*  - epoch: rotations landed so far.  Epoch 0's operational tree is held  *)
(*    by the attacker, which can take each of its first OpNonces nonces.   *)
(*    From epoch 1 the owner holds the operational tree (OwnerOp).         *)
(*  - A signed rotation is a record: its recovery leaf q, the epoch it     *)
(*    names (Drec's retired tree), and for today's message the nonce and   *)
(*    the bid it was signed for (nn = {nonce}); nn = {} is nonce-free.     *)
(*  - Anyone may submit any signed rotation that is valid now (Bid): once  *)
(*    broadcast, its bytes are public.  A higher bid replaces the pending  *)
(*    transaction; MaxBids bounds the bids per nonce (for Drec, the bids   *)
(*    up to the cap).                                                      *)
(*  - Valid mirrors the account's VERIFY: q >= floor; today's message only *)
(*    at its nonce and bid; with EpochBound only in the epoch it names.    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS OpNonces,    \* nonces the attacker's (epoch 0) tree serves
          RecLeaves,   \* recovery leaves at or above the floor at the start
          MaxBids,     \* bids per nonce
          MaxSigs,     \* distinct rotations the owner signs in epoch 0
          MaxN,        \* nonce bound (state-space bound only)
          Msg,         \* "canonical" (today) or "nonceFree" (Drec)
          EpochBound   \* Drec names the retired tree (slot 0)

ASSUME /\ OpNonces \in Nat /\ RecLeaves \in Nat /\ MaxBids \in Nat \ {0}
       /\ MaxSigs \in Nat \ {0} /\ MaxN \in Nat /\ Msg \in {"canonical", "nonceFree"}
       /\ EpochBound \in BOOLEAN

Sig == [q : 0 .. RecLeaves, ep : 0 .. MaxSigs, nn : SUBSET (0 .. MaxN), fee : 0 .. MaxBids]
NoSig == [q |-> 0, ep |-> 0, nn |-> {}, fee |-> 0]

VARIABLES n,        \* account nonce
          epoch,    \* rotations landed
          floor,    \* recovery floor (slot 5)
          recNext,  \* the owner's next unused recovery leaf
          sigs,     \* every rotation the owner has signed
          top,      \* pending transaction: [kind |-> "none" | "op" | "rot", s |-> Sig]
          bids,     \* bids at the current nonce
          stale     \* a rotation landed in an epoch other than the one it names

vars == <<n, epoch, floor, recNext, sigs, top, bids, stale>>

Init == /\ n = 0 /\ epoch = 0 /\ floor = 0 /\ recNext = 0 /\ sigs = {}
        /\ top = [kind |-> "none", s |-> NoSig] /\ bids = 0 /\ stale = FALSE

Valid(s) ==
    /\ s.q >= floor
    /\ s.nn \in {{}, {n}}
    /\ s.nn # {} => s.fee = bids
    /\ EpochBound => s.ep = epoch

\* A signature the owner can still get included: Drec's, now or after a re-bid;
\* today's, only at the nonce and bid it was signed for.
Usable(s) ==
    /\ s.q >= floor
    /\ s.nn = {} \/ (s.nn = {n} /\ s.fee = bids)
    /\ EpochBound => s.ep = epoch

\* The owner signs a rotation of the attacker's tree with its next leaf: today
\* one per (nonce, bid); with Drec, only when it holds no usable one (the store
\* re-signs a bound digest with its leaf), and up to MaxSigs different ones.
OwnerSign ==
    /\ epoch = 0 /\ recNext < RecLeaves /\ top.kind # "rot"
    /\ IF Msg = "canonical"
         THEN /\ bids < MaxBids /\ n < MaxN
              /\ sigs' = sigs \cup {[q |-> recNext, ep |-> 0, nn |-> {n}, fee |-> bids]}
         ELSE /\ ~\E s \in sigs : Usable(s)
              /\ sigs' = sigs \cup {[q |-> recNext, ep |-> 0, nn |-> {}, fee |-> 0]}
    /\ recNext' = recNext + 1
    /\ UNCHANGED <<n, epoch, floor, top, bids, stale>>

\* Another, different rotation of the same tree (another sponsor or new key):
\* the stale-rotation scenario.  Not done by an owner that needs only one.
OwnerSignAnother ==
    /\ Msg = "nonceFree" /\ epoch = 0 /\ recNext < RecLeaves /\ Cardinality(sigs) < MaxSigs
    /\ \E s \in sigs : Usable(s)
    /\ sigs' = sigs \cup {[q |-> recNext, ep |-> 0, nn |-> {}, fee |-> 0]}
    /\ recNext' = recNext + 1
    /\ UNCHANGED <<n, epoch, floor, top, bids, stale>>

\* Anyone submits a valid signed rotation, as a first bid or to outbid.
Bid(s) ==
    /\ s \in sigs /\ Valid(s) /\ n < MaxN
    /\ top.kind # "rot" /\ bids < MaxBids
    /\ top' = [kind |-> "rot", s |-> s] /\ bids' = bids + 1
    /\ UNCHANGED <<n, epoch, floor, recNext, sigs, stale>>

\* The attacker takes the nonce, or outbids the pending rotation, while its
\* tree serves it.
AttackerBid ==
    /\ epoch = 0 /\ n < OpNonces /\ n < MaxN /\ top.kind # "op"
    /\ top' = [kind |-> "op", s |-> NoSig]
    /\ UNCHANGED <<n, epoch, floor, recNext, sigs, bids, stale>>

\* After a rotation the owner operates the account.
OwnerOp ==
    /\ epoch >= 1 /\ n < MaxN /\ top.kind = "none"
    /\ top' = [kind |-> "op", s |-> NoSig]
    /\ UNCHANGED <<n, epoch, floor, recNext, sigs, bids, stale>>

\* The builder includes the pending transaction; VERIFY ran on the same state.
IncludeTop ==
    /\ top.kind # "none"
    /\ n' = n + 1 /\ bids' = 0 /\ top' = [kind |-> "none", s |-> NoSig]
    /\ IF top.kind = "rot"
         THEN /\ epoch' = epoch + 1 /\ floor' = top.s.q + 1
              /\ stale' = (stale \/ top.s.ep # epoch)
         ELSE UNCHANGED <<epoch, floor, stale>>
    /\ UNCHANGED <<recNext, sigs>>

Next == OwnerSign \/ OwnerSignAnother \/ (\E s \in sigs : Bid(s)) \/ AttackerBid
        \/ OwnerOp \/ IncludeTop

Spec == Init /\ [][Next]_vars
\* The owner signs when it needs to and bids its rotations; a pending transaction
\* is eventually included.  The attacker, and third parties, are unconstrained.
LiveSpec == Spec /\ WF_vars(OwnerSign) /\ WF_vars(\E s \in sigs : Bid(s)) /\ WF_vars(IncludeTop)

TypeOK ==
    /\ n \in 0 .. MaxN /\ epoch \in 0 .. MaxSigs /\ floor \in 0 .. RecLeaves
    /\ recNext \in 0 .. RecLeaves /\ sigs \subseteq Sig /\ bids \in 0 .. MaxBids
    /\ top.kind \in {"none", "op", "rot"} /\ top.s \in Sig \cup {NoSig} /\ stale \in BOOLEAN

\* AP6's RecoveryUsable: until the account has rotated, the owner can still get a
\* rotation in: a leaf left, a rotation pending, or a signed one still usable.
RecoveryUsable ==
    epoch >= 1 \/ top.kind = "rot" \/ recNext < RecLeaves \/ \E s \in sigs : Usable(s)

\* G5 option 3's claim: recovery costs one leaf, however many nonces the attacker takes.
OneRecoveryLeaf == recNext <= MaxSigs

\* Every rotation that lands retires the tree its signer named.
NoStaleRotation == ~stale

\* Canary (expected violated): a rotation signed with the first leaf lands after the
\* attacker has taken every nonce its tree serves.  Shows the race is exercised.
Can_LateOneLeafRotation == ~(epoch >= 1 /\ floor = 1 /\ n > OpNonces)

\* AP6Live: recovery eventually succeeds.
Progress == <>(epoch >= 1)
=============================================================================
