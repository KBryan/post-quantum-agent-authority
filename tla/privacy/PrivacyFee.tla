------------------------------ MODULE PrivacyFee ------------------------------
(***************************************************************************)
(* Research model (docs/research/fee-path-study.md). The fee path of a     *)
(* roster pseudonym, as a relational property checked by bounded           *)
(* self-composition, like PrivacyCascade.tla.                              *)
(*                                                                         *)
(* Two copies run in lockstep with swapped assignments:                    *)
(*   copy A: s1 -> pseudonym 1, s2 -> pseudonym 2                          *)
(*   copy B: s1 -> pseudonym 2, s2 -> pseudonym 1                          *)
(* Every action is applied to both copies with the same parameters, and   *)
(* ObsEqual says the adversary's observation sequences are equal.         *)
(*                                                                         *)
(* The adversary is the issuer (which bills, publishes the roster and runs *)
(* the relayer) together with every chain observer.                        *)
(*                                                                         *)
(* REGISTRATION IS ABSTRACTED as an ideal roster: once both principals    *)
(* are billed, the roster is published as a set. That is what              *)
(* PrivacyCascade.tla's PCU_Safe_* configurations check, within their own *)
(* bounds, for a cascade with one honest mix. This model adds what happens *)
(* after registration: billing, relaying, quotas and on-chain actions.     *)
(*                                                                         *)
(* Fee path FP1 (issuer relaying, roster-entitled):                        *)
(*   - a request for pseudonym p is served while p's uses this epoch are   *)
(*     below its quota, otherwise refused;                                 *)
(*   - the issuer sees every request, served or refused;                   *)
(*   - chain observers see every served action and its payer.              *)
(*                                                                         *)
(* Knobs (each non-default value is a broken control):                     *)
(*   Billing = "uniform" | "tiered" (s2 buys a second use) | "perAction"   *)
(*   Relay   = "cascade" | "direct" (the issuer sees the requester's       *)
(*             network endpoint, which it also saw when billing)           *)
(*   Payer   = "issuer"  | "owner"  (the principal pays: S16)              *)
(*                                                                         *)
(* Symbolic and possibilistic: identical views, nothing about              *)
(* probabilities. Not a computational proof.                               *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS Billing, Relay, Payer, MaxRequests

ASSUME Billing \in {"uniform", "tiered", "perAction"}
ASSUME Relay \in {"cascade", "direct"}
ASSUME Payer \in {"issuer", "owner"}
ASSUME MaxRequests \in Nat \ {0}

Senders == {"s1", "s2"}
Copies  == {"A", "B"}
Pseudo  == {1, 2}
Assign == [c \in Copies |->
             IF c = "A" THEN [s \in Senders |-> IF s = "s1" THEN 1 ELSE 2]
                        ELSE [s \in Senders |-> IF s = "s1" THEN 2 ELSE 1]]
Owner(c, p) == CHOOSE s \in Senders : Assign[c][s] = p

QuotaOf(s) == IF Billing = "tiered" /\ s = "s2" THEN 2 ELSE 1
\* What billing reveals per principal at application time.
Fee(s) == CASE Billing = "uniform"   -> 1
            [] Billing = "tiered"    -> QuotaOf(s)
            [] Billing = "perAction" -> 0
PayerObs(o) == IF Payer = "owner" THEN o ELSE "issuer"
RelayObs(o) == IF Relay = "direct" THEN o ELSE "cascade"
Charge(o)   == IF Billing = "perAction" THEN o ELSE "none"

VARIABLES billed, published, requests, served, obs
vars == <<billed, published, requests, served, obs>>

TypeOK ==
  /\ billed \subseteq Senders
  /\ published \in BOOLEAN
  /\ requests \in [Pseudo -> 0..MaxRequests]
  /\ served \in [Copies -> [Pseudo -> 0..MaxRequests]]

Init ==
  /\ billed = {}
  /\ published = FALSE
  /\ requests = [p \in Pseudo |-> 0]
  /\ served = [c \in Copies |-> [p \in Pseudo |-> 0]]
  /\ obs = [c \in Copies |-> <<>>]

\* The issuer bills a principal when it applies (identified, by design).
Bill(s) ==
  /\ s \notin billed
  /\ billed' = billed \cup {s}
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"bill", s, Fee(s)>>)]
  /\ UNCHANGED <<published, requests, served>>

\* The ideal roster: published once the batch holds both principals (PA-BATCH).
Publish ==
  /\ ~published
  /\ billed = Senders
  /\ published' = TRUE
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"roster", Pseudo>>)]
  /\ UNCHANGED <<billed, requests, served>>

\* A request for pseudonym p reaches the issuer's relayer. Coupled by pseudonym: the same
\* pseudonym makes the same request in both copies; only its owner differs.
Request(p) ==
  /\ published
  /\ requests[p] < MaxRequests
  /\ requests' = [requests EXCEPT ![p] = @ + 1]
  /\ LET ok(c) == served[c][p] < QuotaOf(Owner(c, p)) IN
       /\ served' = [c \in Copies |-> IF ok(c) THEN [served[c] EXCEPT ![p] = @ + 1] ELSE served[c]]
       /\ obs' = [c \in Copies |->
                    Append(obs[c],
                      IF ok(c)
                      THEN <<"act", p, PayerObs(Owner(c, p)), RelayObs(Owner(c, p)), Charge(Owner(c, p))>>
                      ELSE <<"refused", p, RelayObs(Owner(c, p))>>)]
  /\ UNCHANGED <<billed, published>>

Next ==
  \/ \E s \in Senders : Bill(s)
  \/ Publish
  \/ \E p \in Pseudo : Request(p)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
ObsEqual == obs["A"] = obs["B"]

\* Reachability canaries, each expected VIOLATED under PF_Safe's knobs.
CanActBoth == ~(\A p \in Pseudo : served["A"][p] >= 1)
CanRefuse  == \A p \in Pseudo : served["A"][p] = requests[p]
=============================================================================
