------------------------------ MODULE RotationBind ------------------------------
(***************************************************************************)
(* Phase 8 stage 2, Step 3: the G4 design, together with G5 option 3     *)
(* (docs/phase8-g1-g4-design.md).  One rotation of PqaaFrameAccountR and  *)
(* the new operational key's first transactions.                          *)
(*                                                                         *)
(* On chain (frame/yul/PqaaFrameAccountR.yul): the rotation at nonce x     *)
(* sets n0 = x + 1, and an operational transaction at nonce n must use a  *)
(* leaf in [K(n - n0), K(n - n0) + K).  The signer (rust/src/frame.rs)    *)
(* maps nonce n to the same window using the key's startNonce, and never  *)
(* signs a leaf below its next leaf (one-time use).                       *)
(*                                                                         *)
(* G4: startNonce is fixed at keygen (Bind = "keygen"), before anyone     *)
(* knows where the rotation lands.  If it lands elsewhere, the windows    *)
(* differ, the chain rejects every signature, each attempt uses a leaf,   *)
(* and correcting startNonce afterwards finds the window used up.         *)
(*                                                                         *)
(* Design (Bind = "late"): the key is created unbound; after the rotation *)
(* lands the signer binds startNonce to the chain's n0, and only while no *)
(* leaf of the key has been used.  Signing needs a bound key.             *)
(*                                                                         *)
(* G5 option 3 (RecMsg = "nonceFree"): the recovery signature does not    *)
(* cover the nonce or the fees, so one signature is valid at whatever     *)
(* nonce the rotation lands.  RecMsg = "canonical" is today's recovery    *)
(* path: a signature for nonce x is valid only at x, and each nonce the   *)
(* attacker takes first costs a new recovery leaf.  The attacker (the     *)
(* holder of the old operational key) takes up to MaxNonce nonces.  Fee   *)
(* re-bids are RecoveryRace.tla's subject and are not modelled here.      *)
(*                                                                         *)
(* Controls (each FALSE in a correct configuration):                       *)
(*  BugRebindAfterUse  binding runs again after a leaf was used and        *)
(*                     recomputes the next leaf from the window start     *)
(*  CorrectAfterUse    binding is allowed after use but keeps the next    *)
(*                     leaf: the correction G4 shows does not help        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    K,                  \* leaves per nonce (the account fixes 4)
    MaxNonce,           \* nonces the attacker can take before the rotation lands
    Planned,            \* the landing nonce assumed at keygen (Bind = "keygen")
    MaxSigs,            \* signatures the new key makes (bound)
    MaxDrops,           \* transactions dropped before inclusion (at most K - 1: a nonce's
                        \* window must keep a leaf for the re-signed transaction)
    Bind,               \* "keygen" (today) or "late" (the G4 design)
    RecMsg,             \* "canonical" (today) or "nonceFree" (G5 option 3)
    BugRebindAfterUse,
    CorrectAfterUse

ASSUME K \in Nat \ {0} /\ MaxNonce \in Nat /\ Planned \in Nat /\ MaxSigs \in Nat
ASSUME MaxDrops \in 0 .. K - 1
ASSUME Bind \in {"keygen", "late"} /\ RecMsg \in {"canonical", "nonceFree"}
ASSUME BugRebindAfterUse \in BOOLEAN /\ CorrectAfterUse \in BOOLEAN

Leaves  == 0 .. K * (MaxNonce + MaxSigs + 2) - 1

VARIABLES
    nonce,      \* the account's nonce on chain
    landed,     \* the rotation is included
    n0,         \* slot 2 on chain (meaningful once landed)
    recUsed,    \* recovery leaves signed
    recAt,      \* the nonces the current recovery signature is valid at ({} if none)
    recAny,     \* the current recovery signature is valid at every nonce (nonceFree)
    bound,      \* the new key's startNonce is set
    start,      \* the new key's startNonce in the signer (when bound)
    next,       \* the signer's next leaf (never decreases, except under BugRebindAfterUse)
    sigs,       \* signatures of the new key: <<leaf, sequence number>>
    pending,    \* the operational transaction in flight: {} or {<<leaf, nonce>>}
    drops       \* transactions dropped so far

vars == <<nonce, landed, n0, recUsed, recAt, recAny, bound, start, next, sigs, pending, drops>>

Init ==
    /\ nonce = 0 /\ landed = FALSE /\ n0 = 0
    /\ recUsed = 0 /\ recAt = {} /\ recAny = FALSE
    /\ bound = (Bind = "keygen") /\ start = IF Bind = "keygen" THEN Planned + 1 ELSE 0
    /\ next = 0 /\ sigs = {} /\ pending = {} /\ drops = 0

(* --- before the rotation lands ------------------------------------------ *)

\* The recovery holder signs a rotation that can land at the current nonce.
SignRecovery ==
    /\ ~landed
    /\ IF RecMsg = "nonceFree" THEN ~recAny ELSE nonce \notin recAt
    /\ recUsed' = recUsed + 1
    /\ recAt' = IF RecMsg = "nonceFree" THEN recAt ELSE {nonce}
    /\ recAny' = (RecMsg = "nonceFree")
    /\ UNCHANGED <<nonce, landed, n0, bound, start, next, sigs, pending, drops>>

\* The attacker's operational transaction takes the nonce first.
AttackerTakes ==
    /\ ~landed /\ nonce < MaxNonce
    /\ nonce' = nonce + 1
    /\ UNCHANGED <<landed, n0, recUsed, recAt, recAny, bound, start, next, sigs, pending, drops>>

Land ==
    /\ ~landed /\ (recAny \/ nonce \in recAt)
    /\ landed' = TRUE /\ n0' = nonce + 1 /\ nonce' = nonce + 1
    /\ UNCHANGED <<recUsed, recAt, recAny, bound, start, next, sigs, pending, drops>>

(* --- the new key --------------------------------------------------------- *)

\* The signer binds startNonce to the chain's n0 (read after the rotation is
\* final).  Allowed while no leaf of the key is used; the controls relax that.
BindStart ==
    /\ landed /\ (~bound \/ start # n0 \/ BugRebindAfterUse)
    /\ \/ Bind = "late" /\ (next = 0 \/ BugRebindAfterUse)
       \/ CorrectAfterUse
    /\ bound' = TRUE /\ start' = n0
    /\ next' = IF BugRebindAfterUse THEN 0 ELSE next
    /\ UNCHANGED <<nonce, landed, n0, recUsed, recAt, recAny, sigs, pending, drops>>

\* The wallet signs the next transaction (nonce `nonce`) with the new key.
Lo == K * (nonce - start)
SignOp ==
    /\ landed /\ pending = {} /\ bound /\ Cardinality(sigs) < MaxSigs
    /\ nonce >= start
    /\ LET l == IF next > Lo THEN next ELSE Lo
       IN /\ l < Lo + K /\ l \in Leaves
          /\ sigs' = sigs \cup {<<l, Cardinality(sigs)>>}
          /\ next' = l + 1
          /\ pending' = {<<l, nonce>>}
    /\ UNCHANGED <<nonce, landed, n0, recUsed, recAt, recAny, bound, start, drops>>

OnChainOK(p) == p[2] = nonce /\ K * (nonce - n0) <= p[1] /\ p[1] < K * (nonce - n0) + K

Include ==
    /\ \E p \in pending : OnChainOK(p)
    /\ nonce' = nonce + 1 /\ pending' = {}
    /\ UNCHANGED <<landed, n0, recUsed, recAt, recAny, bound, start, next, sigs, drops>>

Reject ==
    /\ \E p \in pending : ~OnChainOK(p)
    /\ pending' = {}
    /\ UNCHANGED <<nonce, landed, n0, recUsed, recAt, recAny, bound, start, next, sigs, drops>>

\* The transaction leaves the pool without being included (replaced by a fee
\* bump, expired): the wallet signs that nonce again, with the next leaf.
Drop ==
    /\ pending # {} /\ drops < MaxDrops
    /\ pending' = {} /\ drops' = drops + 1
    /\ UNCHANGED <<nonce, landed, n0, recUsed, recAt, recAny, bound, start, next, sigs>>

Next == SignRecovery \/ AttackerTakes \/ Land \/ BindStart \/ SignOp \/ Include \/ Reject \/ Drop

Spec == Init /\ [][Next]_vars

\* The owner keeps going: it signs, its rotation is offered, the signer binds,
\* signs and submits.  The attacker and Drop are not fair (the attacker is
\* bounded by MaxNonce, Drop by MaxDrops).
LiveSpec == Spec /\ WF_vars(SignRecovery) /\ WF_vars(Land) /\ WF_vars(BindStart)
                 /\ WF_vars(SignOp) /\ WF_vars(Include) /\ WF_vars(Reject)

(* ======================= Properties ======================================= *)

TypeOK ==
    /\ nonce \in Nat /\ landed \in BOOLEAN /\ n0 \in Nat /\ recUsed \in Nat
    /\ next \in Nat /\ sigs \subseteq (Leaves \X Nat)

\* One-time use: no leaf of the new key is signed twice.
OneTimeUse == \A l \in Leaves : Cardinality({s \in sigs : s[1] = l}) <= 1

\* G5 option 3: the rotation costs one recovery leaf, whatever the attacker does.
OneRecoveryLeaf == recUsed <= 1

\* The new key gets a transaction included.
Usable == <>(landed /\ nonce > n0)
=============================================================================
