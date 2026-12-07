--------------------------- MODULE RecoveryReplay ---------------------------
(***************************************************************************)
(* Phase 8, finding G5-R (docs/phase8-g5r-design.md): under Drec (G5       *)
(* option 3) a rotation whose rotate frame FAILS is still included, takes  *)
(* a nonce and its fee, and changes neither slot 0 nor the floor.  Its     *)
(* epoch does not end, so anyone can include the same signature again.     *)
(*                                                                         *)
(* The fix (option 1): the recovery VERIFY refuses a rotation whose rotate *)
(* would fail.  It applies rotate's checks to the new key (format; not the *)
(* current, the recovery or a retired tree) and requires the rotate        *)
(* frame's gas and state gas to cover rotate.  Checks is the set of those  *)
(* checks the account's VERIFY makes; rotate itself makes all of them.     *)
(*                                                                         *)
(* RecoveryDrec.tla models a rotation as always succeeding; this module is *)
(* separate so that no recorded result changes.  Abstraction:              *)
(*  - keys 0 .. NK are operational trees (0 is the first); Rec is the      *)
(*    recovery tree and Bad a malformed key word: neither can be installed. *)
(*  - A signed rotation is [q, ep, k, gas]: its recovery leaf, the epoch   *)
(*    it names (Drec's slot 0), the key it installs, and whether its       *)
(*    rotate frame's gas limits cover rotate.  The owner may sign any of   *)
(*    them: the errors are what G5-R is about.                             *)
(*  - Anyone includes any signed rotation the account's VERIFY accepts,    *)
(*    at the current nonce (Drec has no nonce); other transactions take    *)
(*    nonces too (Op).  VERIFY and rotate see the same state: the frames   *)
(*    between them are VERIFY frames, which cannot write.                  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS NK,         \* operational keys 0 .. NK
          RecLeaves,  \* recovery leaves
          MaxSigs,    \* rotations the owner signs in all
          MaxN,       \* nonce bound (state-space bound only)
          Checks      \* the checks the recovery VERIFY makes, a subset of AllChecks

AllChecks == {"format", "current", "recovery", "retired", "gas"}
ASSUME /\ NK \in Nat \ {0} /\ RecLeaves \in Nat \ {0} /\ MaxSigs \in Nat \ {0}
       /\ MaxN \in Nat /\ Checks \subseteq AllChecks

Keys == 0 .. NK
Rec == NK + 1
Bad == NK + 2
Sig == [q : 0 .. RecLeaves, ep : 0 .. MaxSigs, k : Keys \cup {Rec, Bad}, gas : BOOLEAN]

VARIABLES n,         \* account nonce
          epoch,     \* rotations that succeeded
          cur,       \* the operational tree (slot 0)
          retired,   \* retired trees (the retired-tree records)
          floor,     \* recovery floor (slot 5)
          recNext,   \* the owner's next recovery leaf
          sigs,      \* every rotation the owner has signed
          included,  \* every signed rotation included so far
          replayed,  \* a signed rotation was included a second time
          failures   \* included rotations whose rotate frame failed

vars == <<n, epoch, cur, retired, floor, recNext, sigs, included, replayed, failures>>

Init == /\ n = 0 /\ epoch = 0 /\ cur = 0 /\ retired = {} /\ floor = 0 /\ recNext = 0
        /\ sigs = {} /\ included = {} /\ replayed = FALSE /\ failures = 0

\* rotate's own checks (frame/yul/PqaaFrameAccountR.yul, rotate()).
Pass(c, s) ==
    CASE c = "format"   -> s.k # Bad
      [] c = "current"  -> s.k # cur
      [] c = "recovery" -> s.k # Rec
      [] c = "retired"  -> s.k \notin retired
      [] c = "gas"      -> s.gas

RotateSucceeds(s) == \A c \in AllChecks : Pass(c, s)

\* The recovery VERIFY: q >= floor, Drec names the current slot 0, and the prechecks.
Verify(s) == /\ s.q >= floor /\ s.ep = epoch /\ \A c \in Checks : Pass(c, s)

\* The owner signs a rotation of the current tree with its next leaf; it may err.
OwnerSign ==
    /\ recNext < RecLeaves /\ Cardinality(sigs) < MaxSigs
    /\ \E k \in Keys \cup {Rec, Bad}, g \in BOOLEAN :
         sigs' = sigs \cup {[q |-> recNext, ep |-> epoch, k |-> k, gas |-> g]}
    /\ recNext' = recNext + 1
    /\ UNCHANGED <<n, epoch, cur, retired, floor, included, replayed, failures>>

\* Anyone includes a signed rotation that VERIFY accepts.  A failed rotate frame
\* still takes the nonce and the fee, and changes nothing else.
Include(s) ==
    /\ s \in sigs /\ Verify(s) /\ n < MaxN
    /\ n' = n + 1
    /\ included' = included \cup {s}
    /\ replayed' = (replayed \/ s \in included)
    /\ IF RotateSucceeds(s)
         THEN /\ epoch' = epoch + 1 /\ retired' = retired \cup {cur} /\ cur' = s.k
              /\ floor' = s.q + 1 /\ UNCHANGED failures
         ELSE /\ failures' = failures + 1
              /\ UNCHANGED <<epoch, cur, retired, floor>>
    /\ UNCHANGED <<recNext, sigs>>

\* Any other transaction takes a nonce.
Op == /\ n < MaxN /\ n' = n + 1
      /\ UNCHANGED <<epoch, cur, retired, floor, recNext, sigs, included, replayed, failures>>

Next == OwnerSign \/ (\E s \in sigs : Include(s)) \/ Op

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ n \in 0 .. MaxN /\ epoch \in 0 .. MaxSigs /\ cur \in Keys /\ retired \subseteq Keys
    /\ floor \in 0 .. RecLeaves /\ recNext \in 0 .. RecLeaves /\ sigs \subseteq Sig
    /\ included \subseteq sigs /\ replayed \in BOOLEAN /\ failures \in 0 .. MaxN

\* G5-R closed: no signed rotation is included twice.
NoReplay == ~replayed

\* Stronger: every included rotation rotates.
NoFailedRotation == failures = 0

\* The fix keeps the earlier guarantees: the operational tree is never the recovery
\* tree, a malformed key or a tree that was retired before.
SoundKey == /\ cur \notin {Rec, Bad} /\ cur \notin retired

\* Canary (expected violated): the owner has signed a rotation to a retired tree,
\* after two rotations.  Shows every kind of error is reached.
Can_TwoRotationsAndARetiredKeySigned ==
    ~(epoch = 2 /\ \E s \in sigs : s.k \in retired /\ s.ep = epoch)
=============================================================================
