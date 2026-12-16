--------------------------- MODULE PrivateAuthority ---------------------------
(***************************************************************************)
(* Research model (docs/research/). Authority safety for pseudonymous      *)
(* agents under a Chaumian roster: architecture B of                        *)
(* docs/research/privacy-architecture-assessment.md.                        *)
(*                                                                         *)
(* Entities:                                                               *)
(*   - principals, which generate pseudonym keys;                          *)
(*   - an issuer, which admits at most one fresh key per eligible,         *)
(*     non-revoked principal per epoch into that epoch's roster;           *)
(*   - an adversary, which controls every mix and relayer and so can       *)
(*     deliver ANY message to the verifier: replays, alterations, forgeries;*)
(*   - a verifier, which accepts a message iff it is signed by the key it  *)
(*     names, for the current epoch, by a key in that epoch's roster, and  *)
(*     not already used.                                                   *)
(*                                                                         *)
(* Cryptography is idealised: a message is "signed" iff it is in `signed`, *)
(* which only the key's owner adds to, and only once per (key, nonce)      *)
(* (AP2 assumed). The mixes appear only as the adversary's power to choose *)
(* deliveries, which is all a mix can do to authority.                     *)
(*                                                                         *)
(* Checked (safety, one execution):                                        *)
(*   Sound            CP3: accepted => signed, eligible owner, in roster   *)
(*   MixCannotAlter   accepted => exactly what the key signed              *)
(*   EligibleOnly     the verifier never accepts an ineligible principal   *)
(*   RevokedExcluded  CP4: nothing accepted for a revoked principal after  *)
(*                    its revocation epoch                                 *)
(*   NoReplay         CP5: each (key, nonce) accepted at most once         *)
(*                                                                         *)
(* Bug flags turn off one check each; every flag has a configuration that  *)
(* must violate its property.                                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Principals, Eligible, Keys, MaxEpoch, Nonces, Bodies, None,
          BugNoRosterCheck,    \* verifier skips roster membership
          BugNoSigCheck,       \* verifier skips the signature (a mix can alter)
          BugPersistentRoster, \* revocation keyed by principal; old pseudonyms kept
          BugSelfRotate,       \* verifier honours rotations the issuer never saw
          BugNoConsumed        \* verifier keeps no used-(key, nonce) set

ASSUME Eligible \subseteq Principals /\ None \notin Principals /\ MaxEpoch \in Nat \ {0}

VARIABLES epoch, owner, roster, revEpoch, signed, uses, rotations, accepted, acceptedRevoked

vars == <<epoch, owner, roster, revEpoch, signed, uses, rotations, accepted, acceptedRevoked>>

Epochs == 1..MaxEpoch
Msgs   == [k : Keys, e : Epochs, n : Nonces, b : Bodies]

TypeOK ==
  /\ epoch \in Epochs
  /\ owner \in [Keys -> Principals \cup {None}]
  /\ roster \in [Epochs -> SUBSET Keys]
  /\ revEpoch \in [Principals -> 0..MaxEpoch]
  /\ signed \subseteq Msgs
  /\ uses \in [Keys \X Nonces -> 0..2]
  /\ rotations \subseteq Keys \X Keys
  /\ accepted \subseteq Msgs
  /\ acceptedRevoked \subseteq Msgs

Init ==
  /\ epoch = 1
  /\ owner = [k \in Keys |-> None]
  /\ roster = [e \in Epochs |-> {}]
  /\ revEpoch = [p \in Principals |-> 0]
  /\ signed = {}
  /\ uses = [x \in Keys \X Nonces |-> 0]
  /\ rotations = {}
  /\ accepted = {}
  /\ acceptedRevoked = {}

\* A principal generates a fresh key.
Gen(p, k) ==
  /\ owner[k] = None
  /\ owner' = [owner EXCEPT ![k] = p]
  /\ UNCHANGED <<epoch, roster, revEpoch, signed, uses, rotations, accepted, acceptedRevoked>>

\* The issuer admits key k for principal p into the current epoch's roster. The issuer
\* knows p (it decides on the application); the roster does not record p.
Admit(p, k) ==
  /\ owner[k] = p
  /\ p \in Eligible
  /\ revEpoch[p] = 0
  /\ \A k2 \in roster[epoch] : owner[k2] # p          \* one per principal per epoch
  /\ \A e \in Epochs : k \notin roster[e]             \* a fresh pseudonym every epoch
  /\ roster' = [roster EXCEPT ![epoch] = @ \cup {k}]
  /\ UNCHANGED <<epoch, owner, revEpoch, signed, uses, rotations, accepted, acceptedRevoked>>

\* Revocation of a principal. Under the correct design its effect is that the issuer
\* admits nothing more for p, and p's current pseudonym dies with the epoch.
Revoke(p) ==
  /\ revEpoch[p] = 0
  /\ revEpoch' = [revEpoch EXCEPT ![p] = epoch]
  /\ UNCHANGED <<epoch, owner, roster, signed, uses, rotations, accepted, acceptedRevoked>>

NextEpoch ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ UNCHANGED <<owner, roster, revEpoch, signed, uses, rotations, accepted, acceptedRevoked>>

\* The owner of k signs body b with nonce n for the current epoch, at most once per (k, n).
Sign(k, n, b) ==
  /\ owner[k] # None
  /\ ~\E m \in signed : m.k = k /\ m.n = n
  /\ signed' = signed \cup {[k |-> k, e |-> epoch, n |-> n, b |-> b]}
  /\ UNCHANGED <<epoch, owner, roster, revEpoch, uses, rotations, accepted, acceptedRevoked>>

\* A pseudonym's owner "rotates" to a new key it generated, without the issuer.
SelfRotate(k, k2) ==
  /\ owner[k] # None
  /\ owner[k2] = None
  /\ owner' = [owner EXCEPT ![k2] = owner[k]]
  /\ rotations' = rotations \cup {<<k, k2>>}
  /\ UNCHANGED <<epoch, roster, revEpoch, signed, uses, accepted, acceptedRevoked>>

InRoster(k, e) ==
  IF BugPersistentRoster THEN \E e2 \in 1..e : k \in roster[e2] ELSE k \in roster[e]

Valid(k, e) ==
  \/ BugNoRosterCheck
  \/ InRoster(k, e)
  \/ /\ BugSelfRotate
     /\ \E k0 \in Keys : <<k0, k>> \in rotations /\ \E e2 \in 1..e : k0 \in roster[e2]

\* The adversary (every mix and relayer) delivers any message it likes.
Deliver(m) ==
  /\ m.e = epoch
  /\ Valid(m.k, m.e)
  /\ BugNoSigCheck \/ m \in signed
  /\ BugNoConsumed \/ uses[<<m.k, m.n>>] = 0
  /\ uses[<<m.k, m.n>>] < 2                            \* bounds the buggy runs
  /\ uses' = [uses EXCEPT ![<<m.k, m.n>>] = @ + 1]
  /\ accepted' = accepted \cup {m}
  /\ acceptedRevoked' =
       IF owner[m.k] \in Principals /\ revEpoch[owner[m.k]] # 0
       THEN acceptedRevoked \cup {m} ELSE acceptedRevoked
  /\ UNCHANGED <<epoch, owner, roster, revEpoch, signed, rotations>>

Next ==
  \/ \E p \in Principals, k \in Keys : Gen(p, k) \/ Admit(p, k)
  \/ \E p \in Principals : Revoke(p)
  \/ NextEpoch
  \/ \E k \in Keys, n \in Nonces, b \in Bodies : Sign(k, n, b)
  \/ \E k, k2 \in Keys : SelfRotate(k, k2)
  \/ \E m \in Msgs : Deliver(m)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
OwnerOf(m) == owner[m.k]

Sound ==
  \A m \in accepted :
    /\ m \in signed
    /\ OwnerOf(m) \in Eligible
    /\ m.k \in roster[m.e]

MixCannotAlter == \A m \in accepted : m \in signed

EligibleOnly == \A m \in accepted : OwnerOf(m) \in Eligible

RevokedExcluded ==
  \A m \in accepted :
    OwnerOf(m) \in Principals =>
      (revEpoch[OwnerOf(m)] = 0 \/ m.e <= revEpoch[OwnerOf(m)])

NoReplay == \A x \in Keys \X Nonces : uses[x] <= 1

\* Reachability canaries: each is expected to be VIOLATED, showing the safe
\* configuration is not vacuous.
CanAccept == accepted = {}
\* The documented one-epoch latency of CP4: a revoked principal's pseudonym still acts
\* within its revocation epoch.
CanRevokedWithinEpoch == acceptedRevoked = {}
=============================================================================
