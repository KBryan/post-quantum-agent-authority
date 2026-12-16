---------------------------- MODULE PrivacyRoster ----------------------------
(***************************************************************************)
(* Research model (docs/research/cover-check-study.md). One epoch's roster *)
(* formation through a mix cascade, with dummy-letter cover               *)
(* (cover-cost-study.md) and sender inclusion checks (PA-COVER-CHECK).     *)
(*                                                                         *)
(* PrivateAuthority.tla abstracts the cascade out of registration (its     *)
(* Admit(p, k) admits k for p directly). This module models that path:     *)
(*                                                                         *)
(*   apply    every principal applies with a real letter (its own key) or  *)
(*            a dummy;                                                     *)
(*   mix      a corrupt mix may replace any letter's final item with an    *)
(*            adversary key: the letter is not signed, and the count is   *)
(*            kept;                                                        *)
(*   publish  the issuer checks entries + dummies = accepted and signs;    *)
(*   check    each sender checks that its own final item came out. On a    *)
(*            mismatch it publishes a receipt (proves_drop). The window    *)
(*            closes only once every sender has checked;                   *)
(*   install  the verifier installs the roster iff no valid receipt was    *)
(*            published; otherwise the roster is discarded;               *)
(*   act      installed keys act.                                          *)
(*                                                                         *)
(* Receipts are idealised as sound: one exists only for a letter that was  *)
(* actually replaced (Rust: forged_drop_evidence_is_refused,               *)
(* honest_last_mix_gives_no_drop_proof).                                   *)
(*                                                                         *)
(* Checked (safety):                                                       *)
(*   RosterSound     an installed roster holds only applicants' own keys   *)
(*   SybilNeverActs  only applicants' own keys ever act                    *)
(*   NoFalseDiscard  a roster is discarded only after a replacement        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Principals,      \* eligible applicants; every one applies (full participation)
          AdvKeys,         \* keys the corrupt mix can substitute
          MixCorrupt,      \* some mix in the cascade is corrupt
          BugNoCoverCheck, \* cover senders do not check inclusion (PA-COVER-CHECK absent)
          BugNoRealCheck,  \* real senders do not check inclusion
          BugInstallEarly, \* the verifier installs as soon as the issuer signs
          BugShortWindow   \* the window may close before every sender has checked

Key(p)   == <<"key", p>>
Dummy(p) == <<"dummy", p>>
NoFinal  == <<"none">>      \* a tuple, so TLC can compare it with contents
OwnKeys  == {Key(p) : p \in Principals}
Contents == OwnKeys \cup {Dummy(p) : p \in Principals} \cup AdvKeys

ASSUME AdvKeys \cap OwnKeys = {}

VARIABLES phase, mode, final, roster, dummies, signed, receipt, installed, discarded, acted, checked

vars == <<phase, mode, final, roster, dummies, signed, receipt, installed, discarded, acted, checked>>

Phases == {"apply", "mix", "publish", "check", "install", "done"}

Orig(p) == IF mode[p] = "real" THEN Key(p) ELSE Dummy(p)

TypeOK ==
  /\ phase \in Phases
  /\ mode \in [Principals -> {"none", "real", "cover"}]
  /\ final \in [Principals -> Contents \cup {NoFinal}]
  /\ roster \subseteq Contents
  /\ dummies \in 0..Cardinality(Principals)
  /\ signed \in BOOLEAN
  /\ receipt \in BOOLEAN
  /\ installed \in BOOLEAN
  /\ discarded \in BOOLEAN
  /\ acted \subseteq Contents
  /\ checked \subseteq Principals

Init ==
  /\ phase = "apply"
  /\ mode = [p \in Principals |-> "none"]
  /\ final = [p \in Principals |-> NoFinal]
  /\ roster = {}
  /\ dummies = 0
  /\ signed = FALSE
  /\ receipt = FALSE
  /\ installed = FALSE
  /\ discarded = FALSE
  /\ acted = {}
  /\ checked = {}

Apply(p, m) ==
  /\ phase = "apply"
  /\ mode[p] = "none"
  /\ mode' = [mode EXCEPT ![p] = m]
  /\ UNCHANGED <<phase, final, roster, dummies, signed, receipt, installed, discarded, acted, checked>>

\* Every principal has applied (full participation); the cascade runs.
EndApply ==
  /\ phase = "apply"
  /\ \A p \in Principals : mode[p] # "none"
  /\ final' = [p \in Principals |-> Orig(p)]
  /\ phase' = "mix"
  /\ UNCHANGED <<mode, roster, dummies, signed, receipt, installed, discarded, acted, checked>>

\* A corrupt mix replaces one letter's final item with an unused adversary key.
Replace(p, a) ==
  /\ phase = "mix"
  /\ MixCorrupt
  /\ final[p] = Orig(p)
  /\ \A q \in Principals : final[q] # a
  /\ final' = [final EXCEPT ![p] = a]
  /\ UNCHANGED <<phase, mode, roster, dummies, signed, receipt, installed, discarded, acted, checked>>

EndMix ==
  /\ phase = "mix"
  /\ phase' = "publish"
  /\ UNCHANGED <<mode, final, roster, dummies, signed, receipt, installed, discarded, acted, checked>>

IsDummy(c) == \E p \in Principals : c = Dummy(p)

\* The issuer: dummies are counted, never admitted. Contents are distinct, so the count check
\* entries + dummies = accepted always passes here: the replacement keeps the count (CH5).
Publish ==
  /\ phase = "publish"
  /\ LET outs == {final[p] : p \in Principals}
         ents == {c \in outs : ~IsDummy(c)}
         ds   == Cardinality({c \in outs : IsDummy(c)})
     IN /\ Cardinality(ents) + ds = Cardinality(Principals)
        /\ roster' = ents
        /\ dummies' = ds
  /\ signed' = TRUE
  /\ installed' = BugInstallEarly
  /\ phase' = "check"
  /\ UNCHANGED <<mode, final, receipt, discarded, acted, checked>>

Checks(p) ==
  IF mode[p] = "cover" THEN ~BugNoCoverCheck ELSE ~BugNoRealCheck

\* A sender checks the last mix's signed output list for its own final item. If it is missing,
\* the sender publishes a receipt. Receipts are sound: only a replaced letter has one.
Check(p) ==
  /\ phase = "check"
  /\ Checks(p)
  /\ p \notin checked
  /\ checked' = checked \cup {p}
  /\ receipt' = (receipt \/ final[p] # Orig(p))
  /\ UNCHANGED <<phase, mode, final, roster, dummies, signed, installed, discarded, acted>>

\* The check window closes once every sender that checks has checked. The verifier installs
\* the roster iff there is no receipt. A roster installed early is withdrawn on a receipt, but
\* whatever acted meanwhile has acted.
CloseWindow ==
  /\ phase = "check"
  /\ BugShortWindow \/ \A p \in Principals : Checks(p) => p \in checked
  /\ IF receipt
       THEN /\ discarded' = TRUE
            /\ installed' = FALSE
       ELSE /\ installed' = TRUE
            /\ UNCHANGED discarded
  /\ phase' = "done"
  /\ UNCHANGED <<mode, final, roster, dummies, signed, receipt, acted, checked>>

Act(k) ==
  /\ installed
  /\ k \in roster
  /\ k \notin acted
  /\ acted' = acted \cup {k}
  /\ UNCHANGED <<phase, mode, final, roster, dummies, signed, receipt, installed, discarded, checked>>

Next ==
  \/ \E p \in Principals, m \in {"real", "cover"} : Apply(p, m)
  \/ EndApply
  \/ \E p \in Principals, a \in AdvKeys : Replace(p, a)
  \/ EndMix
  \/ Publish
  \/ \E p \in Principals : Check(p)
  \/ CloseWindow
  \/ \E k \in Contents : Act(k)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
RosterSound    == installed => roster \subseteq OwnKeys
SybilNeverActs == acted \subseteq OwnKeys
NoFalseDiscard == discarded => \E p \in Principals : final[p] # Orig(p)

\* Canaries, each expected to be VIOLATED.
CanCoverInstall == ~(installed /\ (\E p \in Principals : mode[p] = "cover") /\ acted # {})
CanDiscard      == ~discarded
=============================================================================
