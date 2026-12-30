-------------------------- MODULE TemporalAuthority --------------------------
(* When must a participant of an ERC-8001 coordination hold valid authority?

   One lifecycle, four candidate authority models (constant Model), and an
   independent trust policy (constant TrustPolicy). Checking a signature is an
   abstract predicate: Observed(p) = "Valid". No cryptography is modelled.

   The model keeps two things apart:
     - what is true:      auth, epoch, broken  (broken is a ghost variable)
     - what can be shown: avail, Observed, cont
   Guards read only what can be shown. Properties compare it with what is true. *)
EXTENDS Naturals

CONSTANTS
    P, Proposer,      \* participants; the proposer is one of them, as ERC-8001 requires
    Intents,          \* abstract intents
    MaxTime, Expiry,  \* the clock runs over 0..MaxTime; every intent expires at Expiry
    AccExpiries,      \* the expiries an acceptance may carry
    MaxChanges,       \* administrative changes of authority per participant
    TrustValues,      \* trust values the environment may set
    Model,            \* "Snapshot" (A) | "Live" (B) | "Continuous" (C) | "Epoch" (D)
    TrustPolicy,      \* "None" | "Acceptance" | "Execution": the application's choice
    EpochComplete,    \* TRUE: every change of authority changes the epoch
    EndpointOnly,     \* TRUE: Continuous is inferred from its two endpoints (wrong on purpose)
    MissingAs,        \* how missing evidence is read: "Unknown", or wrongly "Valid" / "Invalid"
    EvidenceGaps,     \* TRUE: evidence of authority can become unavailable
    CancelExpired,    \* TRUE: Expired -> Cancelled is allowed, as in the text of ERC-8001
    AllowCancel,      \* FALSE: the proposer never cancels (only for liveness)
    PromptClock       \* TRUE: time does not pass while an accept or execute is possible

ASSUME /\ Proposer \in P /\ Expiry \in Nat /\ MaxTime \in Nat
       /\ Model \in {"Snapshot", "Live", "Continuous", "Epoch"}
       /\ TrustPolicy \in {"None", "Acceptance", "Execution"}
       /\ MissingAs \in {"Unknown", "Valid", "Invalid"}
       /\ TrustValues \subseteq {"Trusted", "Untrusted", "Unknown"}

VARIABLES
    now,      \* time
    status,   \* C(I,t)
    acc,      \* recorded acceptances: consent, with what held at t_a(p)
    auth,     \* A(p,t), the truth: "Valid" or "Invalid"
    epoch,    \* authority epoch of p
    changes,  \* administrative changes so far (bound)
    avail,    \* is evidence of p's authority available now?
    trust,    \* T(p,S_t) as an application can evaluate it
    broken,   \* ghost: was auth[p] Invalid in some state since p accepted i?
    cont,     \* what an observer who followed p since t_a(p) can conclude
    ex        \* record of the execution, taken in the executing step

vars == <<now, status, acc, auth, epoch, changes, avail, trust, broken, cont, ex>>
world == <<auth, epoch, changes, avail, trust>>

Open     == {"Proposed", "Ready"}
Terminal == {"Executed", "Cancelled", "Expired"}
Verdicts == {"Valid", "Invalid", "Unknown"}
NoAcc == [on |-> FALSE, exp |-> 0, auth |-> "Unknown", epoch |-> 0, trust |-> "Unknown"]
NoEx  == [n |-> 0, time |-> 0, fresh |-> FALSE, live |-> FALSE, cont |-> FALSE,
          same |-> FALSE, trusted |-> FALSE]

Init ==
    /\ now = 0
    /\ status = [i \in Intents |-> "None"]
    /\ acc = [i \in Intents |-> [p \in P |-> NoAcc]]
    /\ auth = [p \in P |-> "Valid"] /\ epoch = [p \in P |-> 0] /\ changes = [p \in P |-> 0]
    /\ avail = [p \in P |-> TRUE]
    /\ trust \in [P -> TrustValues]
    /\ broken = [i \in Intents |-> [p \in P |-> FALSE]]
    /\ cont = [i \in Intents |-> [p \in P |-> "Unknown"]]
    /\ ex = [i \in Intents |-> NoEx]

------------------------------------------------------------------------------
\* The externally supplied predicate: the answer of ECDSA or of isValidSignature now.
Observed(p) == IF avail[p] THEN auth[p] ELSE MissingAs

Fresh(i) == \A p \in P : now < acc[i][p].exp

ModelAdmits(i) == \A p \in P :
    CASE Model = "Snapshot"   -> acc[i][p].on
      [] Model = "Live"       -> Observed(p) = "Valid"
      [] Model = "Continuous" -> IF EndpointOnly THEN Observed(p) = "Valid"
                                                 ELSE cont[i][p] = "Valid"
      [] Model = "Epoch"      -> avail[p] /\ epoch[p] = acc[i][p].epoch

Propose(i) ==
    /\ status[i] = "None" /\ now < Expiry /\ Observed(Proposer) = "Valid"
    /\ status' = [status EXCEPT ![i] = "Proposed"]
    /\ UNCHANGED <<now, acc, world, broken, cont, ex>>

CanAccept(i, p) ==
    /\ status[i] = "Proposed" /\ now < Expiry /\ ~acc[i][p].on
    /\ Observed(p) = "Valid"
    /\ TrustPolicy = "Acceptance" => trust[p] = "Trusted"

Accept(i, p) == \E x \in AccExpiries :
    /\ CanAccept(i, p) /\ now < x
    /\ acc' = [acc EXCEPT ![i][p] = [on |-> TRUE, exp |-> x, auth |-> auth[p],
                                     epoch |-> epoch[p], trust |-> trust[p]]]
    /\ cont' = [cont EXCEPT ![i][p] = "Valid"]
    /\ broken' = [broken EXCEPT ![i][p] = auth[p] # "Valid"]
    /\ status' = [status EXCEPT ![i] =
                    IF \A q \in P \ {p} : acc[i][q].on THEN "Ready" ELSE "Proposed"]
    /\ UNCHANGED <<now, world, ex>>

CanExecute(i) ==
    /\ status[i] = "Ready" /\ now < Expiry /\ Fresh(i)
    /\ ModelAdmits(i)
    /\ TrustPolicy = "Execution" => \A p \in P : trust[p] = "Trusted"

Execute(i) ==
    /\ CanExecute(i)
    /\ status' = [status EXCEPT ![i] = "Executed"]
    /\ ex' = [ex EXCEPT ![i] = [n |-> ex[i].n + 1, time |-> now, fresh |-> Fresh(i),
                live    |-> \A p \in P : auth[p] = "Valid",
                cont    |-> \A p \in P : ~broken[i][p],
                same    |-> \A p \in P : epoch[p] = acc[i][p].epoch,
                trusted |-> \A p \in P : trust[p] = "Trusted"]]
    /\ UNCHANGED <<now, acc, world, broken, cont>>

\* Before expiry only the proposer cancels. After it, anyone may under the text of ERC-8001.
Cancel(i) ==
    /\ \/ AllowCancel /\ status[i] \in Open /\ now < Expiry /\ Observed(Proposer) = "Valid"
       \/ CancelExpired /\ status[i] = "Expired" /\ now >= Expiry
    /\ status' = [status EXCEPT ![i] = "Cancelled"]
    /\ UNCHANGED <<now, acc, world, broken, cont, ex>>

\* The intent has expired, or it is Ready and an acceptance has lapsed (ERCs#2258, ERC-8448).
Expire(i) ==
    /\ status[i] \in Open /\ (now >= Expiry \/ (status[i] = "Ready" /\ ~Fresh(i)))
    /\ status' = [status EXCEPT ![i] = "Expired"]
    /\ UNCHANGED <<now, acc, world, broken, cont, ex>>

AdvanceTime ==
    /\ now < MaxTime
    /\ PromptClock => \A i \in Intents : ~CanExecute(i) /\ \A p \in P : ~CanAccept(i, p)
    /\ now' = now + 1
    /\ UNCHANGED <<status, acc, world, broken, cont, ex>>

\* What a change of p's authority or evidence does to the record kept since acceptance.
Follow(p, a, v) ==
    LET open(i) == acc[i][p].on /\ status[i] \in Open
        seen(i) == IF cont[i][p] = "Invalid" \/ (v /\ a = "Invalid") THEN "Invalid"
                   ELSE IF ~v /\ cont[i][p] = "Valid" THEN MissingAs ELSE cont[i][p]
    IN /\ broken' = [i \in Intents |-> [broken[i] EXCEPT ![p] = @ \/ (open(i) /\ a = "Invalid")]]
       /\ cont' = [i \in Intents |-> [cont[i] EXCEPT ![p] = IF open(i) THEN seen(i) ELSE @]]

SetAuthority(p, a) ==
    /\ changes[p] < MaxChanges
    /\ auth' = [auth EXCEPT ![p] = a]
    /\ changes' = [changes EXCEPT ![p] = @ + 1]
    /\ epoch' = [epoch EXCEPT ![p] = IF EpochComplete THEN @ + 1 ELSE @]
    /\ Follow(p, a, avail[p])
    /\ UNCHANGED <<now, status, acc, avail, trust, ex>>

\* Revocation (Valid -> Invalid) or rotation (Valid -> Valid, under another policy or key).
UpdateAuthority(p)  == auth[p] = "Valid" /\ \E a \in {"Valid", "Invalid"} : SetAuthority(p, a)
RestoreAuthority(p) == auth[p] = "Invalid" /\ SetAuthority(p, "Valid")

UpdateTrust(p) == \E v \in TrustValues \ {trust[p]} :
    /\ trust' = [trust EXCEPT ![p] = v]
    /\ UNCHANGED <<now, status, acc, auth, epoch, changes, avail, broken, cont, ex>>

\* Not in the brief's list of actions: evidence disappears or comes back.
UpdateEvidence(p) ==
    /\ EvidenceGaps
    /\ avail' = [avail EXCEPT ![p] = ~@]
    /\ Follow(p, auth[p], ~avail[p])
    /\ UNCHANGED <<now, status, acc, auth, epoch, changes, trust, ex>>

Environment == \E p \in P : UpdateAuthority(p) \/ RestoreAuthority(p) \/ UpdateTrust(p) \/ UpdateEvidence(p)
Next == \/ \E i \in Intents : Propose(i) \/ Execute(i) \/ Cancel(i) \/ Expire(i)
                              \/ \E p \in P : Accept(i, p)
        \/ AdvanceTime \/ Environment

Spec == Init /\ [][Next]_vars

------------------------------------------------------------------------------
\* Safety. The numbers are those of the brief.

TypeOK ==
    /\ now \in 0..MaxTime /\ status \in [Intents -> {"None"} \cup Open \cup Terminal]
    /\ auth \in [P -> {"Valid", "Invalid"}] /\ avail \in [P -> BOOLEAN] /\ trust \in [P -> TrustValues]
    /\ epoch \in [P -> 0..MaxChanges] /\ changes \in [P -> 0..MaxChanges]
    /\ cont \in [Intents -> [P -> Verdicts]] /\ broken \in [Intents -> [P -> BOOLEAN]]

Edges == {<<"None", "Proposed">>, <<"Proposed", "Ready">>, <<"Ready", "Executed">>}
         \cup (Open \X {"Cancelled", "Expired"})
         \cup (IF CancelExpired THEN {<<"Expired", "Cancelled">>} ELSE {})
\* 1. Transitions follow the lifecycle, and only a proposer with authority opens an intent.
P1_ValidLifecycle == [][\A i \in Intents : status'[i] # status[i] =>
    /\ <<status[i], status'[i]>> \in Edges
    /\ status'[i] = "Proposed" => auth[Proposer] = "Valid"]_vars
\* 2. Execution needs every acceptance.
P2_Completeness == \A i \in Intents : ex[i].n > 0 => \A p \in P : acc[i][p].on
\* 3. At most one execution.
P3_SingleExecution == \A i \in Intents : ex[i].n <= 1
\* 4. Terminal states stay as they are; and the weaker rule that ERC-8001's own text satisfies.
P4_TerminalStability == [][\A i \in Intents : status[i] \in Terminal => status'[i] = status[i]]_vars
P4w_TerminalNeverExecutes ==
    [][\A i \in Intents : status[i] \in Terminal => ex'[i] = ex[i] /\ status'[i] \in Terminal]_vars
\* 5. Execution is before the intent's expiry and that of every acceptance.
P5_Expiry == \A i \in Intents : ex[i].n > 0 => ex[i].time < Expiry /\ ex[i].fresh

\* 6. The four models, as facts about an execution. Each is ground truth, not evidence.
HoldsSnapshot   == \A i \in Intents : ex[i].n > 0 => \A p \in P : acc[i][p].auth = "Valid"
HoldsLive       == \A i \in Intents : ex[i].n > 0 => ex[i].live
HoldsContinuous == \A i \in Intents : ex[i].n > 0 => ex[i].cont
HoldsEpoch      == \A i \in Intents : ex[i].n > 0 => ex[i].same
P6_AuthoritySemantics == CASE Model = "Snapshot"   -> HoldsSnapshot
                           [] Model = "Live"       -> HoldsLive
                           [] Model = "Continuous" -> HoldsContinuous
                           [] Model = "Epoch"      -> HoldsEpoch

\* 7. Consent and authority never change trust. AuthImpliesTrust must FAIL under policy "None".
P7_TrustSeparation == [][(auth' # auth \/ acc' # acc) => trust' = trust]_vars
P7_TrustPolicy == \A i \in Intents : ex[i].n > 0 =>
    /\ TrustPolicy = "Execution"  => ex[i].trusted
    /\ TrustPolicy = "Acceptance" => \A p \in P : acc[i][p].trust = "Trusted"
AuthImpliesTrust == \A i \in Intents : ex[i].n > 0 => ex[i].trusted

\* A control that must FAIL: executions do happen.
NeverExecutes == \A i \in Intents : ex[i].n = 0

\* 8. Missing evidence is reported as Unknown, and a definite verdict is always true.
P8_EvidenceCompleteness ==
    /\ \A p \in P : ~avail[p] => Observed(p) = "Unknown"
    /\ \A i \in Intents, p \in P : acc[i][p].on =>
         /\ cont[i][p] = "Valid" => ~broken[i][p]
         /\ cont[i][p] = "Invalid" => broken[i][p]

------------------------------------------------------------------------------
\* 9. Conditional liveness. Each specification names the only fairness it assumes.
Clock     == WF_vars(AdvanceTime)
Expiring  == \A i \in Intents : WF_vars(Expire(i))
Accepting == \A i \in Intents, p \in P : WF_vars(Accept(i, p))
Executing == \A i \in Intents : WF_vars(Execute(i))

SpecResolve    == Spec /\ Clock /\ Expiring                      \* nobody needs to act
SpecNoClock    == Spec /\ Expiring
SpecResponsive == Spec /\ Accepting /\ Executing                 \* everyone acts
SpecAbsent     == Spec /\ Executing /\ \A i \in Intents : WF_vars(Accept(i, Proposer))
SpecExecutor   == Spec /\ Executing                              \* someone executes when possible

P9_Resolution == \A i \in Intents : (status[i] \in Open) ~> (status[i] \in Terminal)
P9_Executes   == \A i \in Intents : (status[i] = "Proposed") ~> (status[i] = "Executed")
P9_ReadyExecutes == \A i \in Intents : (status[i] = "Ready") ~> (status[i] = "Executed")
\* If authority is in the end restored for good, does a Ready intent still execute?
P9_ResumesAfterRestoration ==
    (<>[](\A p \in P : Observed(p) = "Valid")) => P9_ReadyExecutes
=============================================================================
