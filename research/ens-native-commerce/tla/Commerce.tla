------------------------------ MODULE Commerce ------------------------------
(* One owner, one mandate, one validator, one provider, a few orders. It extends research/temporal-authority: there a signature is
   checked when it is accepted and never again ("Snapshot", model A). Here that is how ERC-8448 treats consent, and the mandate and the
   trust in the provider are separate, live policies that the application asks at its own points.

   Consent is an abstract predicate: an acceptance is recorded or it is not. No cryptography, no gas, no token code.

   The constants named No* remove one rule each. They are FALSE in the real design; each one set to TRUE must break a property. *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Orders,            \* order identifiers
    Budget, MaxPay, MaxOrder,
    Prices,            \* prices that may be proposed
    MaxTime, Deadline, \* the clock runs over 0..MaxTime; the mandate and every intent end at Deadline
    MaxRev,            \* bound on amendments of one order
    MaxTrust, MaxFail, \* bounds on changes of trust and on failed attempts
    NoBudgetCheck, NoTrustCheck, NoFreezeAllowance, NoRollback, EarlyRelease, DoubleSettle

VARIABLES
    now, identity,     \* is the provider's name registered and bound to its address?
    trust,             \* the validator's endorsement now: "None" | "Trusted"
    mandate,           \* "None" | "Active" | "Frozen"
    ord,               \* the order contract: [stage, price, rev, escrow]
    coord,             \* the coordination of the initial agreement: [status, price, buyer, provider]
    am,                \* the amendment: [status, base, price, buyer, provider]
    book,              \* the mandate's record of an order: [res, pend, rev]: reserved, of which a pending supplement, revision
    settled,           \* what the mandate counts as spent
    desk, paid,        \* money at the buyer and at the provider
    nTrust, nFail,
    ghost              \* facts about what happened, taken in the step that did it

vars == <<now, identity, trust, mandate, ord, coord, am, book, settled, desk, paid, nTrust, nFail, ghost>>

None == "None"
NoOrder == [stage |-> None, price |-> 0, rev |-> 0, escrow |-> 0]
NoCoord == [status |-> None, price |-> 0, buyer |-> FALSE, provider |-> FALSE]
NoAm    == [status |-> None, base |-> 0, price |-> 0, buyer |-> FALSE, provider |-> FALSE]
NoBook  == [open |-> FALSE, res |-> 0, pend |-> 0, rev |-> 0]
NoGhost == [settlements |-> 0, fundOk |-> TRUE, amendOk |-> TRUE, collectOk |-> TRUE, complete |-> TRUE]

RECURSIVE Sum(_, _)
Sum(f, S) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN f[x] + Sum(f, S \ {x})
Reserved  == Sum([o \in Orders |-> book[o].res], Orders)
Escrowed  == Sum([o \in Orders |-> ord[o].escrow], Orders)
Available == IF Reserved + settled > Budget THEN 0 ELSE Budget - Reserved - settled

Init ==
    /\ now = 0 /\ identity = FALSE /\ trust = None /\ mandate = None
    /\ ord = [o \in Orders |-> NoOrder] /\ coord = [o \in Orders |-> NoCoord]
    /\ am = [o \in Orders |-> NoAm] /\ book = [o \in Orders |-> NoBook]
    /\ settled = 0 /\ desk = Budget /\ paid = 0 /\ nTrust = 0 /\ nFail = 0
    /\ ghost = [o \in Orders |-> NoGhost]

Trusted == identity /\ trust = "Trusted"
Live    == mandate = "Active" /\ now < Deadline
Money   == <<settled, desk, paid>>
World   == <<identity, trust, mandate, nTrust>>

------------------------------------------------------------------------------
RegisterIdentity == ~identity /\ identity' = TRUE
    /\ UNCHANGED <<now, trust, mandate, ord, coord, am, book, Money, nTrust, nFail, ghost>>
EstablishTrust == identity /\ trust = None /\ nTrust < MaxTrust /\ trust' = "Trusted" /\ nTrust' = nTrust + 1
    /\ UNCHANGED <<now, identity, mandate, ord, coord, am, book, Money, nFail, ghost>>
WithdrawTrust == trust = "Trusted" /\ trust' = None
    /\ UNCHANGED <<now, identity, mandate, ord, coord, am, book, Money, nTrust, nFail, ghost>>
CreateMandate == mandate = None /\ mandate' = "Active"
    /\ UNCHANGED <<now, identity, trust, ord, coord, am, book, Money, nTrust, nFail, ghost>>
FreezeMandate == mandate = "Active" /\ mandate' = "Frozen"
    /\ UNCHANGED <<now, identity, trust, ord, coord, am, book, Money, nTrust, nFail, ghost>>
Tick == now < MaxTime /\ now' = now + 1
    /\ UNCHANGED <<World, ord, coord, am, book, Money, nFail, ghost>>

\* ERC-8001: the buyer proposes and accepts in one step, and the provider accepts. Nothing is reserved.
ProposeOrder(o) == \E p \in Prices :
    /\ coord[o].status = None /\ now < Deadline /\ (Trusted \/ NoTrustCheck)
    /\ coord' = [coord EXCEPT ![o] = [status |-> "Proposed", price |-> p, buyer |-> TRUE, provider |-> FALSE]]
    /\ UNCHANGED <<now, World, ord, am, book, Money, nFail, ghost>>
AcceptOrder(o) ==
    /\ coord[o].status = "Proposed" /\ now < Deadline
    /\ coord' = [coord EXCEPT ![o].status = "Ready", ![o].provider = TRUE]
    /\ UNCHANGED <<now, World, ord, am, book, Money, nFail, ghost>>
\* Execution of the coordination, the reservation and the escrow are one transaction of the desk.
FundOrder(o) == LET p == coord[o].price IN
    /\ coord[o].status = "Ready" /\ Live /\ (Trusted \/ NoTrustCheck)
    /\ p <= MaxPay /\ (p <= Available \/ NoBudgetCheck) /\ p <= desk
    /\ coord' = [coord EXCEPT ![o].status = "Executed"]
    /\ ord' = [ord EXCEPT ![o] = [stage |-> "Active", price |-> p, rev |-> 0, escrow |-> p]]
    /\ book' = [book EXCEPT ![o] = [open |-> TRUE, res |-> p, pend |-> 0, rev |-> 0]]
    /\ desk' = desk - p
    /\ ghost' = [ghost EXCEPT ![o].fundOk = Live /\ Trusted, ![o].complete = coord[o].buyer /\ coord[o].provider]
    /\ UNCHANGED <<now, World, am, settled, paid, nFail>>

\* ERC-8448: the supplement is reserved with the buyer's consent, and stays at the desk until the amendment is applied.
ProposeAmendment(o) == \E p \in Prices : LET s == p - book[o].res IN
    /\ ord[o].stage = "Active" /\ am[o].status \in {None, "Closed"} /\ ord[o].rev < MaxRev
    /\ Live /\ (Trusted \/ NoTrustCheck)
    /\ p >= book[o].res /\ p <= MaxOrder /\ s <= MaxPay /\ (s <= Available \/ NoBudgetCheck)
    /\ am' = [am EXCEPT ![o] = [status |-> "Proposed", base |-> ord[o].rev, price |-> p, buyer |-> TRUE, provider |-> FALSE]]
    /\ book' = [book EXCEPT ![o].res = p, ![o].pend = s]
    /\ ghost' = [ghost EXCEPT ![o].amendOk = Live /\ Trusted]
    /\ UNCHANGED <<now, World, ord, coord, Money, nFail>>
AcceptAmendment(o) ==
    /\ am[o].status = "Proposed" /\ now < Deadline
    /\ am' = [am EXCEPT ![o].status = "Ready", ![o].provider = TRUE]
    /\ UNCHANGED <<now, World, ord, coord, book, Money, nFail, ghost>>

Supplement(o) == am[o].price - ord[o].price
\* Freezing takes the allowance away. This is the only thing of the mandate that counts at execution.
Collectable(o) == Supplement(o) = 0 \/ ((mandate = "Active" \/ NoFreezeAllowance) /\ Supplement(o) <= desk)
Applicable(o) == ord[o].stage = "Active" /\ am[o].base = ord[o].rev /\ now < Deadline
CanExecute(o) == am[o].status = "Ready" /\ now < Deadline     \* anyone may: no authority and no trust is asked

ApplyAmendment(o) ==
    /\ CanExecute(o) /\ Applicable(o) /\ Collectable(o)
    /\ am' = [am EXCEPT ![o].status = "Executed"]
    /\ ord' = [ord EXCEPT ![o].price = am[o].price, ![o].rev = @ + 1, ![o].escrow = @ + Supplement(o)]
    /\ desk' = desk - Supplement(o)
    /\ ghost' = [ghost EXCEPT ![o].collectOk = Supplement(o) = 0 \/ mandate = "Active",
                              ![o].complete = @ /\ am[o].buyer /\ am[o].provider]
    /\ UNCHANGED <<now, World, coord, book, settled, paid, nFail>>
\* The attempt is used up and nothing else changes. The environment may also make a transfer fail for its own reasons.
RecordApplicationFailure(o) ==
    /\ CanExecute(o) /\ nFail < MaxFail
    /\ am' = [am EXCEPT ![o].status = "Executed"]
    /\ nFail' = nFail + 1
    /\ IF NoRollback THEN desk' = desk - Supplement(o) /\ ord' = ord ELSE UNCHANGED <<desk, ord>>
    /\ UNCHANGED <<now, World, coord, book, settled, paid, ghost>>
ExpireAmendment(o) ==
    /\ am[o].status \in {"Proposed", "Ready"} /\ now >= Deadline
    /\ am' = [am EXCEPT ![o].status = "Expired"]
    /\ UNCHANGED <<now, World, ord, coord, book, Money, nFail, ghost>>
\* The desk reads the order contract and brings the mandate's record in line.
Reconcile(o) ==
    /\ am[o].status \in {"Executed", "Expired"} \cup (IF EarlyRelease THEN {"Ready"} ELSE {})
    /\ am' = [am EXCEPT ![o].status = IF @ = "Ready" THEN @ ELSE "Closed"]
    /\ book' = [book EXCEPT ![o] = IF ord[o].rev = book[o].rev
                                   THEN [@ EXCEPT !.res = @ - book[o].pend, !.pend = 0]
                                   ELSE [@ EXCEPT !.rev = ord[o].rev, !.pend = 0]]
    /\ UNCHANGED <<now, World, ord, coord, Money, nFail, ghost>>

\* Delivery and acceptance in one step. When frozen the owner does it, so no mandate is asked. Trust is not asked either.
CompleteOrder(o) ==
    /\ (ord[o].stage = "Active" \/ (DoubleSettle /\ ord[o].stage = "Settled")) /\ am[o].status \in {None, "Closed"} /\ now < Deadline
    /\ ord' = [ord EXCEPT ![o].stage = "Settled", ![o].escrow = 0]
    /\ paid' = paid + ord[o].price /\ settled' = settled + ord[o].price
    /\ book' = [book EXCEPT ![o].open = FALSE, ![o].res = 0]
    /\ ghost' = [ghost EXCEPT ![o].settlements = @ + 1]
    /\ UNCHANGED <<now, World, coord, am, desk, nFail>>
\* After the deadline the escrow goes back; an agreement that was never funded ends too.
ExpireOrder(o) ==
    /\ now >= Deadline
    /\ \/ /\ ord[o].stage = "Active" /\ am[o].status \in {None, "Closed"}
          /\ ord' = [ord EXCEPT ![o].stage = "Refunded", ![o].escrow = 0]
          /\ desk' = desk + ord[o].escrow
          /\ book' = [book EXCEPT ![o].open = FALSE, ![o].res = 0]
          /\ UNCHANGED coord
       \/ /\ coord[o].status \in {"Proposed", "Ready"}
          /\ coord' = [coord EXCEPT ![o].status = "Expired"]
          /\ UNCHANGED <<ord, desk, book>>
    /\ UNCHANGED <<now, World, am, settled, paid, nFail, ghost>>

OrderStep(o) ==
    \/ ProposeOrder(o) \/ AcceptOrder(o) \/ FundOrder(o) \/ ProposeAmendment(o) \/ AcceptAmendment(o) \/ ApplyAmendment(o)
    \/ RecordApplicationFailure(o) \/ ExpireAmendment(o) \/ Reconcile(o) \/ CompleteOrder(o) \/ ExpireOrder(o)
Next == RegisterIdentity \/ EstablishTrust \/ WithdrawTrust \/ CreateMandate \/ FreezeMandate \/ Tick
        \/ \E o \in Orders : OrderStep(o)
Spec == Init /\ [][Next]_vars

------------------------------------------------------------------------------
Statuses == {None, "Proposed", "Ready", "Executed", "Expired", "Closed"}
Amounts  == 0..(2 * Budget + MaxOrder)
TypeOK ==
    /\ now \in 0..MaxTime /\ identity \in BOOLEAN /\ trust \in {None, "Trusted"} /\ mandate \in {None, "Active", "Frozen"}
    /\ \A o \in Orders :
         /\ ord[o].stage \in {None, "Active", "Settled", "Refunded"} /\ ord[o].price \in Amounts /\ ord[o].escrow \in Amounts
         /\ ord[o].rev \in 0..MaxRev /\ coord[o].status \in Statuses \ {"Closed"} /\ am[o].status \in Statuses
         /\ book[o].res \in Amounts /\ book[o].pend \in Amounts
    /\ settled \in Amounts /\ desk \in Amounts /\ paid \in Amounts

BudgetConservation == Reserved + settled <= Budget
MoneyConservation  == desk + Escrowed + paid = Budget
\* The mandate's record is the escrow plus what may still be collected. So nothing is counted twice.
NoDuplicateAccounting == \A o \in Orders :
    IF ord[o].rev = book[o].rev THEN book[o].res = ord[o].escrow + book[o].pend ELSE book[o].res = ord[o].escrow
SettledIsPaid == settled = paid
ParticipantCompleteness == \A o \in Orders : ghost[o].complete
UniqueSettlement == \A o \in Orders : ghost[o].settlements <= 1
AuthorityRequirements == \A o \in Orders : ghost[o].fundOk /\ ghost[o].amendOk /\ ghost[o].collectOk
TerminalConsistency == \A o \in Orders :
    /\ ord[o].stage \in {"Settled", "Refunded"} => ord[o].escrow = 0 /\ ~book[o].open /\ book[o].res = 0
    /\ ord[o].stage = "Active" <=> book[o].open
OrderNeedsAgreement == \A o \in Orders : ord[o].stage # None <=> coord[o].status = "Executed"

MonotonicRevision == [][\A o \in Orders : ord'[o].rev \in {ord[o].rev, ord[o].rev + 1}]_vars
\* The price of an initial agreement never changes, and a finished order stays as it is.
ImmutableIdentity == [][\A o \in Orders : /\ ord[o].stage # None => ord'[o].stage # None /\ coord'[o] = coord[o]
                                          /\ ord[o].stage \in {"Settled", "Refunded"} => ord'[o] = ord[o]]_vars
\* The revision, the price and the escrow move together, and the desk pays exactly the difference.
AtomicFunding == [][\A o \in Orders : ord[o].stage = "Active" /\ ord'[o].stage = "Active" =>
    /\ ord'[o].price - ord[o].price = ord'[o].escrow - ord[o].escrow
    /\ ord'[o].price # ord[o].price => ord'[o].rev = ord[o].rev + 1]_vars
\* Consent is a snapshot: these must FAIL. Applying asks for no trust, and for no mandate when there is nothing to collect.
AppliedWhileTrusted == [][\A o \in Orders : ord'[o].rev > ord[o].rev => Trusted]_vars
AppliedWhileActive  == [][\A o \in Orders : ord'[o].rev > ord[o].rev => mandate = "Active"]_vars
\* Controls that must FAIL: the model reaches the interesting states.
NeverAmendedAndSettled == ~\E o \in Orders : ord[o].stage = "Settled" /\ ord[o].rev > 0
NeverRetried == ~\E o \in Orders : nFail > 0 /\ ord[o].rev > 0

------------------------------------------------------------------------------
\* Liveness, under named assumptions only.
Ends == \A o \in Orders : WF_vars(ExpireAmendment(o)) /\ WF_vars(Reconcile(o)) /\ WF_vars(ExpireOrder(o))
\* The clock runs, and somebody closes what has expired. Neither the provider nor the agent has to act before the deadline.
LiveSpec    == Spec /\ WF_vars(Tick) /\ Ends
LiveNoClock == Spec /\ Ends
EveryOrderEnds == \A o \in Orders : (ord[o].stage = "Active") ~> (ord[o].stage \in {"Settled", "Refunded"})
BudgetComesBack == <>[](Reserved = 0)
=============================================================================
