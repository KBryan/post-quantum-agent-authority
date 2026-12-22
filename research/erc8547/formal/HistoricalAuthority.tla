------------------------ MODULE HistoricalAuthority ------------------------
(* One agent, one intent with two participants, one trust edge, one log.                                             *)
(* The world has live state (owner, trusted, accepted, ...), updated by each event, and an append-only event log      *)
(* whose index is the canonical position. When the intent executes, `truth` records what the live state said. The     *)
(* verifier never sees live state: it replays the log, at any later time, with or without the trust history.          *)
(* The properties compare the two. Bounds: MaxLen events, BlockSize events to a block. Signatures are abstract.       *)
EXTENDS Naturals, Sequences

CONSTANTS MaxLen, BlockSize,
          Precise,        \* TRUE: replay up to the execution's position; FALSE: to the end of its block
          AtExecution,    \* TRUE: evaluate at the execution; FALSE: with the whole log, as of now
          Gated,          \* TRUE: the coordinator checks trust when it executes
          MissingIsFalse  \* TRUE: a verifier without the trust history answers FALSE instead of UNKNOWN

VARIABLES chain, history,                                         \* the log, and whether the verifier holds trust events
          owner, trusted, accepted, cancelled, key, recovered,    \* live state
          truth                                                   \* recorded at the execution; done is FALSE before it
live  == <<owner, trusted, accepted, cancelled, key, recovered>>
vars  == <<chain, history, live, truth>>

Init == /\ chain = <<>> /\ history \in BOOLEAN
        /\ owner = "A" /\ trusted = FALSE /\ accepted = {} /\ cancelled = FALSE /\ key = "k1" /\ recovered = FALSE
        /\ truth = [done |-> FALSE, owner |-> FALSE, trust |-> FALSE, key |-> FALSE, recovered |-> FALSE]

Has(e) == \E i \in 1..Len(chain) : chain[i] = e
Log(e) == Len(chain) < MaxLen /\ chain' = Append(chain, e) /\ UNCHANGED history
Open   == Has("propose") /\ ~cancelled /\ ~truth.done

Propose   == ~Has("propose") /\ Log("propose") /\ UNCHANGED <<live, truth>>
Accept(p) == /\ Open /\ p \notin accepted /\ accepted' = accepted \cup {p} /\ Log(IF p = "A" THEN "acceptA" ELSE "acceptB")
             /\ UNCHANGED <<owner, trusted, cancelled, key, recovered, truth>>
Cancel    == Open /\ cancelled' = TRUE /\ Log("cancel") /\ UNCHANGED <<owner, trusted, accepted, key, recovered, truth>>
Trust     == ~trusted /\ trusted' = TRUE /\ Log("trust") /\ UNCHANGED <<owner, accepted, cancelled, key, recovered, truth>>
Revoke    == trusted /\ trusted' = FALSE /\ Log("revoke") /\ UNCHANGED <<owner, accepted, cancelled, key, recovered, truth>>
Rotate    == /\ key = "k1" /\ owner = "A" /\ key' = "k2" /\ Log("rotate")
             /\ UNCHANGED <<owner, trusted, accepted, cancelled, recovered, truth>>
\* The account's own key is replaced. The recorded acceptance stays, as in ERC-8001.
Recover   == ~recovered /\ recovered' = TRUE /\ Log("recover") /\ UNCHANGED <<owner, trusted, accepted, cancelled, key, truth>>
\* A sale ends the binding for good: buying the identity back does not restore it.
Sell      == /\ owner = "A" /\ ~Has("sell") /\ owner' = "C" /\ key' = "none" /\ Log("sell")
             /\ UNCHANGED <<trusted, accepted, cancelled, recovered, truth>>
BuyBack   == owner = "C" /\ owner' = "A" /\ Log("buyback") /\ UNCHANGED <<trusted, accepted, cancelled, key, recovered, truth>>
Execute   == /\ Open /\ accepted = {"A", "B"} /\ (Gated => trusted) /\ Log("execute")
             /\ truth' = [done |-> TRUE, owner |-> owner = "A", trust |-> trusted, key |-> key = "k1", recovered |-> recovered]
             /\ UNCHANGED live
\* A transfer made outside the coordinator: what a verifier sees when there was no consented execution.
Direct    == ~Has("direct") /\ Log("direct") /\ UNCHANGED <<live, truth>>

Next == Propose \/ Accept("A") \/ Accept("B") \/ Cancel \/ Trust \/ Revoke \/ Rotate \/ Recover \/ Sell \/ BuyBack \/ Execute \/ Direct
Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
(* The verifier: functions of the log s alone. *)
At(s, n)    == SubSeq(s, 1, IF n < Len(s) THEN n ELSE Len(s))
In(s, e)    == \E i \in 1..Len(s) : s[i] = e
Pos(s, e)   == IF In(s, e) THEN CHOOSE i \in 1..Len(s) : s[i] = e ELSE 0
BlockEnd(n) == ((n - 1) \div BlockSize + 1) * BlockSize
LastOf(s, S) == LET I == {i \in 1..Len(s) : s[i] \in S} IN IF I = {} THEN "none" ELSE s[CHOOSE i \in I : \A j \in I : j <= i]
Tri(b)      == IF b THEN "T" ELSE "F"
And(S)      == IF "F" \in S THEN "F" ELSE IF "U" \in S THEN "U" ELSE "T"

View(s, x)  == IF ~AtExecution THEN s ELSE IF Precise THEN At(s, x - 1) ELSE At(s, BlockEnd(x))
Final(s, x) == x # 0 /\ Len(s) >= BlockEnd(x)                    \* only complete blocks are read
IdentityV(s, x) == IF ~Final(s, x) THEN "U" ELSE Tri(LastOf(View(s, x), {"sell", "buyback"}) # "sell")
SigningV(s, x)  == IF ~Final(s, x) THEN "U" ELSE Tri(LastOf(View(s, x), {"rotate", "sell"}) = "none")
TrustV(s, x)    == IF ~Final(s, x) THEN "U" ELSE IF ~history THEN (IF MissingIsFalse THEN "F" ELSE "U")
                   ELSE Tri(LastOf(View(s, x), {"trust", "revoke"}) = "trust")
ConsentV(s, x)  == IF ~Final(s, x) THEN "U" ELSE Tri(x = Pos(s, "execute") /\ In(s, "acceptA") /\ In(s, "acceptB"))
Verdict(s, x)   == And({IdentityV(s, x), TrustV(s, x), ConsentV(s, x)})
X == Pos(chain, "execute")
D == Pos(chain, "direct")

(* Properties *)
Sound         == Verdict(chain, X) = "T" => truth.done /\ truth.owner /\ truth.trust
NoFalseDenial == Verdict(chain, X) = "F" => ~(truth.owner /\ truth.trust)
SigningTrue   == SigningV(chain, X) # "U" => (SigningV(chain, X) = "T") = truth.key
DirectNever   == Verdict(chain, D) # "T"
Kept(v(_, _), x, y) == v(chain, x) # "U" => v(chain', y) = v(chain, x)
NoRewrite     == [][Kept(Verdict, X, X') /\ Kept(Verdict, D, D')]_vars
SigningStable == [][Kept(SigningV, X, X')]_vars
\* Reachability: each is expected to be violated, which shows the case exists in the model.
NeverAuthorised              == Verdict(chain, X) # "T"
NeverExecutedUntrusted       == ~(TrustV(chain, X) = "F" /\ ConsentV(chain, X) = "T")
NeverAuthorisedWithRetiredKey == ~(Verdict(chain, X) = "T" /\ SigningV(chain, X) = "F")
NeverAuthorisedAfterRecovery == ~(Verdict(chain, X) = "T" /\ truth.recovered)
=============================================================================
