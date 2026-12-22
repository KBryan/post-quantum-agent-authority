------------------------ MODULE HistoricalAuthority ------------------------
(* One agent, one intent with two participants, one trust edge, one log. The chain is an append-only sequence of      *)
(* events; its index is the canonical position (block, transaction, log). BlockOf groups positions into blocks. A     *)
(* verifier may look at any time, with or without the trust history, at positions or only at whole blocks.            *)
(* The properties say what a verdict about the execution may do as the chain grows. Bounds: MaxLen events, two owners,*)
(* two PQ keys, BlockSize events per block. Signatures and hashes are abstract.                                       *)
EXTENDS Naturals, Sequences

CONSTANTS MaxLen, BlockSize,
          Precise,        \* TRUE: read trust at the execution's position; FALSE: at the end of its block
          AtExecution,    \* TRUE: evaluate at the execution's position; FALSE: evaluate with the state now
          Gated,          \* TRUE: the coordinator checks trust when it executes
          MissingIsFalse  \* TRUE: a verifier without the trust history answers FALSE instead of UNKNOWN

Events == {"propose", "acceptA", "acceptB", "cancel", "trust", "revoke", "rotate", "recover", "sell", "buyback", "execute", "attest"}
VARIABLES chain, history   \* history: does the verifier hold the trust history?
vars == <<chain, history>>

Has(s, e) == \E i \in 1..Len(s) : s[i] = e
Pre(n) == SubSeq(chain, 1, n)
Last(s, S) == IF \E i \in 1..Len(s) : s[i] \in S
              THEN s[CHOOSE i \in 1..Len(s) : s[i] \in S /\ \A j \in (i+1)..Len(s) : s[j] \notin S] ELSE "none"

TrustIn(s)    == Last(s, {"trust", "revoke"}) = "trust"
OwnerA(s)     == Last(s, {"sell", "buyback"}) # "sell"
ReadyIn(s)    == Has(s, "propose") /\ Has(s, "acceptA") /\ Has(s, "acceptB") /\ ~Has(s, "cancel")
KeyIn(s)      == IF Has(s, "rotate") THEN "k2" ELSE "k1"

Init == chain = <<>> /\ history \in BOOLEAN

Guard(e) ==
  CASE e = "propose" -> ~Has(chain, "propose")
    [] e \in {"acceptA", "acceptB"} -> Has(chain, "propose") /\ ~Has(chain, e) /\ ~Has(chain, "cancel") /\ ~Has(chain, "execute")
    [] e = "cancel"  -> Has(chain, "propose") /\ ~Has(chain, "cancel") /\ ~Has(chain, "execute")
    [] e = "trust"   -> ~TrustIn(chain)
    [] e = "revoke"  -> TrustIn(chain)
    [] e = "rotate"  -> ~Has(chain, "rotate")
    [] e = "recover" -> ~Has(chain, "recover")
    [] e = "sell"    -> ~Has(chain, "sell")
    [] e = "buyback" -> Has(chain, "sell") /\ ~Has(chain, "buyback")
    [] e = "execute" -> ReadyIn(chain) /\ ~Has(chain, "execute") /\ (Gated => TrustIn(chain))
    [] e = "attest"  -> ~Has(chain, "attest")

Next == /\ Len(chain) < MaxLen
        /\ \E e \in Events : Guard(e) /\ chain' = Append(chain, e)
        /\ UNCHANGED history
Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
(* The verifier. X(s) is the execution's position in a chain s, 0 if none. *)
X(s) == IF Has(s, "execute") THEN CHOOSE i \in 1..Len(s) : s[i] = "execute" ELSE 0
BlockEnd(n) == ((n - 1) \div BlockSize + 1) * BlockSize
Min(a, b) == IF a < b THEN a ELSE b
Tri(b) == IF b THEN "T" ELSE "F"
At(s, n) == SubSeq(s, 1, Min(n, Len(s)))

StateFor(s)  == IF AtExecution THEN At(s, X(s) - 1) ELSE s
\* Only final blocks are read: a verdict waits until the execution's block is complete.
Final(s)     == X(s) # 0 /\ Len(s) >= BlockEnd(X(s))
Identity(s)  == IF ~Final(s) THEN "U" ELSE Tri(OwnerA(StateFor(s)))
Signing(s)   == IF ~Final(s) THEN "U" ELSE Tri(KeyIn(StateFor(s)) = "k1")
Consent(s)   == IF ~Final(s) THEN "U" ELSE Tri(ReadyIn(StateFor(s)))
Trust(s)     == IF ~Final(s) THEN "U"
                ELSE IF ~history THEN (IF MissingIsFalse THEN "F" ELSE "U")
                ELSE IF ~AtExecution THEN Tri(TrustIn(s))
                ELSE Tri(TrustIn(IF Precise THEN At(s, X(s) - 1) ELSE At(s, BlockEnd(X(s)))))
And(S) == IF "F" \in S THEN "F" ELSE IF "U" \in S THEN "U" ELSE "T"
Verdict(s) == And({Identity(s), Consent(s), Trust(s)})

\* What was true when the execution happened, by definition of the chain.
Truth(s) == LET p == At(s, X(s) - 1) IN OwnerA(p) /\ ReadyIn(p) /\ TrustIn(p)

(* Properties *)
Sound          == Verdict(chain) = "T" => Truth(chain)
NoFalseDenial  == Verdict(chain) = "F" => ~Truth(chain)
Decided(s, t)  == Verdict(s) \in {"T", "F"} => Verdict(t) = Verdict(s)
NoRewrite      == [][Decided(chain, chain')]_vars
SigningStable  == [][Signing(chain) \in {"T", "F"} => Signing(chain') = Signing(chain)]_vars
GateImpliesTrust == Gated => (X(chain) # 0 => TrustIn(At(chain, X(chain) - 1)))
\* Reachability checks: each is expected to be violated, which shows the model is not vacuous.
NeverAuthorised == Verdict(chain) # "T"
NeverExecutedUntrusted == ~(Final(chain) /\ history /\ Trust(chain) = "F" /\ Consent(chain) = "T")
\* An authorised execution whose log-signing key had been retired: the log key is not part of the authorisation.
NeverAuthorisedWithRetiredKey == ~(Verdict(chain) = "T" /\ Signing(chain) = "F")
=============================================================================
