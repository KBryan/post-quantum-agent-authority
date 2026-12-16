---------------------------- MODULE PrivacyCascade ----------------------------
(***************************************************************************)
(* Research model (docs/research/). Privacy as a RELATIONAL property,       *)
(* checked by bounded self-composition.                                    *)
(*                                                                         *)
(* Two principals s1 and s2 register one pseudonym each through a cascade  *)
(* of N mixes (Chaum's roster, M79/9 p. 5). Two copies of the whole system *)
(* run in lockstep:                                                        *)
(*                                                                         *)
(*   copy A:  s1 -> pseudonym 1,  s2 -> pseudonym 2                        *)
(*   copy B:  s1 -> pseudonym 2,  s2 -> pseudonym 1                        *)
(*                                                                         *)
(* Every action (who submits, when a mix fires, what the adversary         *)
(* injects, replays or blocks, which pseudonym acts on chain, who is       *)
(* revoked) is applied to BOTH copies with the same parameters. That is a  *)
(* fixed coupling of the two executions. The invariant ObsEqual says that  *)
(* the adversary's observation sequence is the same in both copies.        *)
(*                                                                         *)
(* What a passing check establishes, and nothing more:                     *)
(*   within these bounds, for every execution of copy A there is an        *)
(*   execution of copy B (the coupled one) with the same observations, and *)
(*   vice versa, in a SYMBOLIC model. A ciphertext under an honest mix's   *)
(*   key is an opaque value of known size; a corrupted mix's layer is      *)
(*   transparent. So the adversary cannot tell which principal holds which *)
(*   pseudonym, POSSIBILISTICALLY.                                         *)
(*                                                                         *)
(* It is NOT:                                                              *)
(*   - a computational indistinguishability proof;                         *)
(*   - a probabilistic or statistical anonymity measure;                   *)
(*   - a result for more principals, mixes, epochs or steps.               *)
(*                                                                         *)
(* A violation under the fixed coupling is a CANDIDATE distinguisher only. *)
(* Each control's counterexample is argued to be a real one in             *)
(* tla/privacy/README.md.                                                  *)
(*                                                                         *)
(* Observation function (what the adversary sees):                         *)
(*   - submissions: sender, plus the item masked by the keys it holds;     *)
(*   - every mix firing:                                                   *)
(*       - an honest mix with lexicographic output: the bag of masked      *)
(*         outputs;                                                        *)
(*       - an honest FIFO mix, or a corrupted mix: the sequence of masked  *)
(*         outputs in arrival order;                                       *)
(*   - injections, replays and blocks;                                     *)
(*   - on-chain actions by pseudonyms, and revocations.                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS N,                    \* number of mixes; mixes are 1..N in processing order
          Corrupt,              \* corrupted mixes
          Threshold,            \* a mix fires only with at least this many items
          MaxChaff, MaxReplay,
          BugFIFO,              \* honest mixes forward in arrival order
          BugNoBatchAssumption, \* drop PA-BATCH: the honest mix may hold one honest item
          BugNoReplayCache,     \* mixes do not refuse repeated items
          BugTargetedRevoke,    \* revocation publicly invalidates the principal's pseudonym
          BugFeeLink            \* a pseudonym's on-chain action is paid by its principal

ASSUME N \in Nat \ {0} /\ Corrupt \subseteq 1..N /\ MaxChaff \in 0..2

Senders == {"s1", "s2"}
Copies  == {"A", "B"}
Pseudo  == {1, 2}                       \* pseudonyms; 0 is the adversary's chaff payload
ChaffIds == <<"c1", "c2">>
Assign == [c \in Copies |->
             IF c = "A" THEN [s \in Senders |-> IF s = "s1" THEN 1 ELSE 2]
                        ELSE [s \in Senders |-> IF s = "s1" THEN 2 ELSE 1]]
Owner(c, p) == CHOOSE s \in Senders : Assign[c][s] = p
Route == [i \in 1..N |-> i]

Item(id, adv, payload) == [id |-> id, adv |-> adv, layers |-> Route, payload |-> payload]
HonestItem(c, s) == Item(s, FALSE, Assign[c][s])
Peel(it) == [it EXCEPT !.layers = Tail(it.layers)]

RECURSIVE Mask(_)
Mask(it) ==
  IF it.adv THEN <<"adv">>                       \* the adversary knows its own items
  ELSE IF it.layers = <<>> THEN <<"plain", it.payload>>
  ELSE IF Head(it.layers) \in Corrupt THEN Mask(Peel(it))
  ELSE <<"opaque", Len(it.layers)>>

Forms == {<<"adv">>} \cup {<<"plain", p>> : p \in Pseudo} \cup {<<"opaque", i>> : i \in 1..N}
BagOf(s) == [f \in Forms |-> Cardinality({j \in 1..Len(s) : Mask(s[j]) = f})]
SeqMask(s) == [j \in 1..Len(s) |-> Mask(s[j])]
HonestIds(s) == {s[j].id : j \in {j2 \in 1..Len(s) : ~s[j2].adv}}

VARIABLES submitted, blocked, chaff, replays, revoked, acted, buf, seen, obs
vars == <<submitted, blocked, chaff, replays, revoked, acted, buf, seen, obs>>

Init ==
  /\ submitted = {} /\ blocked = {} /\ chaff = 0 /\ replays = 0
  /\ revoked = {} /\ acted = {}
  /\ buf  = [c \in Copies |-> [i \in 1..N+1 |-> <<>>]]   \* buf[c][N+1] = delivered
  /\ seen = [c \in Copies |-> [i \in 1..N |-> {}]]
  /\ obs  = [c \in Copies |-> <<>>]

Submit(s) ==
  /\ s \notin submitted \cup blocked
  /\ submitted' = submitted \cup {s}
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![1] = Append(@, HonestItem(c, s))]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"submit", s, Mask(HonestItem(c, s))>>)]
  /\ UNCHANGED <<blocked, chaff, replays, revoked, acted, seen>>

\* PADV-SEL: the network adversary stops an honest sender from ever reaching the mix.
Block(s) ==
  /\ BugNoBatchAssumption
  /\ s \notin submitted \cup blocked
  /\ blocked' = blocked \cup {s}
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"blocked", s>>)]
  /\ UNCHANGED <<submitted, chaff, replays, revoked, acted, buf, seen>>

Chaff ==
  /\ chaff < MaxChaff
  /\ chaff' = chaff + 1
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![1] = Append(@, Item(ChaffIds[chaff + 1], TRUE, 0))]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"inject">>)]
  /\ UNCHANGED <<submitted, blocked, replays, revoked, acted, seen>>

\* The adversary resubmits a copy of an honest item it saw on the wire.
Replay(s) ==
  /\ s \in submitted
  /\ replays < MaxReplay
  /\ replays' = replays + 1
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![1] = Append(@, HonestItem(c, s))]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"replay", s, Mask(HonestItem(c, s))>>)]
  /\ UNCHANGED <<submitted, blocked, chaff, revoked, acted, seen>>

\* Mix i keeps the first copy of each item it has not seen in this key epoch.
Keep(c, i, j) ==
  LET in == buf[c][i] IN
    \/ BugNoReplayCache
    \/ /\ in[j].id \notin seen[c][i]
       /\ \A j2 \in 1..(j - 1) : in[j2].id # in[j].id

Kept(c, i) ==
  LET in == buf[c][i]
      idx == [j \in 1..Len(in) |-> j]
  IN [k \in 1..Len(SelectSeq(idx, LAMBDA j : Keep(c, i, j))) |->
        Peel(in[SelectSeq(idx, LAMBDA j : Keep(c, i, j))[k]])]

\* Lexicographic output: a function of the output contents only. Contents are
\* (layers, payload), with no sender, so sorting by payload is such a function.
Ordered(c, i) ==
  IF i \notin Corrupt /\ ~BugFIFO
  THEN SortSeq(Kept(c, i), LAMBDA x, y : x.payload < y.payload)
  ELSE Kept(c, i)

FireObs(c, i) ==
  IF i \in Corrupt THEN <<"corrupt", i, SeqMask(Kept(c, i))>>
  ELSE IF BugFIFO THEN <<"fifo", i, SeqMask(Kept(c, i))>>
  ELSE <<"batch", i, BagOf(Kept(c, i))>>

Fire(i) ==
  /\ Len(buf["A"][i]) >= Threshold
  \* PA-BATCH, an ASSUMPTION about the schedule, not something a mix can check: the batch
  \* holds no honest item or at least two distinct honest items.
  /\ BugNoBatchAssumption \/ Cardinality(HonestIds(buf["A"][i])) # 1
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![i] = <<>>, ![i + 1] = @ \o Ordered(c, i)]]
  /\ seen' = [c \in Copies |-> [seen[c] EXCEPT ![i] = @ \cup {buf[c][i][j].id : j \in 1..Len(buf[c][i])}]]
  /\ obs' = [c \in Copies |-> Append(obs[c], FireObs(c, i))]
  /\ UNCHANGED <<submitted, blocked, chaff, replays, revoked, acted>>

\* A pseudonym acts on chain. The coupling is by pseudonym: the same pseudonym acts in
\* both copies (its owner differs). The fee payer is public.
Act(p) ==
  /\ p \notin acted
  /\ acted' = acted \cup {p}
  /\ obs' = [c \in Copies |-> Append(obs[c],
              IF BugFeeLink THEN <<"act", p, "payer", Owner(c, p)>> ELSE <<"act", p>>)]
  /\ UNCHANGED <<submitted, blocked, chaff, replays, revoked, buf, seen>>

\* Revocation by epoch: public that s is revoked, no pseudonym named (CP4 design).
EpochRevoke(s) ==
  /\ s \notin revoked
  /\ revoked' = revoked \cup {s}
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"revoke", s>>)]
  /\ UNCHANGED <<submitted, blocked, chaff, replays, acted, buf, seen>>

\* Targeted revocation: s is revoked and its pseudonym is publicly invalidated.
TargetedRevoke(s) ==
  /\ BugTargetedRevoke
  /\ s \notin revoked
  /\ revoked' = revoked \cup {s}
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"invalidate", s, Assign[c][s]>>)]
  /\ UNCHANGED <<submitted, blocked, chaff, replays, acted, buf, seen>>

Next ==
  \/ \E s \in Senders : Submit(s) \/ Block(s) \/ Replay(s) \/ EpochRevoke(s) \/ TargetedRevoke(s)
  \/ Chaff
  \/ \E i \in 1..N : Fire(i)
  \/ \E p \in Pseudo : Act(p)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* The relational property, checked as an invariant of the self-composed system.
ObsEqual == obs["A"] = obs["B"]

\* Reachability canary, expected VIOLATED: both pseudonyms reach the roster.
CanDeliver == Cardinality({j \in 1..Len(buf["A"][N + 1]) : ~buf["A"][N + 1][j].adv}) < 2
=============================================================================
