---------------------------- MODULE PrivacyEpochs ----------------------------
(***************************************************************************)
(* Research model (docs/research/privacy-epochs-study.md). It extends the  *)
(* bounded self-composition of PrivacyCascade.tla to:                      *)
(*   - three principals: the challenge pair s1, s2 and a bystander s3;     *)
(*   - two epochs, with fresh pseudonyms in each;                          *)
(*   - a mix key rotation and replay-cache reset at the epoch boundary;    *)
(*   - adversarial replays of items seen in any earlier epoch;             *)
(*   - public revocation of the bystander between epochs.                  *)
(*                                                                         *)
(* Two copies run in lockstep, with every action applied to both with the  *)
(* same parameters. In copy B, s1's and s2's pseudonyms are swapped in     *)
(* each epoch in SwapIn. ObsEqual says the observation sequences are       *)
(* equal.                                                                  *)
(*   SwapIn = {1, 2}: within-epoch unlinkability, across two epochs.       *)
(*   SwapIn = {2}:    cross-epoch unlinkability: epoch 1 is identical in   *)
(*                    both copies, so equality means it does not help link *)
(*                    epoch 2.                                             *)
(*                                                                         *)
(* The observation function is PrivacyCascade.tla's. Symbolic, possibilistic*)
(* and bounded: not a computational or probabilistic anonymity result.     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS N, Corrupt, Threshold, MaxChaff, MaxReplay, SwapIn,
          AdvBystander,          \* the adversary knows s3's items (s3 is its own principal)
          BugResetWithoutRotate, \* caches reset at the boundary, but keys are not rotated
          BugNoBatchAssumption,  \* drop PA-BATCH; the adversary may also block senders
          SingleBatch            \* each mix fires once per epoch, at the deadline (added after
                                 \* the first run: see privacy-epochs-study.md section 3)

ASSUME N \in Nat \ {0} /\ Corrupt \subseteq 1..N /\ SwapIn \subseteq {1, 2} /\ MaxChaff \in 0..2

Senders == {"s1", "s2", "s3"}
Copies  == {"A", "B"}
Epochs  == {1, 2}
ChaffIds == <<<<"chaff", 1>>, <<"chaff", 2>>>>

Base(e, s) == (e - 1) * 3 + (CASE s = "s1" -> 1 [] s = "s2" -> 2 [] s = "s3" -> 3)
Assign(c, e, s) ==
  IF c = "B" /\ e \in SwapIn /\ s \in {"s1", "s2"}
  THEN Base(e, IF s = "s1" THEN "s2" ELSE "s1")
  ELSE Base(e, s)
Route == [i \in 1..N |-> i]

HonestItem(c, s, e) ==
  [id |-> <<s, e>>, adv |-> (AdvBystander /\ s = "s3"), kep |-> e, layers |-> Route,
   payload |-> Assign(c, e, s)]
ChaffItem(k, e) == [id |-> ChaffIds[k], adv |-> TRUE, kep |-> e, layers |-> Route, payload |-> 0]
Peel(it) == [it EXCEPT !.layers = Tail(it.layers)]

RECURSIVE Mask(_)
Mask(it) ==
  IF it.adv THEN <<"adv">>
  ELSE IF it.layers = <<>> THEN <<"plain", it.payload>>
  ELSE IF Head(it.layers) \in Corrupt THEN Mask(Peel(it))
  ELSE <<"opaque", Len(it.layers)>>

MaskSet(s) == {Mask(s[j]) : j \in 1..Len(s)}
BagOf(s) == [f \in MaskSet(s) |-> Cardinality({j \in 1..Len(s) : Mask(s[j]) = f})]
SeqMask(s) == [j \in 1..Len(s) |-> Mask(s[j])]
HonestIds(s) == {s[j].id : j \in {j2 \in 1..Len(s) : ~s[j2].adv}}

VARIABLES epoch, submitted, blocked, revoked, wire, chaff, replays, buf, seen, fired, obs
vars == <<epoch, submitted, blocked, revoked, wire, chaff, replays, buf, seen, fired, obs>>

\* The epoch's deadline has passed for mix 1: every principal not revoked has submitted or been
\* blocked in this epoch.
Deadline == \A s \in Senders \ revoked : <<s, epoch>> \in submitted \cup blocked

Init ==
  /\ epoch = 1
  /\ submitted = {} /\ blocked = {} /\ revoked = {} /\ wire = {}
  /\ chaff = 0 /\ replays = 0
  /\ buf  = [c \in Copies |-> [i \in 1..N+1 |-> <<>>]]
  /\ seen = [c \in Copies |-> [i \in 1..N |-> {}]]
  /\ fired = [i \in 1..N |-> FALSE]
  /\ obs  = [c \in Copies |-> <<>>]

Submit(s) ==
  /\ s \notin revoked
  /\ <<s, epoch>> \notin submitted \cup blocked
  /\ submitted' = submitted \cup {<<s, epoch>>}
  /\ wire' = wire \cup {<<s, epoch>>}
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![1] = Append(@, HonestItem(c, s, epoch))]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"submit", s, epoch, Mask(HonestItem(c, s, epoch))>>)]
  /\ UNCHANGED <<epoch, blocked, revoked, chaff, replays, seen, fired>>

Block(s) ==
  /\ BugNoBatchAssumption
  /\ <<s, epoch>> \notin submitted \cup blocked
  /\ blocked' = blocked \cup {<<s, epoch>>}
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"blocked", s, epoch>>)]
  /\ UNCHANGED <<epoch, submitted, revoked, wire, chaff, replays, buf, seen, fired>>

Chaff ==
  /\ chaff < MaxChaff
  /\ chaff' = chaff + 1
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![1] = Append(@, ChaffItem(chaff + 1, epoch))]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"inject", epoch>>)]
  /\ UNCHANGED <<epoch, submitted, blocked, revoked, wire, replays, seen, fired>>

\* The adversary resubmits a copy of an honest item it saw on the wire, from ANY epoch.
Replay(x) ==
  /\ x \in wire
  /\ replays < MaxReplay
  /\ replays' = replays + 1
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![1] = Append(@, HonestItem(c, x[1], x[2]))]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"replay", x, Mask(HonestItem(c, x[1], x[2]))>>)]
  /\ UNCHANGED <<epoch, submitted, blocked, revoked, wire, chaff, seen, fired>>

\* Mix i opens an item only under the current epoch's key: after a rotation, an earlier
\* epoch's layer does not open (Rust: old_epoch_item_does_not_open_after_rotation). The
\* cache refuses repeats within the key epoch.
Keep(c, i, j) ==
  LET in == buf[c][i] IN
    /\ (in[j].kep = epoch \/ BugResetWithoutRotate)
    /\ in[j].id \notin seen[c][i]
    /\ \A j2 \in 1..(j - 1) : in[j2].id # in[j].id

Kept(c, i) ==
  LET in == buf[c][i]
      idx == [j \in 1..Len(in) |-> j]
      sel == SelectSeq(idx, LAMBDA j : Keep(c, i, j))
  IN [k \in 1..Len(sel) |-> Peel(in[sel[k]])]

Ordered(c, i) ==
  IF i \notin Corrupt THEN SortSeq(Kept(c, i), LAMBDA x, y : x.payload < y.payload) ELSE Kept(c, i)

FireObs(c, i) ==
  IF i \in Corrupt THEN <<"corrupt", i, SeqMask(Kept(c, i))>> ELSE <<"batch", i, BagOf(Kept(c, i))>>

Fire(i) ==
  /\ Len(buf["A"][i]) >= Threshold
  \* SingleBatch: mix 1 fires once, after the deadline; mix i > 1 fires once, after mix i - 1.
  /\ SingleBatch => /\ ~fired[i]
                    /\ IF i = 1 THEN Deadline ELSE fired[i - 1]
  \* PA-BATCH (an assumption, not a check a mix can make): zero or at least two distinct
  \* honest items, counting a replayed old item as honest.
  /\ BugNoBatchAssumption \/ Cardinality(HonestIds(buf["A"][i])) # 1
  /\ buf' = [c \in Copies |-> [buf[c] EXCEPT ![i] = <<>>, ![i + 1] = @ \o Ordered(c, i)]]
  /\ seen' = [c \in Copies |-> [seen[c] EXCEPT ![i] = @ \cup {buf[c][i][j].id : j \in 1..Len(buf[c][i])}]]
  /\ fired' = [fired EXCEPT ![i] = TRUE]
  /\ obs' = [c \in Copies |-> Append(obs[c], FireObs(c, i))]
  /\ UNCHANGED <<epoch, submitted, blocked, revoked, wire, chaff, replays>>

\* Public revocation of the bystander, between epochs (by epoch: no pseudonym is named).
RevokeBystander ==
  /\ epoch = 1
  /\ "s3" \notin revoked
  /\ revoked' = {"s3"}
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"revoke", "s3">>)]
  /\ UNCHANGED <<epoch, submitted, blocked, wire, chaff, replays, buf, seen, fired>>

\* Epoch boundary: every mix rotates its key and empties its cache, and a new roster starts.
\* Without SingleBatch the cascade must be empty. With it, every mix must have fired; items that
\* arrived after mix 1 fired are discarded (they were sealed under the old key).
NextEpoch ==
  /\ epoch = 1
  /\ IF SingleBatch THEN \A i \in 1..N : fired[i] ELSE \A i \in 1..N : buf["A"][i] = <<>>
  /\ epoch' = 2
  /\ seen' = [c \in Copies |-> [i \in 1..N |-> {}]]
  /\ fired' = [i \in 1..N |-> FALSE]
  /\ buf' = [c \in Copies |-> [i \in 1..N+1 |-> <<>>]]
  /\ obs' = [c \in Copies |-> Append(obs[c], <<"epoch", 2>>)]
  /\ UNCHANGED <<submitted, blocked, revoked, wire, chaff, replays>>

Next ==
  \/ \E s \in Senders : Submit(s) \/ Block(s)
  \/ \E x \in wire : Replay(x)
  \/ Chaff
  \/ \E i \in 1..N : Fire(i)
  \/ RevokeBystander
  \/ NextEpoch

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
ObsEqual == obs["A"] = obs["B"]

\* Reachability canary, expected VIOLATED: in epoch 2, two honest current-epoch items reach
\* the roster.
CanSecondRoster ==
  ~(epoch = 2 /\ Cardinality({j \in 1..Len(buf["A"][N + 1]) :
                     ~buf["A"][N + 1][j].adv /\ buf["A"][N + 1][j].kep = 2}) >= 2)
=============================================================================
