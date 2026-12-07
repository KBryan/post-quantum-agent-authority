---- MODULE SFIShadowTrace ----
\* R13 control: the independent reviewer's scripted behaviour (their SFESTrace) on
\* StoreForkIdentity.  Stale copies lie beneath the mounts of p, w and w2; the copy retires
\* p and w through them, and the original retires w2 through its stale copy.  Reached is
\* violated when the script completes.
EXTENDS StoreForkIdentity
VARIABLE i
NextT ==
  \/ i = 0  /\ ShadowCopy("p")          /\ i' = 1
  \/ i = 1  /\ ShadowCopy("w")          /\ i' = 2
  \/ i = 2  /\ Copy                     /\ i' = 3
  \/ i = 3  /\ ShadowCopy("w2")         /\ i' = 4
  \/ i = 4  /\ Reconfig(2, {"w2"})      /\ i' = 5
  \/ i = 5  /\ Reconfig(1, {"w", "w2"}) /\ i' = 6
  \/ i = 6  /\ Sign(1, {}, {})          /\ i' = 7
  \/ i = 7  /\ Detach("p")              /\ i' = 8
  \/ i = 8  /\ Reveal("p")              /\ i' = 9
  \/ i = 9  /\ Detach("w")              /\ i' = 10
  \/ i = 10 /\ Reveal("w")              /\ i' = 11
  \/ i = 11 /\ Sign(2, {"p", "w"}, {})  /\ i' = 12
  \/ i = 12 /\ Attach("p")              /\ i' = 13
  \/ i = 13 /\ Attach("w")              /\ i' = 14
  \/ i = 14 /\ Reconfig(1, {"w"})       /\ i' = 15
  \/ i = 15 /\ Detach("w2")             /\ i' = 16
  \/ i = 16 /\ Reveal("w2")             /\ i' = 17
  \/ i = 17 /\ Sign(1, {"w2"}, {})      /\ i' = 18
SpecT == Init /\ i = 0 /\ [][NextT]_<<vars, i>>
Reached == i # 18
====
