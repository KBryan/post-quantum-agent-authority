---- MODULE SFIRefreshTrace ----
\* Why the identity is recorded once: the copy names p and w as its own witnesses while their
\* stale copies show, writes to them, and (with Refresh) records them; it then retires both
\* through those copies.  With the record kept from the original's writes, the retire is
\* refused.
EXTENDS StoreForkIdentity
VARIABLE i
NextT ==
  \/ i = 0  /\ ShadowCopy("p")               /\ i' = 1
  \/ i = 1  /\ ShadowCopy("w")               /\ i' = 2
  \/ i = 2  /\ Copy                          /\ i' = 3
  \/ i = 3  /\ Detach("p")                   /\ i' = 4
  \/ i = 4  /\ Reveal("p")                   /\ i' = 5
  \/ i = 5  /\ Detach("w")                   /\ i' = 6
  \/ i = 6  /\ Reveal("w")                   /\ i' = 7
  \/ i = 7  /\ Reconfig(2, {"w", "p", "w2"}) /\ i' = 8
  \/ i = 8  /\ Sign(2, {}, {})               /\ i' = 9
  \/ i = 9  /\ Reconfig(2, {"w2"})           /\ i' = 10
  \/ i = 10 /\ Sign(2, {"p", "w"}, {})       /\ i' = 11
  \/ i = 11 /\ Attach("p")                   /\ i' = 12
  \/ i = 12 /\ Attach("w")                   /\ i' = 13
  \/ i = 13 /\ Sign(1, {}, {})               /\ i' = 14
SpecT == Init /\ i = 0 /\ [][NextT]_<<vars, i>>
Reached == i # 14
====
