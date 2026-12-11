---- MODULE SFIRaceTrace ----
\* R18 control, with no stale copies: every retired directory is checked while the original
\* is mounted, so it passes every rule, RuleId included.  Each is then unmounted, with an
\* empty mount point left (a forced or lazy unmount), before its tombstone is written.
\* The original first retires w2 that way, so w2 survives unmarked; the copy, with w2 as its
\* recorded witness, then retires p and w that way.  Both stores go on.
EXTENDS StoreForkIdentity
VARIABLE i
NextT ==
  \/ i = 0  /\ Copy                     /\ i' = 1
  \/ i = 1  /\ Reconfig(2, {"w2"})      /\ i' = 2
  \/ i = 2  /\ Reconfig(1, {"w", "w2"}) /\ i' = 3
  \/ i = 3  /\ Sign(1, {}, {})          /\ i' = 4
  \/ i = 4  /\ Reconfig(1, {"w"})       /\ i' = 5
  \/ i = 5  /\ Check(1, {"w2"}, {})     /\ i' = 6
  \/ i = 6  /\ Detach("w2")             /\ i' = 7
  \/ i = 7  /\ RecreateDir("w2")        /\ i' = 8
  \/ i = 8  /\ Commit                   /\ i' = 9
  \/ i = 9  /\ Attach("w2")             /\ i' = 10
  \/ i = 10 /\ Check(2, {"p", "w"}, {}) /\ i' = 11
  \/ i = 11 /\ Detach("p")              /\ i' = 12
  \/ i = 12 /\ RecreateDir("p")         /\ i' = 13
  \/ i = 13 /\ Detach("w")              /\ i' = 14
  \/ i = 14 /\ RecreateDir("w")         /\ i' = 15
  \/ i = 15 /\ Commit                   /\ i' = 16
  \/ i = 16 /\ Attach("p")              /\ i' = 17
  \/ i = 17 /\ Attach("w")              /\ i' = 18
  \/ i = 18 /\ Sign(1, {}, {})          /\ i' = 19
SpecT == Init /\ i = 0 /\ [][NextT]_<<vars, i>>
Reached == i # 19
====
