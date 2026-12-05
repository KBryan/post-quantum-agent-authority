---------------------------- MODULE FrameSignerFin ----------------------------
(***************************************************************************)
(* AP5 with history, and AP4Key (docs/authority-properties.md §5, §6).     *)
(*                                                                         *)
(* FrameSignerAP's AP5F1 is a state predicate over the current chain.  A  *)
(* rotation that a deep reorg removes leaves RotPos, so AP5F1 cannot see a *)
(* finality violation, and with MaxReorgs <= 1 it holds by the admission   *)
(* rule alone.  Here the ghost everFinal remembers every rotation that was *)
(* ever final under F1 (depth > MaxDepth), as <<domain, position, retired  *)
(* tree>>, and AP5 requires that the retired tree is never used after that *)
(* position on any later chain.  With MaxReorgs <= 1 no final position can *)
(* be removed (each reorg is at most MaxDepth deep), but a reorg that      *)
(* shortens the chain lowers the depth of positions that stay on it, so    *)
(* everFinal can hold a rotation FinalNow(chain) no longer lists.  That    *)
(* adds states (FSF_Safe_A 9,002,394 against FSA_Safe_A 8,978,458).  With  *)
(* MaxReorgs = 2 a final rotation can be undone, which is the finality     *)
(* violation AP5 makes no claim about.                                     *)
(***************************************************************************)
EXTENDS FrameSignerAP

VARIABLE everFinal

finvars == <<vars, everFinal>>

FinalIn(c, d) == {i \in 1 .. Len(c[d]) : c[d][i].rot /\ i <= Len(c[d]) - MaxDepth}
FinalNow(c)   == UNION {{<<d, i, Cardinality({j \in 1 .. i - 1 : c[d][j].rot})>> : i \in FinalIn(c, d)}
                        : d \in Domains}

InitFin == Init /\ everFinal = FinalNow(chain)
NextFin == Next /\ everFinal' = everFinal \cup FinalNow(chain')
SpecFin == InitFin /\ [][NextFin]_finvars

\* AP5 (F1, with history): a tree retired by a rotation that was ever final is
\* never used after that rotation's position.
AP5 == \A x \in everFinal :
         \A j \in x[2] + 1 .. Len(chain[x[1]]) :
           chain[x[1]][j].rot \/ chain[x[1]][j].t # x[3]

\* AP4Key: a key (tree) serves one namespace (domain): no tree is released
\* for two domains, on any leaf.  A design rule; the Rust store enforces it
\* by binding a frame key to one (chainId, sender).
AP4Key == \A s1, s2 \in released : s1.t = s2.t => s1.m[1] = s2.m[1]
=============================================================================
