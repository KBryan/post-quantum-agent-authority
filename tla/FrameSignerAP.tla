---------------------------- MODULE FrameSignerAP ----------------------------
(***************************************************************************)
(* AP3, AP4, AP5 and AP7 (docs/authority-properties.md §4-§6, §8) stated   *)
(* over FrameSigner.tla's variables.  FrameSigner.tla is unchanged; this   *)
(* module adds definitions only, so the state space is the same.  AP6 is   *)
(* FrameSigner's Progress under LiveSpec (see the FSA_Live_* configs).     *)
(***************************************************************************)
EXTENDS FrameSigner

\* Rotations before chain position i, and the nonce at which the tree that is
\* active at position i was installed (0 if none).  A rotation at position j
\* has nonce j - 1; the new tree starts at nonce j (FrameSigner's N0).
RotBefore(d, i) == {j \in RotPos(d) : j < i}
TreeAt(d, i)    == Cardinality(RotBefore(d, i))
N0At(d, i)      == IF RotBefore(d, i) = {} THEN 0 ELSE Max(RotBefore(d, i))

\* AP3 (verifier side): every included operation's leaf lies in the window
\* of its nonce, for the tree and n0 in force at its position.
AP3Verifier ==
    \A d \in Domains : \A i \in 1 .. Len(chain[d]) :
        LET tx == chain[d][i] IN
        tx.rot \/ (K * (tx.n - N0At(d, i)) <= tx.q /\ tx.q < K * (tx.n - N0At(d, i) + 1))

\* AP4 (leaf level): no leaf of a tree is ever released for two domains
\* (chainId, account).  Msg(d, ...) begins with d under both strategies.
AP4Leaf ==
    \A s1, s2 \in released : (s1.t = s2.t /\ s1.q = s2.q) => s1.m[1] = s2.m[1]

\* AP5 under finality notion F1 (depth > MaxDepth; sound here because
\* MaxReorgs <= 1 in every configuration that checks it): once the rotation
\* at position i is final, no later operation uses the tree it retired.
FinalF1(d, i) == i <= Len(chain[d]) - MaxDepth
AP5F1 ==
    \A d \in Domains : \A i \in RotPos(d) :
        FinalF1(d, i) =>
            \A j \in i + 1 .. Len(chain[d]) : chain[d][j].rot \/ chain[d][j].t # TreeAt(d, i)

\* AP7: every included operation is something the signer meant, with the
\* fee within the committed bound.  FrameSigner's Authentic, by name.
AP7 == Authentic
=============================================================================
