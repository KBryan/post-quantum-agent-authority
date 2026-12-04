------------------------------ MODULE MCAccount ------------------------------
(* Concrete constants for the Account.tla configurations (MC_*.cfg).      *)
(* Keys: mk1 initial master, mk2 rotation target, ak1 honest agent,       *)
(* ak2 adversarial agent.  Domain "A" = this account on this chain; "B"   *)
(* stands for any other (account, chainId) pair.                          *)
EXTENDS Account

C1 == <<"call", "t1">>   C2 == <<"call", "t2">>   AP == <<"approve", "m1">>   DL == <<"delegate">>

\* grant parameter sets (scope, per-call value, budget, uses, window)
GP_ak1  == [scope |-> {C1, AP, DL}, maxPer |-> 1, budget |-> 2, uses |-> 3, va |-> 0, vu |-> 2]
GP_ak2  == [scope |-> {C1, DL},     maxPer |-> 1, budget |-> 1, uses |-> 2, va |-> 0, vu |-> 2]
GP_ak2a == [scope |-> {C1, AP},     maxPer |-> 1, budget |-> 1, uses |-> 2, va |-> 0, vu |-> 2]
\* wider than any parent in every dimension (adversarial sub-delegation)
GP_wide == [scope |-> {C1, C2, AP, DL}, maxPer |-> 2, budget |-> 3, uses |-> 3, va |-> 0, vu |-> 3]

\* genesis grants: 1 = master -> ak1 (honest), 2 = master -> ak2 (adversarial)
IG_Std  == << MkGrant(0, "ak1", GP_ak1, 1, 0), MkGrant(0, "ak2", GP_ak2, 1, 0) >>
\* liveness: ak2 may approve m1 too
IG_Live == << MkGrant(0, "ak1", GP_ak1, 1, 0), MkGrant(0, "ak2", GP_ak2a, 1, 0) >>

T == 2   \* deadline used by intents (= MaxTime in the safety configs)

\* ---------------- safety: honest intents and adversary --------------------
HI_Safety ==
  { [key |-> "mk1", t |-> RevokeT("A", 0, 2, T)],         \* master revokes the adversarial grant
    [key |-> "mk1", t |-> RotateT("A", "mk2", T)],        \* master rotation
    [key |-> "mk1", t |-> ApproveT("A", 0, "m1", T, T)],  \* master approves m1 (may replace ak1's)
    [key |-> "ak1", t |-> ExecT("A", 1, "t1", 1, T)],
    [key |-> "ak1", t |-> ApproveT("A", 1, "m1", T, T)],
    [key |-> "ak1", t |-> ExecT("B", 1, "t1", 1, T)] }    \* same key used for another account/chain

AI_Safety ==
  { ExecT("A", 2, "t1", 1, T),            \* in scope
    ExecT("A", 2, "t2", 1, T),            \* out of scope
    ExecT("A", 2, "t1", 2, T),            \* above maxValuePerCall
    GrantT("A", 2, "ak2", GP_wide, T),    \* sub-delegate wider authority -> grant 3
    ExecT("A", 3, "t1", 1, T),            \* use the wide child
    ExecT("A", 3, "t2", 2, T),
    ApproveT("A", 3, "m1", T, T),         \* child approving outside the parent's scope
    RevokeT("A", 2, 3, T),                \* non-live authoriser revoking its descendant
    ExecT("A", 1, "t1", 1, T),            \* forged on ak1's double-signed leaf
    GrantT("A", 1, "ak2", GP_wide, T),
    RotateT("A", "ak2", T) }              \* master takeover attempt

\* downgrade: weak-algorithm signatures by anyone for any key
AI_Down == { ExecT("A", 0, "t2", 2, T), ExecT("A", 1, "t1", 1, T), RotateT("A", "ak2", T) }

\* broken view-1271 variant: ak1 signs a counterparty digest directly
HI_View == HI_Safety \cup { [key |-> "ak1", t |-> Sig1271T(1, "m1")] }
AI_View == AI_Safety \cup { Sig1271T(1, "m1") }

\* ---------------- liveness --------------------------------------------------
HI_Live ==
  { [key |-> "mk1", t |-> RevokeT("A", 0, 2, 1)],
    [key |-> "mk1", t |-> ApproveT("A", 0, "m1", 1, 1)],  \* master may replace any approval of m1
    [key |-> "ak1", t |-> ApproveT("A", 1, "m1", 1, 1)],
    [key |-> "ak1", t |-> ExecT("A", 1, "t1", 1, 1)] }
AI_Live == { ApproveT("A", 2, "m1", 1, 1) }    \* adversarial co-delegate approves m1 first
AI_None == {}
\* larger liveness model: two honest Executes sharing the budget, rotation,
\* and an adversarial co-delegate that both approves and spends.
HI_Live2 ==
  { [key |-> "mk1", t |-> RevokeT("A", 0, 2, 2)],
    [key |-> "mk1", t |-> RotateT("A", "mk2", 2)],
    [key |-> "ak1", t |-> ApproveT("A", 1, "m1", 2, 2)],
    [key |-> "ak1", t |-> ExecT("A", 1, "t1", 1, 2)],
    [key |-> "ak1", t |-> ExecT("A", 1, "t1", 1, 1)] }
AI_Live2 == { ApproveT("A", 2, "m1", 2, 2), ExecT("A", 2, "t1", 1, 2) }

\* ---------------- Invalidate (§6.3) ----------------------------------------
\* Safety: the master and ak1 invalidate their own leaf 0; the adversary invalidates
\* with its own key, names ak1's key (which only BugInvalidateAnyKey honours), and
\* forges an Invalidate on ak1's double-signed leaf.
HI_Inv == HI_Safety \cup
  { [key |-> "mk1", t |-> InvalidateT("A", 0, {0}, T, "mk1")],
    [key |-> "ak1", t |-> InvalidateT("A", 1, {0}, T, "ak1")] }
AI_Inv == AI_Safety \cup
  { InvalidateT("A", 2, {0, 1}, T, "ak1"),
    InvalidateT("A", 1, {1}, T, "ak1") }
\* Liveness: ak1 may withdraw its own leaf 0 (excused); the adversary tries to burn
\* ak1's leaves through its own grant (refused unless BugInvalidateAnyKey).
HI_LiveInv == HI_Live \cup { [key |-> "ak1", t |-> InvalidateT("A", 1, {0}, 1, "ak1")] }
AI_LiveInv == AI_Live \cup { InvalidateT("A", 2, {0, 1}, 1, "ak1") }

\* ---------------- delegation depth 3 (P4/P5/P6) ----------------------------
\* The adversarial agent builds g2 -> g3 -> g4 with ever wider declared
\* parameters and spends through the deepest grant; the master may revoke g2.
GP_ak2d == [scope |-> {C1, AP, DL}, maxPer |-> 1, budget |-> 2, uses |-> 4, va |-> 0, vu |-> 2]
IG_Deleg == << MkGrant(0, "ak1", GP_ak1, 1, 0), MkGrant(0, "ak2", GP_ak2d, 1, 0) >>
HI_Deleg == { [key |-> "mk1", t |-> RevokeT("A", 0, 2, T)] }
AI_Deleg ==
  { GrantT("A", 2, "ak2", GP_wide, T),    \* -> g3 (depth 2)
    GrantT("A", 3, "ak2", GP_wide, T),    \* -> g4 (depth 3)
    ExecT("A", 4, "t1", 1, T),
    ExecT("A", 4, "t2", 2, T),
    ExecT("A", 3, "t1", 1, T),
    ApproveT("A", 4, "m1", T, T),
    ApproveT("A", 2, "m1", T, T),         \* replaces g4's approval from above
    RevokeT("A", 3, 4, T) }
Can_Depth3Used == ~\E i \in Idx : Len(Ev(i).chain) >= 3

\* ---------------- reachability canaries (each MUST be violated) -------------
\* Run with -continue: a violated canary shows the behaviour is reachable, so
\* the safety results are not vacuous.
Can_ForgedAccepted   == ~\E i \in Idx : chain[i].src = "forged"
Can_CompromisedUsed  == ~\E i \in Idx : chain[i].src = "compromised"
Can_WideChild        == Len(Tip.grants) < 3
Can_ChildUsed        == ~\E i \in Idx : Len(Ev(i).chain) >= 2
Can_Revoked          == ~\E i \in Idx : Ev(i).op.type = "Revoke"
Can_Rotated          == Tip.epoch = 0
Can_Approved         == \A m \in Msgs : ~ApprValid(Tip, now, m)
Can_Replaced         == ~\E i \in Idx : Ev(i).op.type = "ApproveTyped" /\ ApprValid(Pre(i), chain[i].ts, Ev(i).op.msg)
Can_InnerFailed      == ~\E i \in Idx : ~Ev(i).success
Can_Reorged          == reorgs = 0
Can_OtherDomSigned   == ~\E s \in released : s.msg.dom # SelfDom
Can_Invalidated      == ~\E i \in Idx : Ev(i).op.type = "Invalidate"
\* a released operation whose leaf its own key invalidated, and that never landed
Can_WithdrawnBlocked == ~\E s \in released, i \in Idx :
                           /\ s.msg.type # "Invalidate" /\ ~OnChain(s.msg)
                           /\ <<KeyId(s.pk), s.leaf>> \in Ev(i).burnt
\* an Invalidate naming a leaf that was already used (the cancel lost the race)
Can_InvalidateLostRace == ~\E i \in Idx :
                           /\ Ev(i).op.type = "Invalidate"
                           /\ \E n \in Ev(i).op.inv : <<Ev(i).kid, n>> \in Pre(i).used
=============================================================================
