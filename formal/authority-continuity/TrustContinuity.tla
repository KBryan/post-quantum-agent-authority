------------------------------- MODULE TrustContinuity -------------------------------
(* ERC-8107: V's attestation for name(a), and what a coordinator's gate concludes. The
   gate reads stored records, the ENS controller and the address record; registration
   continuity is a coordinator check, applied only when RegContinuity says so.          *)
EXTENDS AccountAuthority

\* V vouches for name(a) while A holds it (issuing trust to a stranger is V's own decision, not inheritance).
IssueTrust(x) ==
    /\ ~trust.on /\ ens.owner = "A" /\ ens.addr = "A" /\ x \in {0} \cup (t+1..MaxTime)
    /\ trust' = [on |-> TRUE, exp |-> x, reg |-> ens.reg, revoked |-> FALSE]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, st, acc, agentNonce, t, exec>>

RevokeTrust ==
    /\ trust.on /\ ~trust.revoked
    /\ trust' = [trust EXCEPT !.revoked = TRUE]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, st, acc, agentNonce, t, exec>>

\* ERC-8107 validateParticipantAddress for A on the path [v, a], with enforceExpiry.
GateAdmitsA ==
    /\ trust.on /\ ~trust.revoked
    /\ (trust.exp = 0 \/ t < trust.exp)
    /\ ens.owner # "None"           \* controllerOf(a) # 0
    /\ ens.addr = "A"               \* resolveAgent(a) = A
    /\ (RegContinuity => trust.reg = ens.reg)

\* What trust is MEANT to say: V vouched for the registration A holds now.
IntendedTrust ==
    /\ trust.on /\ ~trust.revoked /\ (trust.exp = 0 \/ t < trust.exp)
    /\ ens.owner = "A" /\ trust.reg = ens.reg
=========================================================================================
