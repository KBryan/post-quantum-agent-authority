------------------------------ MODULE IdentityContinuity ------------------------------
(* ENS (ERC-137) state of name(a): ownership, the forward address record, and the
   registration id that a re-registration after expiry advances. Account authority
   changes never touch it; only these actions do.                                       *)
EXTENDS AccountAuthority

\* The name expires (past its grace period) and nobody controls it.
ExpireName ==
    /\ ens.owner = "A"
    /\ ens' = [ens EXCEPT !.owner = "None"]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, trust, st, acc, agentNonce, t, exec>>

\* Someone else registers it again and points it at itself.
ReRegister ==
    /\ ens.owner = "None" /\ ens.reg < MaxReg
    /\ ens' = [owner |-> "Other", addr |-> "Other", reg |-> ens.reg + 1]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, trust, st, acc, agentNonce, t, exec>>

\* Someone else registers it again but leaves the stale address record (or sets it to A).
ReRegisterStaleAddr ==
    /\ ens.owner = "None" /\ ens.reg < MaxReg
    /\ ens' = [owner |-> "Other", addr |-> ens.addr, reg |-> ens.reg + 1]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, trust, st, acc, agentNonce, t, exec>>
\* The parent reassigns name(a) within the same registration; the address record is left as it was.
\* ERC-8107's registration-boundary check does not see this (RegistrationBoundary.sol: "This checks
\* REGISTRATION continuity, not CONTROLLER continuity").
ParentReassign ==
    /\ SubnameReassign /\ ens.owner = "A"
    /\ ens' = [ens EXCEPT !.owner = "Other"]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, trust, st, acc, agentNonce, t, exec>>
=========================================================================================
