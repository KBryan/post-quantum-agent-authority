---------------------------- MODULE CoordinationContinuity ----------------------------
(* ERC-8001 with two participants, A and an always-willing P (whose acceptance is implicit).
   A's acceptance is recorded with the epoch of the key that gave it, and whether that key
   was in the attacker's hands; ERC-8001 itself stores only a boolean.                  *)
EXTENDS AccountAuthority, TrustContinuity

\* Who can sign for A at this moment, as ERC-8001 sees it (code.length decides).
OwnerCanSign == code = "none" \/ (code = "disabled" /\ op \notin attacker.keys /\ op # NoKey)
                \/ code = "deleg"   \* only under the errata; the vendored reference rejects it
ThiefCanSign == (code = "disabled" /\ op \in attacker.keys) \/ (attacker.ecdsa /\ code = "none")

Propose ==
    /\ st = "None" /\ t < IntentExpiry /\ (OwnerCanSign \/ ThiefCanSign) /\ agentNonce < 2
    /\ st' = "Proposed" /\ agentNonce' = agentNonce + 1
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, acc, t, exec>>

AcceptBy(thief) ==
    /\ st = "Proposed" /\ t < IntentExpiry /\ ~acc.on
    /\ IF thief THEN ThiefCanSign ELSE OwnerCanSign
    /\ acc' = [on |-> TRUE, epoch |-> epoch, compromised |-> thief]
    /\ st' = "Ready"
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, agentNonce, t, exec>>

ConsentCurrent == ~ConsentRevalidate \/ acc.epoch = epoch

Execute ==
    /\ st = "Ready" /\ t < IntentExpiry /\ acc.on
    /\ (GateAtExecution => GateAdmitsA)
    /\ ConsentCurrent
    /\ st' = "Executed"
    /\ exec' = [done |-> TRUE, intended |-> IntendedTrust, gate |-> GateAdmitsA,
                byThief |-> acc.compromised, beforeExpiry |-> t < IntentExpiry,
                regMatch |-> trust.reg = ens.reg, epochAtExec |-> epoch]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, acc, agentNonce, t>>

Cancel ==
    /\ st \in {"Proposed", "Ready"} /\ (OwnerCanSign \/ t >= IntentExpiry)
    /\ st' = "Cancelled"
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, acc, agentNonce, t, exec>>

Tick ==
    /\ t < MaxTime /\ t' = t + 1
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, exec>>
=========================================================================================
