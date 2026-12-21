------------------------------- MODULE AccountRecovery --------------------------------
(* Rotation and recovery of the operational key. The recovery key signs Drot over
   (epoch, new key, deadline); anyone may submit it (a sponsor when A has no ETH). The
   operational key cannot rotate, unless the OpCanRotate control says it can.          *)
EXTENDS AccountAuthority

DigestEpoch(e) == IF EpochInDigest THEN e ELSE 0

\* The owner's recovery key signs a rotation to a fresh owner key k, valid until deadline d.
SignRotation(k, d) ==
    /\ code = "disabled" /\ op # NoKey /\ k \in OwnerKeys /\ k # op /\ k \notin rotatedOut
    /\ epoch < MaxEpoch /\ d \in {t, MaxTime}
    \* Expired signatures can never apply again, so they are dropped (keeps the state space finite).
    /\ LET live == {r \in signed : t <= r.d} IN
         /\ Cardinality(live) < 2
         /\ signed' = live \cup {[e |-> DigestEpoch(epoch), k |-> k, d |-> d]}
    /\ UNCHANGED <<code, op, epoch, rotatedOut, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>

\* Anyone submits a signed rotation; it applies if its epoch and deadline hold. A has no ETH,
\* so a sponsor must be available (the account's own nonce is not used).
SubmitRotation(r) ==
    /\ SponsorAvailable /\ r \in signed /\ code = "disabled"
    /\ r.e = DigestEpoch(epoch) /\ t <= r.d
    /\ op' = r.k /\ epoch' = epoch + 1 /\ lastChange' = "rec"
    /\ rotatedOut' = rotatedOut \cup {op}
    /\ applied' = applied \cup {r}
    /\ UNCHANGED <<code, signed, attacker, assets, ecdsaUsedAfterRetire, ens, trust, st, acc,
                   agentNonce, t, exec>>

\* Control: the operational key rotates itself (or its thief does).
OpRotates(k) ==
    /\ OpCanRotate /\ code = "disabled" /\ op # NoKey /\ op \in attacker.keys /\ k = AttackerKey
    /\ op' = k /\ epoch' = epoch + 1 /\ lastChange' = "op" /\ rotatedOut' = rotatedOut \cup {op}
    /\ UNCHANGED <<code, signed, applied, attacker, assets, ecdsaUsedAfterRetire, ens, trust, st,
                   acc, agentNonce, t, exec>>

\* The operational key is stolen.
CompromiseOp ==
    /\ code = "disabled" /\ op # NoKey /\ op \notin attacker.keys
    /\ attacker' = [attacker EXCEPT !.keys = @ \cup {op}]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, assets,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>

\* The thief spends with the stolen operational key while it is current.
ThiefSpends ==
    /\ code = "disabled" /\ op \in attacker.keys /\ assets > 0
    /\ assets' = assets - 1
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>
=========================================================================================
