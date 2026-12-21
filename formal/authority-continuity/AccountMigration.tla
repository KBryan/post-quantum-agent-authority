------------------------------- MODULE AccountMigration -------------------------------
(* Migration: EIP-8141 set-delegate (0xef0101) plus wallet set-up, atomic or not; and the
   EIP-7702 path (0xef0100 first, SETSELFDELEGATE later). The ECDSA key authorises it, so
   whoever holds that key - the owner, or an attacker who broke it - can migrate.       *)
EXTENDS AccountAuthority

\* Owner migrates: installs its first operational key k.
CompleteMigration(k) ==
    /\ code \in {"none", "deleg"} /\ k \in OwnerKeys /\ op = NoKey
    /\ code' = "disabled" /\ op' = k /\ epoch' = 1 /\ lastChange' = "init"
    /\ UNCHANGED <<rotatedOut, signed, applied, attacker, assets, ecdsaUsedAfterRetire, ens,
                   trust, st, acc, agentNonce, t, exec>>

\* Non-atomic variant: the delegation is written but the wallet set-up fails (EIP-8141 warns:
\* "a failed or missing setup leaves the account ECDSA-disabled with a wallet that holds no key").
FailedSetup ==
    /\ ~AtomicMigration /\ code \in {"none", "deleg"} /\ op = NoKey
    /\ code' = "disabled"
    /\ UNCHANGED <<op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>

\* EIP-7702 delegation to the wallet before retiring ECDSA (MigrationPending).
BeginMigration ==
    /\ code = "none"
    /\ code' = "deleg"
    /\ UNCHANGED <<op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>

\* A cryptographically relevant attacker obtains the ECDSA key.
QuantumBreak ==
    /\ ~attacker.ecdsa /\ (BreakOnlyAfterMigration => code = "disabled")
    /\ attacker' = [attacker EXCEPT !.ecdsa = TRUE]
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, assets,
                   ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>

\* The attacker uses the ECDSA key: originates (if still live), migrates first, or has an
\* application accept it.
AttackerMigrates ==
    /\ attacker.ecdsa /\ EcdsaOriginates /\ op = NoKey
    /\ code' = "disabled" /\ op' = AttackerKey /\ epoch' = 1 /\ lastChange' = "init"
    /\ attacker' = [attacker EXCEPT !.keys = @ \cup {AttackerKey}]
    /\ UNCHANGED <<rotatedOut, signed, applied, assets, ecdsaUsedAfterRetire, ens, trust, st,
                   acc, agentNonce, t, exec>>

AttackerUsesEcdsa ==
    /\ attacker.ecdsa
    /\ \/ EcdsaOriginates /\ assets > 0 /\ assets' = assets - 1
          /\ UNCHANGED ecdsaUsedAfterRetire
       \/ code = "disabled" /\ (EcrecoverAccepts \/ SecpClaimAccepted)
          /\ ecdsaUsedAfterRetire' = TRUE /\ UNCHANGED assets
    /\ UNCHANGED <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, ens,
                   trust, st, acc, agentNonce, t, exec>>
=========================================================================================
