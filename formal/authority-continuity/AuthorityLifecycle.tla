------------------------------ MODULE AuthorityLifecycle ------------------------------
(* The complete account and application authority lifecycle of one account A
   (docs/research/pq-authority-continuity/formal-verification.md). Bounded: two owner keys,
   one attacker key, time 0..MaxTime, at most MaxEpoch - 1 rotations, one intent, one
   attestation. Each property is labelled by the layer that guarantees it:
     [P] protocol (EIP-8141, EIP-7851, EIP-8151), [W] wallet (the study's wallet),
     [A] application or coordinator policy (ERC-8001, ERC-8107 and their users).    *)
EXTENDS AccountMigration, AccountRecovery, IdentityContinuity, TrustContinuity,
        CoordinationContinuity

Init ==
    /\ code = "none" /\ op = NoKey /\ epoch = 0 /\ rotatedOut = {} /\ signed = {} /\ applied = {}
    /\ lastChange = "none" /\ attacker = [ecdsa |-> FALSE, keys |-> {}] /\ assets = 2
    /\ ecdsaUsedAfterRetire = FALSE
    /\ ens = [owner |-> "A", addr |-> "A", reg |-> 0]
    /\ trust = [on |-> FALSE, exp |-> 0, reg |-> 0, revoked |-> FALSE]
    /\ st = "None" /\ acc = [on |-> FALSE, epoch |-> 0, compromised |-> FALSE] /\ agentNonce = 0
    /\ t = 0
    /\ exec = [done |-> FALSE, intended |-> FALSE, gate |-> FALSE, byThief |-> FALSE,
               beforeExpiry |-> FALSE, regMatch |-> FALSE, epochAtExec |-> 0]

OwnerStep ==
    \/ \E k \in OwnerKeys : CompleteMigration(k)
    \/ BeginMigration \/ FailedSetup
    \/ \E k \in OwnerKeys, d \in {t, MaxTime} : SignRotation(k, d)
    \/ \E r \in signed : SubmitRotation(r)

AttackerStep ==
    \/ QuantumBreak \/ AttackerMigrates \/ AttackerUsesEcdsa
    \/ CompromiseOp \/ ThiefSpends \/ \E k \in Keys : OpRotates(k)

WorldStep ==
    \/ ExpireName \/ ReRegister \/ ReRegisterStaleAddr \/ ParentReassign
    \/ \E x \in 0..MaxTime : IssueTrust(x)
    \/ RevokeTrust
    \/ Propose \/ AcceptBy(FALSE) \/ AcceptBy(TRUE) \/ Execute \/ Cancel \/ Tick

Next == OwnerStep \/ AttackerStep \/ WorldStep

Spec == Init /\ [][Next]_vars

\* ---- Safety ---------------------------------------------------------------------------
\* 1 [P] The address never changes: no action has a variable for it; recorded as a tautology
\*   so that the report lists it. (set-delegate writes code at tx.sender.)
AddressPreservation == TRUE

\* 2 [P] Migration, rotation and recovery move no assets.
AssetPreservation == [][(code' # code \/ op' # op) => assets' = assets]_vars

\* 3a [P] Once ECDSA-disabled, the key originates nothing.
ProtocolEcdsaRetired == code = "disabled" => ~EcdsaOriginates
\* 3b [P+A] No application accepts the retired key. Needs EIP-8151 AND no HASCLAIM consumer.
LegacyAuthorityRetirement == ~ecdsaUsedAfterRetire

\* 4 [W] The operational key changes only by the recovery key (or the first set-up).
AuthorisedRecoveryOnly == lastChange \in {"none", "init", "rec"}

\* 5 [W] Epochs never go back, and a rotated-out key is never installed again (no replay).
RecoveryNonceMonotonicity == [][epoch' >= epoch]_vars
NoReinstatement == op \notin rotatedOut

\* 6 [W] A sponsor carries a rotation but cannot choose its key.
SponsorAuthorityIsolation == lastChange = "rec" => op \in OwnerKeys

\* 7 [P+W] ECDSA is never disabled while the wallet holds no key (the account would be locked).
AtomicMigrationInv == ~(code = "disabled" /\ op = NoKey)

\* 8 [W] One operational authority: the stored key; a rotated-out key cannot sign for A.
NoConflictingOperationalAuthority == \A k \in rotatedOut : ~PqValid(k)

\* 9 [A] ERC-8001's agent nonce for A only grows, across every change of authority.
CoordinationNonceConsistency == [][agentNonce' >= agentNonce]_vars

\* 10 [A] Execution needs A's recorded acceptance.
NoExecutionWithoutRequiredConsent == st = "Executed" => acc.on

\* 11 [A] Execution needs the gate's trust verdict at execution time.
NoExecutionWithoutRequiredTrust == exec.done => exec.gate

\* 12 [A] Execution needs the registration V vouched for to be the current one.
RegistrationContinuityEnforcement == exec.done => exec.regMatch

\* 12b [A] Execution needs trust to mean what V meant: A still holds the name V vouched for.
NoUnintendedTrustInheritance == exec.done => exec.intended

\* 13 [A] No execution at or after the intent's expiry.
NoExpiredCoordinationExecution == exec.done => exec.beforeExpiry

\* 14 [P+W] Whoever broke ECDSA does not end up controlling A.
NoUnintendedAuthorityInheritance == op # AttackerKey

\* 14b [A] Consent the thief gave is not executed after the owner recovered.
NoCompromisedConsentAfterRecovery == (exec.done /\ exec.byThief) => exec.epochAtExec = acc.epoch

\* ---- Liveness ---------------------------------------------------------------------------
\* LiveSpec adds fairness for the owner, the sponsor, the clock and cancellation; the attacker
\* may act or not. Recovery is asked for only while the model's bounds still allow a rotation.
CanStillRotate == epoch < MaxEpoch /\ \E k \in OwnerKeys : k # op /\ k \notin rotatedOut

LiveSpec ==
    /\ Spec
    /\ WF_vars(\E k \in OwnerKeys : CompleteMigration(k))
    /\ WF_vars(\E k \in OwnerKeys, d \in {MaxTime} : op \in attacker.keys /\ SignRotation(k, d))
    /\ WF_vars(\E r \in signed : SubmitRotation(r))
    /\ WF_vars(Tick)
    /\ WF_vars(Cancel)

\* 15 The account ends up migrated (by its owner, or by whoever holds the ECDSA key).
EventualMigration == <>(code = "disabled")
\* 16 A stolen operational key is eventually replaced by an owner key.
EventualRecovery == (code = "disabled" /\ op \in attacker.keys /\ CanStillRotate /\ signed = {})
                        ~> (op \notin attacker.keys)
\* 17 An open intent is eventually executed or cancelled (after expiry anyone may cancel).
EventualResolution == (st \in {"Proposed", "Ready"}) ~> (st \in {"Executed", "Cancelled"})
=========================================================================================
