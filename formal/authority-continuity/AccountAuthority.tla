------------------------------- MODULE AccountAuthority -------------------------------
(* Authority continuity study (docs/research/pq-authority-continuity/formal-verification.md).
   Shared state of one account A that starts as an EOA, and the predicates that say who
   can act for it. Cryptographic verification is an abstract predicate: a key "signs"
   exactly when the party holding it chooses to, and no one else can.               *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    OwnerKeys,        \* post-quantum keys the owner generates (operational candidates)
    AttackerKey,      \* a key the attacker would install if it controlled a migration
    MaxTime, MaxReg, MaxEpoch,
    \* Protocol and policy switches (each configuration names its values)
    EIP8151,          \* ecRecover restricted by account code (Considered for Hegota)
    AtomicMigration,  \* set-delegate and wallet set-up in one atomic batch
    HasclaimConsumers,\* some contract accepts the account's secp256k1 claims via HASCLAIM
    EpochInDigest,    \* the rotation digest commits to the account's epoch
    OpCanRotate,      \* control: the operational key may rotate (the design forbids it)
    SponsorAvailable, \* some third party will pay for the account's recovery
    GateAtExecution,  \* the coordinator evaluates ERC-8107 trust in the executing transaction
    RegContinuity,    \* the coordinator applies ERC-8107's registration-boundary check
    ConsentRevalidate,\* experimental policy: an acceptance counts only from the current epoch
    BreakOnlyAfterMigration, \* the ECDSA key is broken only after A migrated (an assumption, per run)
    SubnameReassign   \* the parent can reassign name(a) within its registration (ENS subnames)

NoKey == "none"
Keys == OwnerKeys \cup {AttackerKey}

VARIABLES
    code,       \* "none" (EOA), "deleg" (EIP-7702 0xef0100, ECDSA live), "disabled" (0xef0101)
    op,         \* operational key stored in the wallet, or NoKey
    epoch,      \* wallet rotation epoch (0 before set-up)
    rotatedOut, \* operational keys that were installed and later replaced
    signed,     \* rotations the recovery key has signed: [e, k, d]
    applied,    \* rotations applied so far (ghost, for replay)
    lastChange, \* who last changed op: "init", "rec", "op" (ghost)
    attacker,   \* [ecdsa: has broken or stolen the ECDSA key, keys: operational keys held]
    assets,     \* tokens held by A
    ecdsaUsedAfterRetire, \* ghost: some application accepted A's ECDSA key after retirement
    ens,        \* [owner: "A" | "Other" | "None", addr: "A" | "Other", reg: registration id]
    trust,      \* V -> name(a): [on, exp (0 = none), reg (registration id at setTrust), revoked]
    st,         \* ERC-8001 intent status
    acc,        \* A's acceptance: [on, epoch, compromised (key was the attacker's at the time)]
    agentNonce, \* ERC-8001 agentNonces[A]
    t,          \* time
    exec        \* ghost record of the execution: what held when it happened

vars == <<code, op, epoch, rotatedOut, signed, applied, lastChange, attacker, assets,
          ecdsaUsedAfterRetire, ens, trust, st, acc, agentNonce, t, exec>>

Statuses == {"None", "Proposed", "Ready", "Executed", "Cancelled"}
IntentExpiry == MaxTime

\* ---- Who can act for A ----------------------------------------------------------------
\* Protocol: the ECDSA key originates transactions (types 0-4, EIP-7702 authorisations, the
\* default code) only while A has no code or an EIP-7702 indicator (EIP-7851, EIP-8141).
EcdsaOriginates == code \in {"none", "deleg"}

\* ecrecover-based applications (ERC-2612 permit, ERC-8107's ECDSA-first rule): the key is
\* accepted unless EIP-8151 is active and the code is neither empty nor 0xef0100.
EcrecoverAccepts == code \in {"none", "deleg"} \/ ~EIP8151

\* HASCLAIM-based consumers of secp256k1 claims ignore code (EIP-8141 "Accounts After Set-delegate").
SecpClaimAccepted == HasclaimConsumers

\* The wallet accepts a post-quantum key only once it is A's current operational key.
PqValid(k) == code \in {"deleg", "disabled"} /\ op = k

TypeOK ==
    /\ code \in {"none", "deleg", "disabled"}
    /\ op \in Keys \cup {NoKey}
    /\ epoch \in Nat
    /\ rotatedOut \subseteq Keys
    /\ lastChange \in {"none", "init", "rec", "op"}
    /\ attacker.ecdsa \in BOOLEAN /\ attacker.keys \subseteq Keys
    /\ assets \in 0..2
    /\ ens.owner \in {"A", "Other", "None"} /\ ens.addr \in {"A", "Other"} /\ ens.reg \in 0..MaxReg
    /\ st \in Statuses
    /\ t \in 0..MaxTime
=========================================================================================
