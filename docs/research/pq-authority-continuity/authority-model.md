# Phase 2: authority continuity model

## 1. State

An account's state at time `t` is `S(t) = (A, B, D, K, R, I, T, C, N)`:

| Component | Meaning | Concrete form in the experiments |
|---|---|---|
| `A` | Address | 20 bytes; the key of every mapping that refers to the account |
| `B` | Assets | ETH balance; ERC-20, ERC-721, ERC-1155 balances; allowances and operator approvals *granted by* `A` |
| `D` | Delegation | Account code: empty, `0xef0100 ‖ w` (EIP-7702) or `0xef0101 ‖ w` (EIP-7851) |
| `K` | Operational authorisation | The wallet's stored operational key (leanSPHINCS claim key), or the ECDSA key while `D` ∈ {empty, `0xef0100`} |
| `R` | Recovery authorisation | The wallet's stored recovery key |
| `I` | Identity | ENS: registry owner of `name(A)`, resolver `addr(name(A))`, registration identity |
| `T` | Trust | ERC-8107 records naming `name(A)` as trustor or trustee, with expiry, revocation and the registration they were issued under |
| `C` | Coordination | ERC-8001 intents involving `A` and the acceptances recorded for `A` |
| `N` | Counters | Account nonce, wallet epoch, ERC-8001 agent nonce, ERC-8107 nonces |

## 2. Transitions

- **Migration** `M`: `D: ∅ → 0xef0101 ‖ w`, `K: ecdsa → k₁`, `R: ⊥ → r`, `N.epoch: 0 → 1`. Authorised by the
  ECDSA key (secp256k1 claim) and proofs of possession of `k₁` and `r`.
- **Rotation** `Rotate`: `K: kᵢ → kᵢ₊₁`, `N.epoch += 1`; authorised by `r` over
  `(tag, chain id, A, epoch, kᵢ₊₁, deadline)`; any sender may submit it.
- **Recovery** `Recover`: the same state change as `Rotate`, made because `kᵢ` is believed compromised. On-chain the
  two are **indistinguishable** (same function, same event) [MEAS].

## 3. Continuity predicates

For a transition `S → S'`:

| Property | Predicate | Holds under | Guaranteed by |
|---|---|---|---|
| Address continuity | `A' = A` | Always for set-delegate and wallet calls | Protocol |
| Asset continuity | `B' = B` up to fees and the actions the transaction itself performs | No asset moves in `M`, `Rotate`, `Recover` | Protocol (no implicit transfer) |
| Authority continuity | The set of parties able to act for `A` after the transition is exactly the intended one: `Auth(S') = intended` | Needs EIP-8151 **and** no HASCLAIM consumer of secp256k1 claims, for `M`; wallet rules for `Rotate` | Protocol + wallet + applications |
| Identity continuity | `owner'(name) = owner(name) ∧ addr'(name) = A ∧ reg' = reg` | ENS untouched by the transition | ENS (governance/user) |
| Trust continuity | Every attestation `τ` that validated for `A` before still validates, **and** still means what its issuer meant: issuer vouched for the current holder of the current registration | Records unchanged; meaning additionally needs control of `name` unchanged | Registry + coordinator policy |
| Consent continuity | Every recorded acceptance stays effective; every unsubmitted signature is accepted iff the current policy says so | Recorded: always (ERC-8001 stores a boolean). Unsubmitted: depends on the signature path | Application + wallet |
| Coordination continuity | Intents that could reach `Executed` before can still reach it, and none can be executed that should not | Needs consent and trust continuity plus nonce monotonicity | Application |

The brief's four warnings become separate predicates here, and each fails independently in the experiments:

- *Same address, different controller*: `A' = A` with `Auth(S') ≠ Auth(S)`. Every migration does this by design;
  a thief who migrates first does it against the owner [MODEL: `ACL_BreakBeforeMigration`].
- *Same name, different registration or controller*: `addr'(name) = A` while `owner'` or `reg'` changed
  [MEAS: reassignment case; MODEL: `ACL_NoRegCheck`, `ACL_SubnameReassign`].
- *Historical consent is not current consent*: an acceptance recorded by a thief stays effective after recovery
  [MEAS, MODEL: `ACL_ThiefConsent`].
- *Trust is not authorisation*: a gate admits `A` after its controller changed [MEAS].

## 4. Account states

```mermaid
stateDiagram-v2
    [*] --> Legacy: EOA, ECDSA in force
    Legacy --> MigrationPending: EIP-7702 0xef0100 (ECDSA still in force)
    Legacy --> QuantumAuthorised: set-delegate + init (atomic batch)
    MigrationPending --> QuantumAuthorised: SETSELFDELEGATE / set-delegate
    Legacy --> Locked: set-delegate without set-up (non-atomic)
    QuantumAuthorised --> QuantumAuthorised: Rotate (recovery key, epoch+1)
    QuantumAuthorised --> Compromised: operational key stolen
    Compromised --> Recovered: Recover (recovery key, sponsor pays)
    Recovered --> QuantumAuthorised
    Legacy --> Captured: attacker breaks ECDSA and migrates first
```

`Locked` and `Captured` are the failure states the formal model reaches when its safeguards are switched off.

## 5. Layers

| Layer | Decides |
|---|---|
| Protocol | Whether the ECDSA key can originate transactions; what `ecrecover` returns (with EIP-8151); what `HASCLAIM` accepts |
| Wallet | Which keys sign for the account, rotation rules, what `isValidSignature` accepts, vouching |
| Application | Which signature path it uses (ECDSA-first or code-length test), whether consent or trust is re-checked at execution |
| Governance/user | ENS control, which sponsor to trust, revocation decisions |
