# Phase 6: ERC-8107 identity and trust continuity

Standard: ERC-8107 (Review, `831b1c15`), vendored reference `TrustRegistry` (byte-identical). ENS: the
repository's stand-in registry and resolver (owner, `setSubnodeOwner`, `addr`), **without** registrar, expiry,
grace period or NameWrapper. Parties: **V** validator and gatekeeper (`v`), **A** participant (`a`) that migrates,
rotates and recovers, **B** (`b`), **C** (`c`), **E** (`e`, zero ETH). The coordinator's gate
(`TrustGatedCoordination`) asks `validateParticipantAddress` for each participant in the executing transaction
with gatekeeper `v`, `maxPathLength = 1`, `minEdgeTrust = Marginal`, universal scope, `enforceExpiry = true`, no
anchors. The gate is application policy, not part of ERC-8107 or ERC-8001.

## 1. Experiments

| ID | Setup | Observed | Evidence |
|---|---|---|---|
| 8107-A | `v→a` set before migration; `A` migrates keeping address and name | `getTrust(v,a) = Full` after; the gate admits `A` by address | [MEAS] stage B |
| 8107-B | `A` rotates its operational key | `v→a`, `a→c` still `Full`; gate admits `A` | [MEAS] stage C |
| 8107-C | `A` as endorser: `a→b` issued by `A` as an EOA (ECDSA) | Record still `Full` after migration | [MEAS] |
| 8107-C (unsubmitted) | `a→c` signed by `A`'s ECDSA key before migration, submitted after | Refused with EIP-8151 [MEAS]; **accepted without it**, because ERC-8107 MUST try ECDSA first [SIM] | |
| 8107-C (new attestations) | `A` signs `a→c` with its PQ key | Accepted through ERC-1271 (`HASCLAIM` in the wallet) | [MEAS] |
| 8107-D | `A` recovers | Records unchanged; gate admits `A` | [MEAS] stage D |
| 8107-D (theft) | Thief with `E`'s operational key attests `e→b`; `E` recovers | `e→b` survives recovery; the thief's still-unsubmitted `e→c` is refused after recovery; `E` revokes `e→b` (level `None`) | [MEAS] `test_sponsored_zero_eth_recovery` |
| 8107-E (address record) | `A` points `addr(a)` elsewhere before execution | Gate rejects (`GateRejected`); intent stays `Ready` | [MEAS] |
| 8107-E (reassignment) | Parent reassigns `a` to `T` within the registration; `addr(a)` still `A` | **Gate still admits `A`** | [MEAS] |
| 8107-E (expiry, re-registration) | Name expires and is registered again with a stale or new `addr` | Without the registration check, trust passes to the new registration | [MODEL] `ACL_NoRegCheck` |
| 8107-E (renewal, grace, wrapped, unwrapped, emancipated) | — | **Not run**: needs a mainnet ENS fork (`MAINNET_RPC_URL`); the canonical asset tests `tests/continuity/*` use the BaseRegistrar | — |
| 8107-F | Trust valid at proposal, changed before execution | Expired `v→a` (expiry 1,000,000, execution at 2,000,000): rejected. Revoked: rejected. Address changed: rejected. Unchanged through migration, rotation, recovery: admitted | [MEAS] |
| 8107-G | Who decides what | §3 | [SPEC] |

## 2. What is observable on-chain (8107-D)

| Change | Observable? | Where | Seen by ERC-8107? |
|---|---|---|---|
| Routine rotation | Yes | wallet event `Rotated` | No |
| Recovery after compromise | **Indistinguishable from rotation** | same call, same event | No |
| Replacement of the account implementation | Yes | account code (`0xef0101 ‖ new`) | No |
| Migration (ECDSA → PQ) | Yes | account code | Only indirectly: ECDSA attestations start failing |
| Replacement of the ENS controller | Yes | ENS events (`NewOwner`, `Transfer`) | No (by design; coordinator SHOULD monitor) |
| Change of `addr` | Yes | resolver event | Yes, at validation time |
| Re-registration | Yes | BaseRegistrar `NameRegistered` | Coordinator's registration-boundary check (SHOULD) |

Nothing on-chain distinguishes "the owner rotated" from "the owner recovered from a thief". A trustor that wants
to react to compromise must learn of it off-chain or through a wallet convention.

## 3. Policy layers (8107-G)

| Decision | Registry | Coordinator | Wallet | Application | Governance/user |
|---|---|---|---|---|---|
| Who may sign for a name | ✓ (`controllerOf`, ECDSA then ERC-1271) | | ✓ (what ERC-1271 accepts) | | |
| Whether trust has expired or been revoked | ✓ (stored, `enforceExpiry`) | ✓ (asks with `enforceExpiry`) | | | |
| Which path, depth, level, anchors | | ✓ | | | |
| When to evaluate (proposal vs execution) | | ✓ | | ✓ | |
| Whether a registration boundary ends trust | | ✓ (SHOULD) | | | |
| Whether a controller change ends trust | | ✓ (SHOULD monitor) | | | ✓ |
| Whether recovery should end trust | | | | | ✓ (revoke) |
| Who controls the name | | | | | ✓ (ENS) |

The registry keeps facts; whether those facts still justify action is coordinator and user policy. The
reference implementation preserves that separation: nothing in it reacts to key changes of the parties.

## 4. Trust continuity matrix

Machine-readable: [matrices/trust-continuity.csv](matrices/trust-continuity.csv).

| Trust artefact | Migration | Rotation | Recovery | ENS addr change | Parent reassigns name | Expiry | Re-registration |
|---|---|---|---|---|---|---|---|
| Recorded attestation naming the account as trustee | Valid | Valid | Valid | Valid record; gate rejects | **Valid; gate admits** | Gate rejects (`enforceExpiry`) | Inherited unless coordinator checks [MODEL] |
| Recorded attestation issued by the account | Valid | Valid | Valid (also a thief's) | — | New controller manages it | Gate rejects | Inherited [SPEC] |
| Unsubmitted ECDSA attestation by the account | Refused (EIP-8151) / accepted (no 8151) | Refused / accepted [SPEC] | Refused / accepted [SPEC] | — | — | — | — |
| Unsubmitted PQ attestation, old key | — | Refused (wallet) [SPEC] | Refused (wallet) | — | — | — | — |
| Gate verdict for the account | Admits | Admits | Admits | Rejects | Admits | Rejects | Depends on coordinator check |

## 5. Limitations of address- and ENS-based identity

- Trust follows the **name**, and the gate checks that the name resolves to the **address**. Neither is the key.
  Migration keeps both, so trust continues — the intended outcome for an honest migration, and also for a thief
  who migrated first with a broken ECDSA key.
- ERC-8107 states this design: "The ENS name, not the key behind it, is the identity", and a new controller
  inherits attestations naming the name as trustee. The reassignment result is therefore conforming behaviour,
  not a defect; it shows that *trust continuity* and *controller continuity* are different predicates.
- ERC-8107's ECDSA-first rule is right for EIP-7702 EOAs, but without EIP-8151 it keeps a retired key able to
  attest. With EIP-8151 the vouch mechanism would let a wallet admit chosen ECDSA inputs; no wallet does yet.
