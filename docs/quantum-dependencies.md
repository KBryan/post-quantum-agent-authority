# Quantum-Vulnerable Dependencies

A PQ signature on the account is necessary but not sufficient. An agent's authority is only
as quantum-safe as the weakest ECDSA (or other pre-quantum) key that can change any input to
it. This document lists those inputs for the four areas named in the research brief.
On-chain facts were read at Ethereum mainnet head on 2026-12-01 (block ≈ 26,535,569).

Severity: **Critical** = a quantum adversary directly gets the agent's authority.
**High** = it can take over identity or funds through one step. **Medium** = governance-mediated,
with a delay. **Low** = theoretical bound.

## 1. ENS ownership (identity in ERC-8107)

ERC-8107 resolves authority as `controllerOf(node)` (registry owner, unwrapping the NameWrapper).

| Dependency | Who controls it | Severity | Mitigation |
|---|---|---|---|
| Registry owner of the agent's name | Whoever the user made the owner | **Critical** if an EOA | The PQAA account must be the owner (ENS calls go through `execute`) |
| `.eth` 2LD registrant (BaseRegistrar ERC-721 holder) | The token holder can `reclaim` registry ownership | **Critical** if an EOA | The PQAA account must hold the NFT |
| `isApprovedForAll` operators (registry, NameWrapper, registrar) | Granted by the owner | **High**: ERC-8107 §Signature Authority notes that operators can make themselves controller | Grant none, or only to other PQ accounts |
| Parent of a subname (`agent.org.eth`) | The parent owner can reassign unwrapped subnames | **High** | Wrap and emancipate the subname with `PARENT_CANNOT_CONTROL` burned, or make the parent PQ too |
| `.eth` TLD in the Root | ENS Root `locked(keccak("eth")) = true` (verified) | Low | Root cannot reassign `.eth` |
| `.eth` registrar owner | A contract owned by the ENS DAO timelock (2-day delay, verified) | **Medium** | It can add controllers that only register *available* names; existing registrations are not seizable. Renew names well ahead of expiry. |
| ENS DAO governance (timelock owner) | Token-weighted votes cast by ECDSA EOAs | **Medium (systemic)** | Outside PQAA's control. A 2-day timelock gives a response window. Watch ENSv2 migration paths (ERC-8107 §ENSv2) |
| NameWrapper `owner()` | Returned `0x0` at the time of reading | Low | Recorded for completeness. Re-check before relying on it. |
| Resolver used for forward resolution (ERC-8107 "Agent Address Resolution") | Set by the name owner | **High** if the owner is ECDSA | Same as the owner row |
| Expiry | Anyone may renew. After the 90-day grace period, anyone may register the name again, and the new registrant inherits every attestation that names it as trustee. | Liveness; **High** at re-registration | Renew well ahead of expiry, and through the NameWrapper if the name is wrapped (a renewal sent directly to the BaseRegistrar does not extend the NameWrapper expiry). `controllerOf` does not go to `0x0` uniformly. A wrapped `.eth` second-level name keeps its holder through the grace period and reads `0x0` after its NameWrapper expiry. An emancipated subname also reads `0x0` after its NameWrapper expiry. An unemancipated wrapped subname keeps its holder after expiry. An unwrapped name keeps its registry owner until someone registers it again. Coordinators apply the continuity and liveness checks in ERC-8107 §Wrapped Name Lifecycle |

## 2. Coordination participants (ERC-8001)

| Dependency | Severity | Notes |
|---|---|---|
| Any participant that is an EOA or a 7702-delegated EOA | **Critical for that participant** | A quantum adversary can sign intents and acceptances for it. A coordination is only as PQ as all its participants, so ERC-8107 gates should exclude non-PQ participants for PQ-sensitive `coordinationType`s |
| `executeCoordination` caller | None | Anyone may execute. No authority. |
| Coordination contract admin and upgradeability | Depends on deployment | The reference implementation has no admin. Derived modules that add `Ownable` reintroduce ECDSA. |
| ERC-8107 gatekeeper and anchor names | **High** | Gate parameters are keyed by `msg.sender` (the coordinator) and anchors are ENS names, so section 1 applies to them recursively |

## 3. Contract administration

| Dependency | Severity | Mitigation |
|---|---|---|
| `PQAuthorityAccount` | None: no owner, no proxy, no upgrade path | Upgrades happen by deploying a new account and moving assets. A future proxy version must put its admin under the account's own master key. |
| Factories / CREATE2 deployers | Low | Deterministic. No admin. |
| OpenZeppelin libraries | None | Library code, inlined. |
| Token contracts holding the agent's assets | **High** where admin, minter or upgrade keys are ECDSA | Out of PQAA's control. Prefer immutable or PQ-governed assets for agent treasuries. |

## 4. Settlement

| Dependency | Severity | Notes |
|---|---|---|
| Transaction sender (relayer EOA) | None for authority; liveness only | The relayer's ECDSA key pays gas. Stealing it costs the relayer money and lets the adversary withhold, but grants no authority over `A`. |
| EIP-2612 `permit` / Permit2 signatures | None for `A` | `A` has no ECDSA key, so permits for `A` exist only through ERC-1271, and delegates cannot approve Permit2 types unless explicitly scoped. |
| Bridges and L2 settlement | **High** | Most bridges use ECDSA/BLS validator or multisig sets. Cross-chain authority is out of scope, as it is in ERC-8001. |
| Consensus layer (BLS validators) | **Systemic** | Every on-chain guarantee assumes the chain itself. Ethereum's PQ consensus roadmap is outside this work. As of 2026-12-24, [EIP-8558](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8558.md) (PQ Orbit, Draft) is scheduled to replace validator BLS signatures with leanXMSS at the Izar fork, which has no activation date; the Ethereum Foundation [expects](https://blog.ethereum.org/2026/12/29/cl-upgrade-jan727) the change in Q1 2027. Until then, [EIP-8560](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8560.md) pauses attester slashings from 2027-01-07, so that one recovered aggregate key cannot slash up to 131,072 validators; the cost is that conflicting votes go unpunished. Validators are to register post-quantum keys in an earlier fork (EIP-8483). The rating stands until Izar ships. |
| Block builders / MEV | Liveness | Covered by ADV-R. |

## 5. Rule of thumb for deployers

An agent is PQ-sound only if **every path that can change its keys, its name, its
assets, or the meaning of its approvals ends in a PQ signature, or passes through a
time-locked governance process whose voters are PQ.** Today the second clause fails for ENS
governance. That is acceptable for v0.1 because the 2-day timelock and the locked `.eth` TLD
leave existing registrations untouchable. It should be tracked.
