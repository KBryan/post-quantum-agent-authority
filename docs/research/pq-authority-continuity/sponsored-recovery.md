# Phase 8: sponsored zero-ETH recovery

Test: `test_sponsored_zero_eth_recovery` [MEAS on EELS devnet-0, replayed on geth].

## 1. Lifecycle as executed

| Step | What happened | `E`'s ETH | Evidence |
|---|---|---|---|
| 1 | `E` (0 ETH, nonce 3) migrates; sponsor `S` pays through a payer VERIFY frame (`APPROVE_PAYMENT`) | 0 | receipt 1,112,662 gas, paid by `S` |
| 2 | A thief obtains `E`'s operational key (modelled by the test signing with it) | 0 | — |
| 3 | The thief, sponsored, transfers 100 tokens, accepts ERC-8001 intent Y for `E`, and attests `e→b` | 0 | post-state |
| 4 | `E`'s recovery key signs a rotation to a new key; `S` sends it as its own transaction calling `E.rotate` | 0 | `E`'s nonce unchanged |
| 5 | The old key is refused for `E` | 0 | invalid transaction |
| 6 | `E` operates with the new key (sponsored), revokes `e→b` | 0 | level `None` |
| 7 | The thief's acceptance of Y is still recorded; after `B` accepts, Y executes | 0 | [MEAS] |
| 8 | ENS `e` still owned by `E` | 0 | [MEAS] |

`E` held no ETH at any point.

```mermaid
sequenceDiagram
    participant O as Owner (recovery key, offline)
    participant S as Sponsor (pays)
    participant E as Account E (0 ETH)
    participant T as Thief (old op key)
    O->>O: sign Drot(chainid, E, epoch, newKey, deadline)
    O-->>S: signed rotation (off-chain)
    S->>E: frame tx from S: PROOF(rec, Drot), VERIFY(S), SENDER E.rotate(newKey, deadline)
    E->>E: HASCLAIM(rec, Drot); epoch += 1; OP := newKey
    T--xE: transaction with old key: VERIFY fails
    note over E: thief's recorded 8001 acceptance and 8107 attestation remain
```

## 2. Findings by topic

| Topic | Result | Layer | Evidence |
|---|---|---|---|
| Recovery authorisation | Only the recovery key's claim over `Drot = keccak(tag ‖ chainid ‖ account ‖ epoch ‖ newKey ‖ deadline)` rotates; the operational key cannot | Wallet | [MEAS] `operational_key_cannot_rotate` |
| Sponsor participation | Sponsor is the transaction sender and pays for itself; it cannot change the key (it is in the signed digest) | Wallet + protocol | [MEAS]; [MODEL] `SponsorAuthorityIsolation` |
| Payer requirements | Sponsor needs ETH; the account needs none | Protocol | [MEAS] |
| Deadlines | Expired rotation refused (`timestamp 10,000 > deadline 1`) | Wallet | [MEAS] `expired_rotation` |
| Nonce management | Recovery uses no account nonce, so a thief cannot block it by consuming nonces (the thief did transact) | Wallet design | [MEAS] |
| Replay | Epoch in the digest; a replayed rotation fails | Wallet | [REPRO] `LeanRotation.tla`; [MODEL] `ACL_NoEpoch` violated without the epoch |
| Reorgs | A signed rotation can return after a reorg until a final block passes its deadline | Wallet + chain | [REPRO] `LR_WaitHead` |
| Atomicity | One SENDER frame; the rotation either applies or reverts | Protocol | [MEAS] |
| Recovery authority continuity | The recovery key is unchanged by rotation; replacing it is not implemented by this wallet | Wallet | [INSP] |
| Identity preservation | ENS unchanged | ENS | [MEAS] |
| Application consent | The thief's ERC-8001 acceptance **survives recovery and is executable**; no retraction exists | Application | [MEAS] |
| Trust revalidation | The thief's ERC-8107 attestation survives; `E` can revoke it; nothing revokes it automatically | Application/user | [MEAS] |
| Public mempool eligibility | Not measured (EELS has no mempool). Sponsor-sent rotation has the *self relay* shape (sender `S`, default-code VERIFY approving both; the call to `E` follows the validation prefix) [SPEC]. The repository's earlier sponsor-as-sender work passed geth's frame pool for `PqaaLeanAccount` [REPRO, recorded, not re-run]. The zero-ETH **migration** and sponsored **transfers** use a separate payer frame, which the lightclient geth fork restricts from public propagation (commit `52f72c8`, "restrict public frame transactions to self-payment") [SPEC] | Mempool policy | — |

## 3. Comparison with earlier experiments

| | `PqaaLeanAccount` (c1f411a6, patched EELS) | This study (devnet-0) |
|---|---|---|
| Rotation digest | tag, chain id, account, epoch, verifier, `k`, key, deadline | tag, chain id, account, epoch, new key, deadline |
| Sender of a rotation | sponsor | sponsor |
| Account nonce used | no | no |
| Migration from an EOA | not possible (no set-delegate in that tree) | set-delegate + `init`, atomic |
| Receipt gas, sponsored rotation | 309,688 | 399,968 (different rules and proof encoding; not comparable) |

## 4. Unavailable functionality

- No mempool in EELS; no peer-to-peer admission test in this study.
- No wallet here replaces the recovery key or adds guardians; recovery-key compromise is out of scope.
- No protocol mechanism tells applications that a recovery happened (see 8107-D).
