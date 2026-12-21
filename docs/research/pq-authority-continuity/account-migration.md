# Phase 3: end-to-end account migration

Environment: EELS `devnets/hegota/0` `f3ca78c8`, fork `Bogota`, replayed on geth `52f72c8`. Test:
`test_account_lifecycle` (38 blocks) and `test_lifecycle_costs`. Evidence: [MEAS] unless marked.

## 1. Initial state (block 21, before migration)

Account `A`: an EOA with nonce 5 and ETH; 1,000 CTY (ERC-20 with permit), ERC-721 id 1, 10 × ERC-1155 id 1;
an allowance of 100 CTY to the probe and one to `R` granted by permit; operator approvals for ERC-721 and
ERC-1155; ENS name `a` owned by `A` with `addr(a) = A`; ERC-8107 trust `v→a` and `a→b`; an ERC-8001 intent X1
proposed by `A` and accepted by `A` and `C`.

## 2. The migration transaction

One frame transaction from `A` (EIP-8141 example 1c, devnet-0 encoding):

| # | Frame | Purpose | Gas | State gas |
|---|---|---|---|---|
| 0 | PROOF secp256k1, `A` over the signature hash | authorises set-delegate and the default-code VERIFY | 3,100 | 0 |
| 1 | PROOF leanSPHINCS, operational key over `keccak(A ‖ op ‖ rec)` | possession of the new key | 21,300 | 0 |
| 2 | PROOF leanSPHINCS, recovery key over the same | possession of the recovery key | 21,300 | 0 |
| 3 | VERIFY, default code | approves execution and payment on frame 0's claim | 100 | 0 |
| 4 | SENDER, set-delegate (`ATOMIC_BATCH`) | writes `0xef0101 ‖ wallet` | 9,100 | 35,190 |
| 5 | SENDER, `init(op, rec)` on the account itself | wallet tests frames 1–2 with `HASCLAIM`, stores both keys, epoch 1 | 39,948 | 293,760 |

Receipt gas **1,100,118**, of which 676,320 is intrinsic (mainly the 11,621 proof bytes), 94,848 frame
execution and 328,950 state gas. With a sponsor (account with 0 ETH): **1,112,662**.

```mermaid
sequenceDiagram
    participant A as Account A (EOA)
    participant P as Protocol (frame tx)
    participant W as Wallet code
    A->>P: PROOF secp256k1(A, sig hash)
    A->>P: PROOF leanSPHINCS(op), PROOF leanSPHINCS(rec)
    P->>P: VERIFY (default code): APPROVE execution + payment
    rect rgb(235, 235, 235)
    note over P,W: ATOMIC_BATCH
    P->>A: set-delegate: code := 0xef0101 ‖ W
    P->>W: SENDER init(op, rec) as A
    W->>W: HASCLAIM(op), HASCLAIM(rec); store keys; epoch := 1
    end
    note over A: ECDSA can no longer originate transactions
```

## 3. What was demonstrated

| Brief item | Result | Evidence |
|---|---|---|
| 1. Post-quantum operational authority | Wallet slot `OP` holds the leanSPHINCS claim key; later transfers carry only its proof | post-state; blocks 27, 35 |
| 2. Independent recovery authority | Slot `REC` holds a second key; only it can rotate | `test_refused_after_change[operational_key_cannot_rotate]` |
| 3. Delegation | Code is `0xef0101 ‖ wallet` | post-state |
| 4. Retirement of legacy authority | Type-2 transaction refused (`SENDER_NOT_EOA`); default-code frame refused; EIP-7702 authorisation skipped, code and nonce unchanged; ECDSA signatures refused by every ecrecover-based application (EIP-8151) | `test_refused_after_change`, stage B |
| 5. Continued operation | Transfers, ERC-8001 accept and propose, ERC-8107 setTrust with the post-quantum key | stage B |
| 6. Same address | All of the above at `A` | — |
| 7. Assets preserved | Balances, NFTs, ETH unchanged by migration | stage B checks |
| 8. Application participation | ERC-8001 X1 executed with `A`'s pre-migration acceptance; new acceptances by claim; ERC-8107 gate admits `A` | stage B |

## 4. Atomicity

Frames 4 and 5 form an atomic batch: if `init` fails, the delegation is undone [SPEC; EIP-8141 "Accounts After
Set-delegate"]. The atomic form was the only one executed. The non-atomic failure (ECDSA disabled, wallet
without key) is shown in the model (`ACL_NonAtomic`, one step) [MODEL], and the wallet refuses all calls until
`init` runs, as the spec recommends.

The wallet's `init` accepts only `caller == self`, runs once, requires `op ≠ rec` and tests both keys' claims.
It does not require any secp256k1 signature, as EIP-8141 advises.

## 5. Do application permissions need migration?

| Permission | After migration | Needs action? |
|---|---|---|
| ERC-20 allowance granted by `approve` | Still usable by the spender (`transferFrom` succeeded) | No — and it keeps working for whoever holds it |
| Allowance granted by an earlier `permit` | Still usable | No |
| ERC-721 / ERC-1155 operator approvals | Still usable (transfers by the old operator succeeded) | No |
| Unsubmitted `permit` signatures | Refused (EIP-8151) | Reauthorise with the new mechanism (an on-chain `approve` from the wallet) |
| ERC-8001 recorded acceptance | Effective (X1 executed) | No |
| ERC-8001 unsubmitted ECDSA acceptance | Refused | Re-sign with the post-quantum key (claim, via ERC-1271) |
| ERC-8107 recorded trust | Valid | No |
| ERC-8107 unsubmitted ECDSA attestation | Refused | Re-sign |
| ENS | Unchanged | No |
| Safe ERC-721 transfer *into* `A` | Works only because the wallet implements receiver hooks | Wallet must implement them (the repository's `PqaaLeanAccount` does not) |

So on-chain permissions carry over silently; **off-chain signatures that have not yet been submitted do not**.
That is the intended effect of EIP-8151, and it also means an owner must submit or re-issue pending
authorisations before migrating.

## 6. Intermediate states

Recorded per block in [`frame/results/continuity/blocks.json`](../../../frame/results/continuity/blocks.json)
(receipt gas, frame receipts with status, gas and state gas, calldata and proof sizes) and per check in
`expectations.json`. The fixture post-states (hashes in `fixtures.sha256`, `lastblockhash.json`) hold the full
state.
