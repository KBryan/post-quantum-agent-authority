# Phase 12: economic analysis

All figures are **gas on EELS `devnets/hegota/0`** (fork `Bogota`, EIP-8037 state gas, devnet-0 pricing and proof
encoding), one transaction per block, from `test_lifecycle_costs` [MEAS], identical on geth (same header gas). They
are not mainnet prices and not c1f411a6 figures. Machine-readable:
[`frame/results/continuity/costs.csv`](../../../frame/results/continuity/costs.csv); per-frame detail in
`blocks.json`.

Columns: *receipt* is the gas the payer is charged; *frame exec* the sum of frame execution gas; *state* the
sum of frame state gas (97,920 per new storage slot); *intrinsic* = receipt − frame exec − state (derived; mostly
frame data, i.e. proofs); *proof B* the PROOF-frame data bytes.

## 1. Measured steps

| Step | Tx | Receipt | Frame exec | State | Intrinsic | Proofs | Proof B |
|---|---|---|---|---|---|---|---|
| Legacy ERC-20 transfer (type 0, ECDSA; new recipient slot) | 0 | 140,430 | — | — | — | 0 | 0 |
| ERC-20 transfer as frame tx, default code (secp256k1 claim) | 6 | 48,671 | 33,138 | 0 | 15,533 | 1 | 129 |
| **Migration, self-paid** (set-delegate + `init`, 2 leanSPHINCS + 1 secp256k1) | 6 | **1,100,118** | 94,848 | 328,950 | 676,320 | 3 | 11,621 |
| **Migration, 0 ETH, sponsored** | 6 | **1,112,662** | 100,948 | 328,950 | 682,764 | 4 | 11,750 |
| **PQ ERC-20 transfer** (leanSPHINCS) | 6 | **389,664** | 56,526 | 0 | 333,138 | 1 | 5,746 |
| PQ ERC-20 transfer, sponsored (incl. one new slot) | 6 | 500,128 | 62,632 | 97,920 | 339,576 | 2 | 5,875 |
| **Rotation / recovery, sponsor-sent** | 6 | **399,968** | 59,203 | 0 | 340,765 | 2 | 5,875 |
| PQ transfer with the new key | 6 | 389,664 | 56,526 | 0 | 333,138 | 1 | 5,746 |
| ERC-8001 propose, ECDSA (EOA) | 0 | 926,410 | — | — | — | 0 | 0 |
| ERC-8001 propose, claim (PQ) | 6 | 1,030,624 | 148,103 | 587,520 | 295,001 | 2 | 5,875 |
| ERC-8001 accept, ECDSA (EOA) | 0 | 388,761 | — | — | — | 0 | 0 |
| ERC-8001 accept, ERC-1271 owner wallet | 0 | 285,114 | — | — | — | 0 | 0 |
| ERC-8001 accept, claim (PQ) | 6 | 610,272 | 118,494 | 195,840 | 295,938 | 2 | 5,875 |
| ERC-8001 execute (3 participants) | 0 | 42,910 | — | — | — | 0 | 0 |
| ERC-8107 setTrust, ECDSA (EOA) | 0 | 257,345 | — | — | — | 0 | 0 |
| ERC-8107 setTrust, claim (PQ) | 6 | 608,224 | 73,931 | 195,840 | 338,453 | 2 | 5,875 |
| ERC-8107 `validateParticipantAddress`, one edge, in a tx | 0 | 52,093 | — | — | — | 0 | 0 |

Notes. For type-0 transactions the receipt includes state gas, but EELS reports no frame split. The legacy
transfer's header gas is 97,920, one new slot, suggesting about 42,510 regular gas [derived, not separately
measured]. ERC-8001 execute's header gas (52,910) exceeds its receipt gas (42,910): refunds are excluded from
block gas but credited to the payer. Relayed claim transactions carry two proofs (relayer secp256k1 and the
participant's leanSPHINCS), so they also pay for a relayer.

## 2. Where post-quantum cost comes from

| Component | Gas (devnet-0) | Share of a PQ transfer |
|---|---|---|
| leanSPHINCS PROOF frame execution | 21,300 | 5% |
| Intrinsic gas: base cost plus 5,814 frame-data bytes, of which 5,746 are the proof | 333,138 (≈ 57 gas/byte, derived) | 85% |
| VERIFY (wallet `HASCLAIM`, `APPROVE`) and the token call | 35,226 (= 56,526 − 21,300) | 9% |

**Proof bytes, not verification, dominate.** On devnet-0 the verifier costs ~21 k gas; carrying the signature
costs ~330 k. At c1f411a6 the verifier's listed cost is 21,200 gas and the signature 5,646 bytes; proof pricing
there follows EIP-8141's uniform rule for elided bytes, so the share would be similar, but it was not measured.
At master `9d3f9505` (2026-12-21, #12932) the signature is 6,772 bytes and the verifier 23,500 gas; not measured
either.

## 3. Incremental cost of post-quantum authorisation

| Workflow | Baseline | PQ | Increment | Kind |
|---|---|---|---|---|
| Migration | — | 1,100,118 (1,112,662 sponsored) | one-time | One-time |
| Token transfer | 48,671 (default-code frame) | 389,664 | +340,993 (×8.0) | Recurring |
| Rotation / recovery | — | 399,968 | per event | Occasional |
| ERC-8001 propose | 926,410 (ECDSA) | 1,030,624 | +104,214 | Recurring |
| ERC-8001 accept | 388,761 (ECDSA) / 285,114 (ERC-1271) | 610,272 | +221,511 / +325,158 | Recurring |
| ERC-8107 setTrust | 257,345 (ECDSA) | 608,224 | +350,879 | Recurring |
| ERC-8001 execute | 42,910 | 42,910 | 0 (no signature at execution) | — |

Composed workflow (sum of measured steps, not one measurement): a PQ proposer and one other PQ participant —
propose 1,030,624 + accept 610,272 + execute 42,910 ≈ **1.68 M gas**, against ≈ 1.36 M with ECDSA (926,410 +
388,761 + 42,910). Adding two PQ trust attestations (2 × 608,224) and one gate validation (52,093) gives ≈ 2.95 M.

## 4. Items the brief lists that were not measured

| Item | Status |
|---|---|
| Commit, reveal, complete confidential recovery | Not on devnet-0 (no EIP-8209). Earlier, under c1f411a6 rules: commit 23,128, reveal 299,528, total 322,656 vs public 309,688 [REPRO] |
| Declared validation gas, `MAX_VERIFY_GAS` fit | Frame limits are in `blocks.json` (VERIFY 60,000–100,000) but no mempool check was run |
| Applicable calldata floors | Included in intrinsic gas; not separated |
| Mempool eligibility | Not measured (see sponsored-recovery.md) |
| Observed execution latency | Not meaningful in EELS (the full 23-fixture fill takes ≈ 10 s, dominated by Python leanSPHINCS) |

## 5. In ETH

Cost in ETH is `gas × (base fee + tip)`. At 1 gwei: migration ≈ 0.0011 ETH, a PQ transfer ≈ 0.00039 ETH,
recovery ≈ 0.00040 ETH. No price per ETH is assumed.
