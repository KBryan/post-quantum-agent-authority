# Architecture B gas study

This is the follow-up the brief recommends (`chaum-pqaa-research-brief.md` §9, item (a)). It
measures what roster pseudonyms over the existing ERC-8107 registry cost on chain.

| Item | Value |
|---|---|
| Base | `main` at `e3c9b42` |
| Branch | `research/arch-b-gas` |
| Standards | Vendored ERCs `d4ede02` |
| Toolchain | Foundry `forge 1.10.1`, solc 0.8.30, `via_ir`, 10,000 optimizer runs, `evm_version = osaka` (as in `bench/README.md`) |

**Research only.** Nothing in `contracts/src`, the vendored ERCs, `bench/` or the assurance ledger
changes. The benchmark is test code.

## 1. What is measured

These are the per-pseudonym, per-epoch steps of architecture B
(`privacy-architecture-assessment.md` §2). The issuer pays for every registration step: if a
pseudonym's principal paid, the payment would link them (PA-FEE). Who pays the issuer, and whether
anyone else can, are left to the fee-path study, item (b).

| Step | Transaction | Who sends it |
|---|---|---|
| R1 | Deploy a fresh `PQAuthorityAccount` for the pseudonym through a CREATE2 factory (test-only) | Issuer, or any relayer |
| R2a | Issuer PQ account `execute`: ENS `setSubnodeRecord(issuerNode, label, issuer, resolver, 0)` | Issuer |
| R2b | Issuer PQ account `execute`: resolver `setAddr(node, pseudonymAccount)` | Issuer |
| R3 | Issuer delegate key `approveTyped` for the attestation `issuer → pseudonym` (Full, `expiry` = end of epoch) | Issuer |
| R4 | `setTrustBatch` of `k` attestations, each with an empty signature (ERC-1271 path) | Anyone |
| V1 | `validateParticipantAddress(coordinator, type, pseudonym, [gatekeeper, issuer, pseudonym])`, with `enforceExpiry` and `requiredAnchors = [issuer]` | Verifier (a view, measured as a transaction) |
| A1 | The pseudonym's first `approveTyped`, the ERC-1271 approval it needs before any ERC-8001 action | The pseudonym's relayer |

The issuer keeps ownership of each pseudonym's ENS subname. ERC-8107 needs the terminal node to
resolve to the participant, and to have a controller (`validateParticipantAddress`). It does not
need the participant to control the name. The issuer owning it saves the pseudonym a transaction,
and the issuer learns nothing it did not already know.

**Not measured:**

- the gatekeeper → issuer edge and `setIdentityGate`, which are one-off;
- ERC-8001 `proposeCoordination` and `acceptCoordination` (already in `bench/README.md` §3);
- epoch-change revocation, which costs nothing: attestations simply expire.

## 2. Method

- **Isolation.** `forge test --isolate` runs every top-level call as a separate transaction.
  `vm.lastCallGas().gasTotalUsed` then includes intrinsic gas and the calldata floor, with cold
  state at the start of each call. The refund counter is reported separately.
- **Keys.** LMS H5/W4, the repository's test keys (`test/utils/PQAABase.sol`, 32 leaves per key).
  The issuer uses:
  - a master key;
  - delegate key D1, scoped to the two ENS calls;
  - delegate key D2, scoped to approving `TrustAttestation` for the registry.

  So k ≤ 16 pseudonyms per run. Verification cost varies with each signature's digest
  (`bench/README.md` §1), so every per-pseudonym step is reported as minimum, mean and maximum
  over the pseudonyms of the run. The step's first instance (cold bitmap word) is reported
  separately.
- **Two modes**, chosen by the test at run time:
  - **Local.** A test-only ENS registry and resolver stand-in (`test/utils/EnsStandIn.sol`), and no
    NameWrapper. Steps R2 and V1 then measure *the stand-in*, not mainnet ENS. Label: [TEST,
    stand-in].
  - **Fork.** With `MAINNET_RPC_URL` set: the mainnet ENS registry and the resolver that
    `resolver.eth` resolves to, read at run time, with the issuer's name set as in
    `Erc8107Fork.t.sol`. Label: [TEST, fork], with the block recorded.

## 3. Predictions, recorded before any run

| ID | Prediction | Falsified if |
|---|---|---|
| G1 | R1 dominates the per-pseudonym cost. The account's runtime is 15,695 bytes, so the code deposit alone is 3.14 Mgas (200 per byte). R1 is 3.2–3.6 Mgas | R1 < 3.0 or > 4.0 Mgas |
| G2 | R2a, R2b, R3 and A1 each cost 0.2–0.4 Mgas, dominated by LMS verification at H5/W4 | Any of them is outside 0.15–0.45 Mgas |
| G3 | The marginal cost of R4 per attestation is 30–70 kgas, with no PQ verification: one ERC-1271 static call and one new record slot | Outside 25–90 kgas |
| G4 | V1 costs under 60 kgas, including intrinsic gas | ≥ 60 kgas |
| G5 | The issuer's cost per pseudonym per epoch (R1 + R2a + R2b + R3 + R4 share) is 4–5 Mgas, more than 10 times a PQAA `execute` | Outside 3.5–5.5 Mgas |

**Why G1 matters.** A pseudonym must be a fresh account every epoch, or the account address links
its epochs. Re-deploying the full account is then the price of unlinkability across epochs. The
cheaper options all change something this track must not change:

- a minimal proxy needs an initialiser in the account;
- EIP-7702 delegation gives the pseudonym an ECDSA key.

They are recorded as open, not tried.

## 4. Results

Filled in after the runs (§5).
