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
| G1 | R1 dominates the per-pseudonym cost. The account's runtime is 15,695 bytes, so the code deposit alone is 3.14 Mgas (200 per byte). R1 is 3.2–3.6 Mgas. *Correction, after the runs: 15,695 bytes came from stale incremental artefacts in `contracts/out/`. A forced clean build of `main` gives 16,624 bytes (§4.1). The prediction is kept as written* | R1 < 3.0 or > 4.0 Mgas |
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

Run on 2026-12-15 at `fb98f88`, in local (stand-in) mode. Raw output and a CSV are in
`results/2026-12-15-fb98f88/arch-b-gas/`. Two runs at that commit agree exactly. No step had a
non-zero refund, so gas used is `gasTotalUsed`.

### 4.1 Method findings

**Build.** The first exploratory run used stale artefacts in `contracts/out/`: an incremental build
reported a 15,695-byte account. A forced clean build of `main` (`e3c9b42`, separate worktree) and of
this branch both give **16,624 bytes** runtime and 17,799 bytes initcode. Every number below comes
from the clean build. Gas comparisons in this repository should start from `forge build --force`.

**What `--isolate` measures.** Isolation is the default in forge 1.10 (`forge config`:
`isolate = true`). A probe on a two-slot contract showed what an isolated top-level call includes:

| Call | Isolated | Not isolated | Breakdown |
|---|---|---|---|
| State-changing (`setY`, first write) | 43,318 | 22,254 | Isolated: 21,000 intrinsic + 22,100 cold `SSTORE` + execution, i.e. a transaction |
| View (`x()`) | 2,244 | 244 on the second call | Isolated: execution only, with cold state and no intrinsic |

So R1–R4 and A1 below are **transaction** costs, and V1 is the **cold execution** cost of the view.
V1 is what a coordinator pays when it calls the hook inside its own transaction, plus the call
itself.

### 4.2 Measurements [TEST, stand-in for R2a, R2b and V1]

Keys are LMS H5/W4. The k = 16 epoch gives the spread over pseudonyms. "First" is the epoch's first
instance: the first use of each issuer key's bitmap word.

| Step | n | First | Min | Mean | Max |
|---|---|---|---|---|---|
| R1 deploy pseudonym account (CREATE2 factory) | 16 | 3,437,184 | 3,437,184 | 3,437,215 | 3,437,220 |
| R2a issuer `execute` → ENS `setSubnodeRecord` | 16 | 338,509 | 304,282 | 317,191 | 338,509 |
| R2b issuer `execute` → resolver `setAddr` | 16 | 309,210 | 279,081 | 294,196 | 313,620 |
| R3 issuer delegate `approveTyped` (attestation) | 16 | 315,298 | 285,430 | 303,692 | 328,546 |
| V1 `validateParticipantAddress`, 3-node path (execution only) | 2 | 42,453 | 42,453 | 42,453 | 42,453 |
| A1 pseudonym's first `approveTyped` | 2 | 304,946 | 304,946 | 307,110 | 309,275 |

`setTrustBatch` (R4), one transaction per epoch:

| k | Gas |
|---|---|
| 1 | 99,442 |
| 4 | 220,948 |
| 16 | 707,291 |

The cost is linear in k: the marginal cost is **40,523 per attestation** from k = 1 to 16 (40,502
from 1 to 4), and the fixed part is about 58,900.

**Per pseudonym per epoch, paid by the issuer.** With k = 16 and means: R1 + R2a + R2b + R3 + the R4
marginal + a 1/16 share of the R4 fixed part comes to **≈ 4.40 Mgas**. That splits into:

| Part | Gas | Share |
|---|---|---|
| R1 (deployment) | 3.44 Mgas | 78% |
| The three LMS-verified issuer transactions | 0.92 Mgas | 21% |
| The attestation write (R4) | 0.04 Mgas | 1% |

That is 13.9 times one issuer `execute` (R2a, 317 kgas).

**Derived, not measured** [INSP, arithmetic on the figures above]:

- A 60M-gas block (the limit recorded at the fork block in `bench/README.md` §2) holds the
  registration of about 13 pseudonyms.
- Each pseudonym consumes three issuer LMS leaves per epoch. An H10 issuer delegate (1,024 leaves)
  therefore covers about 341 pseudonym-epochs, and H15 about 10,900.

### 4.3 Predictions

| ID | Result | Verdict |
|---|---|---|
| G1 | R1 = 3.437 Mgas | **Holds** (range 3.0–4.0). The stated reason used the wrong size; with 16,624 bytes the deposit is 3.32 Mgas |
| G2 | R2a 304–339k, R2b 279–314k, R3 285–329k, A1 305–309k | **Holds** (range 0.15–0.45 Mgas) |
| G3 | 40.5 kgas per attestation | **Holds** (range 25–90 kgas) |
| G4 | V1 execution 42,453 | **Falsified as worded.** The prediction included intrinsic gas: as a standalone transaction, V1 would cost at least 42,453 + 21,000 = 63,453, plus calldata, which is over 60k. As a hook inside the coordinator's transaction it costs 42,453 plus the call |
| G5 | ≈ 4.40 Mgas per pseudonym per epoch; 13.9 × `execute` | **Holds** (range 3.5–5.5 Mgas; over 10×) |

### 4.4 Limits

- **ENS.** R2a, R2b and V1 ran against the stand-in, which emits no events and stores less than the
  mainnet registry and public resolver. They are lower bounds for the ENS part, and that part is
  small next to the LMS verification in R2a and R2b. Fork mode is written but **not run**: no RPC is
  configured.
- **Key heights.** Keys are H5/W4. Production heights (H10 and up) add 5 or more hash levels to each
  LMS-verified step: about 287 gas per hash (`bench/README.md` §1), plus 32 calldata bytes per
  level. That is small next to these totals, but not measured here.
- **Synthetic pseudonym keys.** A1 uses a synthetic key: the verification work is the same as a real
  key's (`LmsTestSigner.syntheticKey`).
- **Not modelled:**
  - gas prices and ETH amounts;
  - who funds the issuer;
  - the ERC-8001 steps, already in `bench/README.md` §3.

## 5. What this means for architecture B

1. **Deployment is the cost.** A fresh account per pseudonym per epoch is 78% of the issuer's cost.
   Every way to cut it trades against a constraint, and none was tried:

   | Option | What it trades |
   |---|---|
   | A minimal proxy | Needs an initialiser in `PQAuthorityAccount`, a production change |
   | EIP-7702 delegation | Gives the pseudonym an ECDSA key |
   | Reusing an account across epochs | Links the pseudonym's epochs, which feeds intersection (U10) |

2. **The ERC-8107 part is cheap.** One attestation costs about 40 kgas within a batch. Validation
   costs about 42 kgas cold, for any number of pseudonyms.
3. **Issuer leaves are a real limit.** Three LMS leaves per pseudonym per epoch come from the
   issuer's keys, because `setTrust` always needs a signature: there is no controller-sender
   exemption. The account also has no batch `execute` or batch approval, so each step is its own
   LMS-verified transaction.
4. **Revocation by epoch costs nothing.** The test checks that the same paths stop validating once
   the attestations expire.
5. **This does not change the brief's go/no-go.** Architecture B is affordable for an issuer at
   small k, about 4.4 Mgas per pseudonym per epoch. It is not cheap, and fee payment (PA-FEE) is
   still the blocker.
