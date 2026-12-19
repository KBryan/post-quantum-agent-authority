# Feature: Algorand native post-quantum verification as a measured baseline

> **Status, 2026-12-19.** Steps 1–6 are done: [`algorand/README.md`](../algorand/README.md). Step 8 is done:
> `docs/pq-scheme-evaluation.md` §7. Step 7 (verified-solidity) is open;
> [`docs/algorand-outreach.md`](../docs/algorand-outreach.md) records a first test of its output on the AVM.
>
> Step 8 found one claim below too strong, that R1 to R18 exist "only because LMS keeps state": of the 14 findings
> recorded in this repository, 3 would remain without it. The facts below were read on `master` on 2026-12-11; the
> README re-cites them at go-algorand v5.1.2-stable, where the current consensus is v43 and logic signatures run
> AVM v13.

## Feature Description

PQAA verifies LMS signatures in contract code on the EVM, because Ethereum has no post-quantum
precompile. Algorand has one: the AVM's `falcon_verify` opcode (AVM v12) checks a deterministic
Falcon-1024 signature for a fixed 1,700 opcode units. This plan measures both chains under the same
method, so the scheme evaluation can say, with evidence, what verifying in contract code costs
compared with a native primitive. It also says what LMS's signing state costs compared with a
stateless scheme.

It has three parts:

1. **Native Falcon on the AVM.** Measure `falcon_verify` in a logic signature on a pinned Algorand
   localnet: opcode units, bytes on the wire, and the refusals.
2. **The same LMS on both chains.** A test-only LMS verifier in TEAL, run against this repo's
   existing vectors. It shows whether the AVM's budgets can carry LMS at all, and what share of
   them it uses.
3. **verified-solidity as a dual-target vehicle.** `KBryan/verified-solidity` continues the Reach
   compiler, which emits Solidity and TEAL from one source and proves properties with Z3. The plan
   assesses what it could prove about PQAA's grant logic and what it would take to reach
   `falcon_verify`. This part is findings only; no code changes in that repository.

The output is a new section of `docs/pq-scheme-evaluation.md` and reproducible harness code under
`algorand/`. Nothing in `contracts/src`, `rust/src` or the frame accounts changes.

### What was established while planning (2026-12-11)

All [INSP] unless marked. go-algorand facts are from `master` and must be re-pinned to a release
tag in step 1.

- **`falcon_verify`** (`data/transactions/logic/opcodes.go:860`): opcode `0x85`, AVM v12, cost
  1,700, stack `data, sig, pubkey[1793] -> bool`, verifying "deterministic Falcon compressed-format
  signature". From v14 (`f512Version = 14`, i.e. `vFuture`) it takes an immediate naming
  FALCON-DET1024 (1,700) or FALCON-DET512 (850). v14 is not in a released consensus version on
  `master`.
- **Budgets** (`config/consensus.go`): logic signature cost `LogicSigMaxCost = 20000`, pooled across
  the group since v39 (`EnableLogicSigCostPooling`); groups of up to 16 transactions; application
  calls 700 each, pooled, plus inner calls. `sha256` costs 35. App arguments up to 16,384 bytes in
  total from v42; notes up to 4,096 bytes from v42; logic signature programs up to 16,000 bytes
  from v40.
- **Mainnet history [REPORTED]:** first Falcon-secured mainnet transaction on 2025-11-03 through a
  logic signature (Algorand Foundation technical brief). Native Falcon-1024 accounts reported live
  since go-algorand v5.0.0, Aug 2026 (DeFi Llama readiness page); the Foundation's June 2026 roadmap
  said Q3 2026. The two sources disagree on timing.
- **Puya Solidity [REPORTED]:** Algorand's Puya compiler is adding Solidity input (solc 0.8.38),
  early access from 2026-12-01, general release early 2027. Single news source. Out of scope: a
  Solidity-to-AVM port would measure that compiler, not the chains (see Contract).
- **verified-solidity** (cloned at `main`, last push 2026-10-01): the Algorand connector emits
  `#pragma version 8` (`hs/src/Reach/Connector/ALGO.hs:456`), so it cannot emit `falcon_verify`
  (v12). Its cost table has `sha256` at 35 and `ed25519verify` at 1,900, and no Falcon entry. Its
  `AGENTS.md` says the full Algorand suite is not run in CI. `--sol` mode proves arithmetic safety
  and Reach's token and assertion properties with Z3, and checks companion Solidity with solc's
  SMTChecker.
- **reach-sh/reach-lang:** last push 2023-09-11. verified-solidity is the maintained continuation;
  use it, not upstream.

## User Story

As the owner of PQAA's scheme choice
I want measured costs for native post-quantum verification next to our contract-code LMS costs
So that the evaluation, and any argument for an Ethereum precompile, rests on numbers taken the same
way on both chains rather than on reported figures

## Problem Statement

`docs/pq-scheme-evaluation.md` compares schemes only on the EVM, and its Falcon row is [REPORTED]
(ETHFALCON, ~1.8 Mgas). It cannot answer three questions the project now faces:

1. What does a native post-quantum primitive cost, in the same terms as our measured LMS?
2. Would LMS still be the right choice on a chain that has a native stateless primitive? Much of
   PQAA's risk work (R1 to R18: reserve-then-sign, retires, tombstones, replica forks) exists only
   because LMS keeps state.
3. Is the dual-target compiler the user maintains a credible way to put PQAA's authority logic on
   both chains?

## Solution Statement

Run an Algorand localnet from a pinned go-algorand release and measure through algod's `simulate`
endpoint, which reports opcode budget consumed without submitting anything. Generate Falcon-DET1024
keys and signatures deterministically with a small pinned Go helper that uses the same Falcon
library as go-algorand, so the vectors are reproducible. Port the LMS verifier to TEAL as test-only
code, and accept it only when it agrees with the repo's existing vectors and refusals. Report every
cost in each chain's own units, next to each chain's own per-transaction ceiling, and never convert
between gas and microAlgos. Assess verified-solidity by reading and building it, and record
findings.

## Relevant Files

Use these files to implement the feature:

- `docs/pq-scheme-evaluation.md`: §2's candidates table (Falcon row), §4 on statefulness, and a new
  section for the cross-chain baseline.
- `contracts/test/vectors/`: RFC 8554 and RFC 9858 vectors, plus `lms-n24-python.json` and
  `lms-n24-hbs.json`. The TEAL verifier must agree with them.
- `frame/lms.py`: the Python reference (`verify_hss`, `ots_params`, `lms_params`) that the TEAL
  verifier is ported from and checked against.
- `contracts/test/utils/LmsVerifierN24.sol`, `contracts/src/LmsVerifier.sol`: the refusals the
  TEAL verifier must reproduce.
- `bench/verify-matrix.csv`, `bench/verify-matrix-n24.csv`, `frame/results/eels-proof-*`: the EVM
  numbers the comparison cites. They are not re-measured.
- `specs/lms-sha256-192-measurement.md`: the method this plan follows (pinned versions, evidence
  tags, refusals before measurements).
- External, read only: `KBryan/verified-solidity` (`hs/src/Reach/Connector/ALGO.hs`,
  `ETH_SolCheck.hs`, `specs/verified-solidity-compiler.md`); `algorand/go-algorand`
  (`data/transactions/logic/opcodes.go`, `config/consensus.go`).

### New Files

- `algorand/README.md`: pinned versions, how to start the localnet, how to reproduce each table.
- `algorand/falcon-vectors/` (`main.go`, `go.mod`, `go.sum`): deterministic Falcon-DET1024 keygen
  and signing from a fixed seed; writes `algorand/vectors/falcon-det1024.json`.
- `algorand/teal/falcon_lsig.teal`: logic signature that runs `falcon_verify` over the transaction
  ID.
- `algorand/teal/lms_verify.teal`: test-only LMS/HSS (L=1) verifier, N32 and N24.
- `algorand/measure.py`: builds transactions with `goal`, calls `/v2/transactions/simulate`, and
  writes CSVs. Uses the standard library only.
- `algorand/results/<go-algorand-tag>/`: `falcon.csv`, `lms-matrix.csv`, `refusals.csv`, and a
  README.
- `docs/verified-solidity-assessment.md`: findings from part 3.

## Contract

**Risk**: R3. The TEAL verifier is signature-verification code and the results feed a cryptographic
scheme decision. A verifier that accepts a forgery, or a measurement taken from a run that did not
really verify, would make the evaluation wrong in the direction that matters. Nothing here reaches
production: there is no change to `contracts/src`, `rust/src` or the frame accounts, and nothing is
deployed outside a localnet. The repo has no path-level risk map; the floor is the prior LMS plan's
R3 for verifier code.

**Invariants**:
- I1: no cost is reported from a run in which verification failed. Every measured row has a
  matching passing correctness check on the same input.
- I2: the TEAL LMS verifier accepts exactly what `frame/lms.py` `verify_hss` accepts on every
  vector in `contracts/test/vectors/`, and refuses every negative case the Solidity verifiers
  refuse.
- I3: no number crosses units. Gas is never converted to opcode units, microAlgos or dollars, and
  no table implies such an equivalence. Each cost is shown next to its own chain's ceiling: EVM gas
  against the EIP-7825 per-transaction cap of 2^24, and AVM units against the pooled budget of the
  group actually used.
- I4: every fact that depends on a version names that version: the go-algorand tag, the consensus
  version, the AVM version, and Falcon-DET1024 versus DET512. v14 and `vFuture` features are never
  described as live.
- I5: `falcon_verify` checks deterministic Falcon in compressed format. The docs never call it
  FIPS 206 FN-DSA, which is still a draft.
- I6: localnet only. No mainnet or testnet transactions, and no keys that hold value.
- I7: no edits to `KBryan/verified-solidity` under this plan. Proposals for it go to its own spec.

**Refusals** (each before any measurement row is written):
- The Falcon logic signature refuses: a signature over a different transaction ID; a signature
  with one byte flipped; a different public key; a public key that is not 1,793 bytes.
- The TEAL LMS verifier refuses: an unknown LMS or LM-OTS type code; a mismatch between the key's
  and the signature's type codes; `q` out of range; a signature that is one byte short or one byte
  long; L ≠ 1; a mutated `C`, `y` element or path element; N24 type codes with an N32 key and the
  reverse.
- `measure.py` refuses to write a CSV row if `simulate` reports a failed transaction, or if the
  go-algorand version it reads from algod differs from the pinned tag.

**Failure behaviour**: measurement is read-only `simulate`, so a stopped run leaves no state. CSVs
are written to a temporary file and renamed only after every row and its correctness check pass, so
a partial run never replaces a complete result. If the localnet cannot start at the pinned tag, the
plan stops and reports it; it does not fall back to another version.

**Simpler alternative rejected**:
- *Cite Algorand's documented cost (1,700) and stop.* This was rejected because opcode units alone
  are not the whole cost: bytes on the wire, the arguments and group needed to carry a signature,
  and the budget share all matter. The documented figure also cannot test the refusals.
- *Port PQAA through Puya's Solidity front end.* This was rejected because it measures a compiler
  that is in early access, and our verifier's cost depends on the EVM's SHA-256 precompile.
- *Skip the TEAL LMS verifier.* This was rejected because without it the comparison mixes two
  variables, the scheme and the chain. The same LMS on both chains isolates the chain.

## Implementation Plan

### Phase 1: Foundation
Pin go-algorand to a release tag, confirm each fact in "What was established" against that tag,
and settle the open size question: how a 2,512-byte LMS signature reaches a logic signature under
the pinned consensus (arguments, pooled across the group, or a note). Build the localnet and the
`simulate` harness, and reproduce Falcon vectors deterministically.

### Phase 2: Core Implementation
Measure `falcon_verify` with its refusals. Write the TEAL LMS verifier, pass it against all
vectors and refusals, then measure the matrix: H5 and H10, W2 and W4, N32 and N24.

### Phase 3: Integration
Assess verified-solidity. Write the evaluation section that sets the two chains side by side, adds
the statefulness comparison, and replaces the Falcon row's [REPORTED] figure where a measurement
now exists.

## Step by Step Tasks
IMPORTANT: Execute every step in order, top to bottom.

### 1. Pin Algorand and confirm the facts
- Choose the newest go-algorand release tag whose consensus includes AVM v12. Record the tag,
  commit, consensus version and the AVM version of the logic signatures it accepts.
- At that tag, confirm: `falcon_verify` signature, cost and AVM version; `sha256` cost;
  `LogicSigMaxCost` and pooling; group size; logic signature program and argument size limits; app
  argument and note limits. Cite file and line.
- Check the go-algorand release notes for the native Falcon account claim and its version. Keep it
  [REPORTED] if the notes do not settle it.
- Decide how the LMS signature is carried, and write the decision and its reason into
  `algorand/README.md`.

### 2. Localnet and harness
- Start a localnet from the pinned tag. Document the exact commands in `algorand/README.md`.
- Write `algorand/measure.py`: compile TEAL with `goal clerk compile`, build logic-signature
  transactions with `goal clerk send -o`, simulate with `/v2/transactions/simulate`, and read
  `logic-sig-budget-consumed` and the transaction size. Refuse on a failed simulate or a version
  mismatch (Contract).

### 3. Falcon vectors
- Write `algorand/falcon-vectors/` with the Falcon library version go-algorand pins at the tag.
  Fixed seeds; keys and signatures over fixed transaction IDs. Write the JSON with the library
  version in it.
- Cross-check: each vector verifies in the Go helper, and a one-byte mutation does not.

### 4. Measure `falcon_verify`
- `algorand/teal/falcon_lsig.teal`: verify the transaction ID against an embedded public key.
- Measure units, program size, signature size and total transaction size. Run every Falcon refusal
  in the Contract and record the outcomes in `refusals.csv`.

### 5. TEAL LMS verifier
- Port `verify_hss` (L=1) to `algorand/teal/lms_verify.teal`, N32 and N24, with the refusals in the
  Contract.
- Run every vector in `contracts/test/vectors/`: positives must pass, and every listed negative
  must be refused. Mutation check: break the checksum, the truncation and the leaf index in turn,
  and confirm the vectors catch each one.

### 6. LMS budget matrix
- For H5 and H10, W2 and W4, N32 and N24: units consumed, the smallest group that carries the
  signature and budget, and bytes. Use the vectors' worst-case and typical signatures as the EVM
  matrix does.
- Write `lms-matrix.csv`.

### 7. Assess verified-solidity
- Build it at a pinned commit. Answer, with evidence, in `docs/verified-solidity-assessment.md`:
  - Can a Reach program express PQAA's grant state machine (Grant, spend within budget, Revoke,
    Rotate) with the signature check left to a companion? Which of P1 to P7 would Z3 prove, and
    which would only be havoc assumptions?
  - What does `--companion-check` report for `contracts/src/LmsVerifier.sol`? The verifier is mostly
    inline assembly, which SMTChecker is not expected to reason about; record what it actually
    says.
  - What would reaching `falcon_verify` need: a pragma bump from 8 to at least 12, a cost-table
    entry, and a Reach primitive that exists only on the Algorand connector? Size the work, but do
    not do it here (I7).

### 8. Write the comparison
- New section in `docs/pq-scheme-evaluation.md`, "Cross-chain baseline: native Falcon on the AVM".
  It contains: the two chains' costs, each against its own ceiling; the LMS-on-both-chains table;
  the stateless-versus-stateful operational comparison (what R1 to R18 exist to prevent, and what a
  stateless scheme removes); and the limits (Falcon-DET1024 is not FIPS 206; one signature
  algorithm; one localnet).
- Update the §2 Falcon row with the measured AVM figure, kept separate from the EVM [REPORTED]
  figure. Add the evidence tag [SIM] for algod `simulate` measurements to the evaluation's legend.

### 9. Run the validation commands

## Testing Strategy

### Unit Tests
- Falcon helper: deterministic output for a fixed seed; mutated signatures fail.
- `measure.py`: refuses a failed simulate and a version mismatch (feed it a recorded failure
  response).

### Integration Tests
- Falcon logic signature and TEAL LMS verifier against the localnet, all vectors, positives and
  negatives, through `simulate`.

### Negative Cases
- Falcon refusals (Contract): a signature over another transaction ID, a flipped byte, a different
  key, a short key. Expect `simulate` to report rejection for each.
- LMS refusals (Contract): every listed case. Expect rejection.
- I1: run `measure.py` with a deliberately wrong signature. Expect no CSV row and a nonzero exit.
- I3: review step; every table names its units and ceiling, and no column mixes chains.

### Edge Cases
- `q = 0` and `q = 2^H − 1`.
- A message of length 0 and a long message, if the carrier allows one.
- The largest W4 signature, which sets the group size.
- N24 vectors with W8, if the budget allows; record "does not fit" as a result if it does not.

## Acceptance Criteria

- AC1: `algorand/README.md` names a go-algorand tag and commit, and every fact in "What was
  established" is re-cited at that tag. Not met if any fact is cited only from `master`.
- AC2: `falcon.csv` reports units, program bytes, signature bytes and transaction bytes for
  `falcon_verify` [SIM]. Not met if any value is copied from documentation rather than read from
  `simulate`.
- AC3: `refusals.csv` shows every Falcon refusal in the Contract rejected. Not met if any is
  accepted or missing.
- AC4: the TEAL LMS verifier accepts every positive vector and refuses every negative case in the
  Contract. Not met if one disagrees with `frame/lms.py`.
- AC5: each of the three mutants in step 5 is caught by at least one vector. Not met if any mutant
  passes all vectors.
- AC6: `lms-matrix.csv` covers H5 and H10 × W2 and W4 × N32 and N24, with units, group size and
  bytes, or "does not fit" with the limit that stops it. Not met if a cell is blank.
- AC7: `docs/verified-solidity-assessment.md` answers the three questions in step 7, each with a
  command output or a file and line. Not met if any answer rests on unchecked belief.
- AC8: the new evaluation section states each chain's costs in its own units against its own
  ceiling, and contains no gas-to-AVM conversion. Not met on any such conversion.
- AC9: every Algorand number in the docs carries [SIM] or [INSP] with a version, and no v14 or
  `vFuture` feature is described as live. Not met on any untagged number.

## Validation Commands

- `cd algorand && python3 -I measure.py --check` (correctness only: all vectors and refusals; exits
  nonzero on any disagreement)
- `cd algorand && python3 -I measure.py --measure --out results/<tag>` (writes the CSVs only after
  `--check` passes)
- `cd algorand/falcon-vectors && go test ./... && go run . --check`
- `cd contracts && ~/.foundry/bin/forge test` (no regressions; nothing here should change it)
- `cd rust && cargo test` (no regressions)
- `git diff --stat main -- contracts/src rust/src frame` (must be empty; I6/I7 scope check)

## Work Breakdown

**Complexity**: M. There are 9 steps and 9 new files or directories. The work touches two areas,
the new `algorand/` harness and the docs, and studies one external repository. The external
integration is a local Algorand node.
**Recommended tickets**: 4
**Project**: Algorand native PQ baseline

| # | Title | Type | Scope | Domain | Priority | Depends On | AC |
|---|---|---|---|---|---|---|---|
| 1 | Pin Algorand and measure native Falcon verification | feature | Steps 1–4: pinned facts, localnet harness, Falcon vectors, `falcon.csv` and `refusals.csv` | python | 2 | — | AC1, AC2, AC3 |
| 2 | Measure LMS on the AVM with a test-only TEAL verifier | feature | Steps 5–6: TEAL verifier, vector and mutant checks, `lms-matrix.csv` | python | 2 | 1 | AC4, AC5, AC6 |
| 3 | Assess verified-solidity as a dual-target vehicle for PQAA | chore | Step 7: `docs/verified-solidity-assessment.md` | docs | 3 | — | AC7 |
| 4 | Write the cross-chain baseline into the scheme evaluation | chore | Steps 8–9: evaluation section, Falcon row, [SIM] tag | docs | 2 | 1, 2, 3 | AC8, AC9 |

## Notes

- **New toolchains.** go-algorand (`algod`, `goal`) for the localnet and Go for the Falcon helper.
  The helper is its own Go module under `algorand/falcon-vectors/`, so it adds nothing to the Rust
  or Solidity builds. `measure.py` uses the standard library only.
- **CI.** Leave the Algorand harness out of CI at first, as verified-solidity does with its own
  Algorand suite. Committed CSVs and the README's commands are the reproducibility record. Adding a
  CI job is a later decision.
- **What this plan does not decide.** It does not propose moving PQAA to Algorand, adding Falcon as
  an algorithm slot, or changing the LMS choice. Those are owner decisions that the evaluation
  section will inform.
- **Precompile argument.** If the results hold, the evaluation can state the cost of verifying in
  contract code compared with a native primitive, measured the same way on both chains. That is
  useful in the EIP-8051/8052 discussions, but posting it anywhere public is a separate decision.
- **Sources.** go-algorand `master` (`data/transactions/logic/opcodes.go`,
  `data/transactions/logic/TEAL_opcodes_v12.md`, `config/consensus.go`), fetched 2026-12-11;
  Algorand Foundation technical brief on Falcon transactions; Algorand post-quantum roadmap; DeFi
  Llama quantum-readiness page for Algorand; blockchain.news on Puya Solidity support;
  `KBryan/verified-solidity` at `main`; `reach-sh/reach-lang` repository metadata.
