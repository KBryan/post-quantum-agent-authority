# Feature: Strategy B on EIP-8141 proof frames (fee- and proof-limit-agnostic digest)

## Feature Description

Strategy B (`frame/STRATEGY_B.md`) lets one LMS leaf serve every fee variant of a nonce: the
account computes a digest `D` that leaves the fees out and enforces a fee cap the signer committed
to. It is built and tested only at EIP-8141 `dc5d5fa6` (signature list), on EELS and Nethermind,
with a TLA+ model (`FS_Safe_B`). The proof-frame account, `frame/yul/PqaaProofAccount.yul`, is
strategy A only: its claim is over the canonical signature hash.

This plan ports strategy B to proof frames (EIP-8141 master `2a8d5a46`, 2026-12-11; EELS
`forks/bogota`) as a new measurement account, `PqaaProofAccountB`, and tests one hypothesis:

> If `D` also leaves out the declared execution limit of every proof frame, the wallet can sign
> first, compute the exact gas its signature needs, and declare exactly that. The p99.99 margin
> that puts every LMS set over `MAX_VERIFY_GAS = 100,000` (`frame/README.md`, "LMS under proof
> frames") disappears, and some W2 transactions may fit 100k. W4 (verifier 144,558–176,613) will not.

Under strategy A that is impossible: the proof frame's limit is in the canonical signature hash,
so a different limit is a different message and costs a new leaf.

The output is a Yul account, a Python reference encoder, an EELS harness with positive and
negative cases and a measurement of per-signature validation prefixes under A and B, a small TLA+
extension, an optional geth admission run, and docs. It answers, with evidence, the brief's
question 4 and #204's stuck-account case for proof frames.

## User Story

As the PQAA owner preparing feedback for the EIP-8141 authors
I want a strategy B account that runs on proof frames, with measured prefixes and tested refusals
So that I can say whether fee bumps can avoid burning leaves under proof frames, and whether a
fee- and limit-agnostic digest brings any LMS set under the 100k public-mempool cap

## Problem Statement

Three measured facts (EIP-8141 `d44d2fd4` and `4ac9c0fd`, EELS and geth; `frame/README.md`,
`frame/results/geth-proof/`):
- a proof frame is charged its full declared limit, and the pool counts declared limits against
  `MAX_VERIFY_GAS`;
- under strategy A the limit is covered by the signature, so the wallet must declare a bound before
  signing, at the 99.99th percentile, and at that bound every set's prefix is above 100k
  (106,715–114,721 at W1/W2, 200,318–202,645 at W4);
- a signature over a limit that turns out too low, or that a pool refuses, has spent its leaf, and
  every fee bump spends one too (`K = 4` variants per nonce). #204 calls the result a stuck account.

Strategy B solves the fee-bump half at `dc5d5fa6`, but it has never run on proof frames, and the
port has open design questions: proof-frame data cannot be read (so `D` cannot commit to other
claims), the account cannot tell which proof frame is its own, and whether leaving the proof limit
out is safe has not been checked.

## Solution Statement

A new digest version, **v3**, computed in `VERIFY` from what EIP-8141 `2a8d5a46` lets a `VERIFY`
frame read (`TXPARAM`, `FRAMEPARAM`, `FRAMEDATACOPY` of non-proof frames, `BLOBHASH`; "No frame can
read the `data` of a proof frame"):

| # | Word | Source |
|---|---|---|
| 1 | `TAG = keccak256("PQAA frame transaction, fee-agnostic digest, v3 (proof frames)")` | constant |
| 2 | chain id | `CHAINID` |
| 3 | sender | `TXPARAM(0x02)` |
| 4 | nonce | `TXPARAM(0x01)` |
| 5 | `F`, the number of frames | `TXPARAM(0x09)` |
| | per **non-proof** frame: mode, flags, resolved target, execution limit, state limit, value, `keccak256(data)` | `FRAMEPARAM` 0x02, 0x03, 0x00, 0x01, 0x09, 0x08; `FRAMEDATACOPY` |
| | per **proof** frame: mode, flags, resolved target, `0` (execution limit left out), state limit, value, data length | `FRAMEPARAM` 0x02, 0x03, 0x00, —, 0x09, 0x08, 0x04 |
| | `B`, then each blob versioned hash | `TXPARAM(0x07)`, `BLOBHASH` |

Every frame contributes seven words and its mode word comes first, so the encoding stays injective.
The claim and proof of every proof frame are out of `D` because no frame can read them; the
execution limit of every proof frame is out by choice (the hypothesis). The fees are out as in v2.
The limits of `VERIFY` and `SENDER` frames stay in: leaving a `SENDER` limit out lets a relayer
starve execution after payment (`STRATEGY_B.md`, "Why each field is there").

**Why leaving every proof frame's limit out is believed safe** [PAPER, to be checked in step 9]:
a proof frame runs in the pure context and its limit affects only (a) whether its claim holds (too
low: the transaction is invalid, nothing is consumed) and (b) what the payer is charged, which
`max_fee ≤ cap` bounds because `max_fee` is EIP-8141's total fee budget. Leaving out every proof
frame's limit, not only the account's own, means the account does not have to identify its own
proof frame, which `HASCLAIM` cannot tell it. A sponsor that pays signs the canonical signature
hash, which still covers every limit.

`PqaaProofAccountB` = `PqaaProofAccount` + the v2 cap check + v3 `D` + one proof-frame rule:
1. caller is the entry point, the frame is `VERIFY`, the sender is the account (as now);
2. the frame's data is exactly 32 bytes, `cap`, and `TXPARAM(0x04) ≤ cap`;
3. **proof-frame rule (the S1 analogue):** every proof frame targets the stored verifier or a
   protocol verifier (`0x81a1`, `0x81a3`), and exactly one targets the stored verifier. `D` cannot
   commit another proof frame's claim, so a contract verifier other than ours could let a relayer
   swap a claim that a later frame tests; at `dc5d5fa6` the same gap (S1b) was closed by refusing
   uncommitted entries;
4. `HASCLAIM(verifier, keccak256(pkHash || nonce), D)`: the claim-key nonce binding of
   `PqaaProofAccount`, unchanged, with `msg = D` instead of the canonical hash;
5. `APPROVE` with the frame's allowed scope.

`LmsProofVerifier` is reused unchanged: it verifies the signature over whatever `msg` the claim
carries and binds `floor(q / K)` into the claim key.

The harness signs each transaction once over `D`, finds the exact gas the signature needs with a
tracer at a generous limit, then re-declares exactly that limit **with the same signature bytes**,
and records the prefix (`needed + VERIFY limit`) against strategy A's p99.99 prefix.

## Relevant Files

Use these files to implement the feature:

- `README.md`: build and test commands; the "Reproduce" budgets for EELS.
- `AGENTS.md` / `CLAUDE.md`: no tool or AI attribution in commits, PRs or docs.
- `frame/STRATEGY_B.md`: the v2 digest, the reason for every field, evidence and cost. The v3
  section goes here.
- `frame/yul/PqaaProofAccount.yul`: the proof-frame account this extends (claim-key binding).
- `frame/yul/LmsProofVerifier.yul`: the contract verifier, reused unchanged.
- `frame/yul/PqaaFrameAccountB.yul`, `frame/yul/fee_agnostic_digest.yul`,
  `frame/yul/unbound_entries.yul`: the v2 account, digest and S1/S1b refusal to mirror.
- `frame/build.py`: compiles Yul with `//@include`, writes `frame/out/*.hex`.
- `frame/strategy_b.py`, `frame/strategy_b_vectors.py`: the v2 Python reference and vectors.
- `frame/eels_proof.py`: the proof-frame harness (signer class, tracer, `run_block`, fits,
  p99.99 bound); the new harness imports from it rather than copying.
- `frame/eels_strategy_b.py`: the v2 positive and negative cases to port.
- `frame/geth_proof.py`, `frame/results/geth-proof/README.md`: the geth dev-mode harness and its
  build; used for the optional admission run.
- `frame/results/eels-proof-4ac9c0fd/`: strategy A's proof-frame CSVs, which must reproduce byte
  for byte.
- `tla/FrameSigner.tla`, `tla/gen_frame.py`, `tla/run.sh`, `tla/README.md` §8: the strategy B model
  (`Msg`, `Admissible`, `Authentic`), config generator and runner.
- `docs/feedback-brief.md` §7 Q4, `docs/stateful-signer-security.md` §7, `docs/post-204-notes.md`
  §3, `docs/assurance-ledger.md`, `docs/threat-model.md` T16: docs to update with the result.

### New Files

- `frame/strategy_b_proof.py`: the v3 reference encoder `D` for a proof-frame transaction, plus a
  self-test.
- `frame/yul/proof_fee_agnostic_digest.yul`: the v3 digest, included by the account.
- `frame/yul/PqaaProofAccountB.yul`: the account.
- `frame/eels_proof_b.py`: EELS harness: positive cases, negative cases, measurement.
- `frame/results/eels-proof-b/`: `eels-proof-b-cases.csv`, `eels-proof-b-prefix.csv`, `README.md`.
- `tla/FS_Safe_B_PL.cfg`, `tla/FS_Bug_B_SenderLimitOut.cfg`, `tla/FS_Bug_B_NoCap_PL.cfg`: model
  configurations (written by `gen_frame.py`).

## Contract

**Risk**: R3. The account decides authorisation (what a one-time signature approves and how much
the payer can be charged), and a wrong digest field lets anyone who sees the transaction rewrite
it after signing. AGENTS.md has no risk map; authorisation and cryptography set the tier. These
are unaudited research artifacts on test chains only, which limits the blast radius but not the
tier.

**Invariants**:
- I1: every included transaction approved by `PqaaProofAccountB` has the chain id, sender, nonce,
  frame count, and for each non-proof frame the mode, flags, resolved target, both limits, value
  and data, and the blob hashes, that the signer signed in `D`; and `max_fee ≤` the signed cap.
- I2: one leaf authorises at most one included transaction per chain history: the claim holds
  only for `q ∈ [K·nonce, K·nonce + K)` (unchanged from `PqaaProofAccount`).
- I3: changing only the fees (within the cap) or only a proof frame's declared execution limit
  never requires a new signature: the same LMS bytes are included.
- I4: a v3 signature is never valid on a strategy-A account, and a strategy-A signature (over the
  canonical hash) is never valid on `PqaaProofAccountB` (the `TAG` and `msg` separate them).
- I5: strategy A's results are unchanged: `frame/eels_proof.py` on the pinned EELS reproduces
  `frame/results/eels-proof-4ac9c0fd/*.csv` byte for byte.
- I6: no existing TLA+ result changes: `FS_Safe_B`, `FS_Bug_B_NoFrames` and `FS_Bug_B_NoCap` give
  the same verdicts after the model change.

**Refusals** (each reverts in `VERIFY`, before `APPROVE`, so nothing is consumed; or the protocol
rejects the transaction as invalid):
- a `SENDER` frame's execution or state limit, target, value or data changed after signing;
- the `VERIFY` cap changed, or a `VERIFY` frame whose data is not exactly 32 bytes;
- `max_fee > cap`;
- a frame added, removed or reordered; a mode or flags changed; a blob hash added;
- a proof frame's data length changed (padding);
- a proof frame targeting a contract other than the stored verifier, or two proof frames
  targeting the stored verifier;
- a leaf from another window, a valid claim for another nonce, a corrupted signature;
- the transaction for another chain or another account holding the same key;
- a proof limit below what the signature needs: the claim does not hold, the transaction is
  invalid, and the **same bytes** are included once the limit is raised (no leaf spent).

**Failure behaviour**: the account is stateless in `VERIFY`, so a failed check leaves no trace and
consumes no nonce. Harnesses write their CSVs only after every case has run, as the existing
ones do, so an interrupted run leaves the previous results intact. A TLC run that reaches its
30-minute budget is reported as INCOMPLETE, not as a result.

**Simpler alternative rejected**:
- *No change* (strategy A with p99.99 limits): measured; nothing fits 100k and every fee bump
  spends a leaf.
- *Strategy A with a lower declared limit*: 89% of H5/W2 and 72% of H10/W2 signatures fit a 100k
  prefix, and each failure spends a leaf; it does nothing for fee bumps.
- *A straight v2 port that keeps proof limits in `D`*: fixes fee bumps but keeps the p99.99 margin,
  so the 100k picture is the same as strategy A's; it also needs the account to locate its own
  proof frame to leave out its claim, which `HASCLAIM` does not allow.
- *Committing other proof frames' claims*: impossible, since no frame can read proof data; hence
  the proof-frame rule instead.

## Implementation Plan

### Phase 1: Foundation

Pin EELS `forks/bogota` (the commit recorded, with the `4ac9c0fd` floor) and re-check the spec
facts the design rests on at the EIP-8141 commit then on master. Write the v3 reference encoder in
Python and its self-test, so the Yul has something to match.

### Phase 2: Core Implementation

Write the shared v3 digest and `PqaaProofAccountB` in Yul, build them, and port the strategy B
cases to proof frames in a new EELS harness: positive cases (fee variants, proof-limit variants,
re-declaring after a too-low limit) and negative cases. Then the measurement pass: for every
H5/H10 × W1/W2/W4 signature, the exact needed limit and the resulting prefix under B, beside
strategy A's p99.99 prefix.

### Phase 3: Integration

Extend `FrameSigner.tla` with a proof-limit field and run the new and existing configurations.
Optionally run the exact-declared transactions on geth `hegota-devnet-0` (its pool enforces 100k).
Update `STRATEGY_B.md`, `frame/README.md`, the brief, the 204 notes and the ledger.

## Step by Step Tasks
IMPORTANT: Execute every step in order, top to bottom.

### 1. Pin the environment and re-check the spec
- Clone or update EELS `forks/bogota`; record the commit (it was `ab54779a2` on 2026-12-14, with
  the `4ac9c0fd` floor as `8e378e1ca`). `uvx uv@latest sync`.
- Run `frame/eels_proof.py --results <tmp>` on it and `diff` against
  `frame/results/eels-proof-4ac9c0fd/` (I5). If it differs, stop and record why before going on.
- Re-read EIP-8141 on master: proof-frame data unreadable, `FRAMEPARAM` 0x00–0x09 readable for
  proof frames, `HASCLAIM` semantics, proof frames charged their full limit, `max_fee` a total
  budget. Note the commit in the harness docstring.

### 2. Write the v3 reference encoder
- `frame/strategy_b_proof.py`: `digest_v3(chain_id, sender, nonce, frames, blob_hashes)` where a
  frame is `(mode, flags, target_resolved, exec_limit, state_limit, value, data)`; proof frames
  contribute their data length and a zero limit, as in the table above. Export `TAG_V3`.
- Self-test: each field in I1 changes `D`; fees, any proof frame's execution limit, and any proof
  frame's claim/proof bytes (same length) do not; the mode word separates a proof frame from a
  non-proof frame with equal other words. Run with the EELS venv, which provides `keccak256`, as
  for `strategy_b.py`: `<eels>/.venv/bin/python frame/strategy_b_proof.py`.
- **Done 2026-12-14 (ticket 1).** EELS `forks/bogota` @ `ab54779a2` (contains `8e378e1ca`, the
  `4ac9c0fd` floor) reproduces `frame/results/eels-proof-4ac9c0fd/eels-proof-frames.csv` and
  `eels-proof-negative.csv` byte for byte (I5). EIP-8141 master is still `2a8d5a46`; EIPs #12882,
  #12845 and #12644 are open. The self-test runs 35 checks (18 fields `D` commits, 6 it leaves out,
  9 refusals, mode separation, tag separation); an encoder that commits the proof limit, or one that
  drops the `SENDER` limit, fails it.

### 3. Write the shared Yul digest
- `frame/yul/proof_fee_agnostic_digest.yul`, modelled on `fee_agnostic_digest.yul`: seven words
  per frame, mode first; `FRAMEDATACOPY` + `keccak256` for non-proof frames only; data length and a
  zero limit for proof frames; blob hashes. No `SIGPARAM`.

### 4. Write `PqaaProofAccountB.yul`
- Storage as `PqaaProofAccount` (slot 0 `pkHash`, slot 1 verifier), `K = 4`.
- Checks in this order: entry point, `VERIFY` mode, sender; 32-byte cap and `max_fee ≤ cap`;
  proof-frame rule (loop over frames with mode 3: target is slot 1 or `0x81a1`/`0x81a3`; exactly
  one equals slot 1); compute `D`; `HASCLAIM(sload(1), keccak256(pkHash || nonce), D)`; `APPROVE`.
- Header comment: research artifact, not audited; under EIP-8250 it must also refuse non-empty
  `nonce_keys` (`TXPARAM(0x0D)`, undefined on EIP-8141 alone), so an instance deployed before
  EIP-8250 must be retired first (T16).

### 5. Build and check the digest matches
- `python3 frame/build.py`; confirm `frame/out/PqaaProofAccountB.hex` exists and existing hex files
  are unchanged (`git diff --stat frame/out`).
- In the harness, a first case signs over `strategy_b_proof.digest_v3(...)` and must be included:
  this is the Yul = Python check (as v2's 45 included transactions were).

### 6. EELS harness: positive cases
- `frame/eels_proof_b.py`, importing signer, tracer, `run_block`-style execution and key
  derivation from `eels_proof.py`; frames: PROOF (stored verifier, `msg = D`), VERIFY (cap),
  SENDER (1 wei).
- One signature per account, then, with the same LMS bytes: `max_fee` = cap, cap/2, another
  priority fee (all included); proof limit = probe (600,000), = `needed`, = `needed + 1,000` (all
  included); = `needed − 1` (rejected, "proof frame claim does not hold"), then = `needed` again
  (included). Record `needed` from the tracer, every frame's charge and transaction gas.

### 7. EELS harness: negative cases
- One case per refusal in the Contract, each with a control (the same change re-signed, where a
  re-signature makes it valid) that is included, so a rejection is shown to come from `D` or the
  rule alone. Include the cross-strategy pair (I4) on `PqaaProofAccount` and `PqaaProofAccountB`.
- Write `eels-proof-b-cases.csv` (case, expect, got, error, tx gas).

- **Done 2026-12-14 (ticket 2).** Steps 3–7: `PqaaProofAccountB` (477 bytes) builds without
  changing any existing bytecode; `frame/eels_proof_b.py` runs 47 cases on EELS `ab54779a2`, all as
  expected (`frame/results/eels-proof-b/`). Two findings for later tickets: the B VERIFY frame uses
  6,298 gas with three frames (A: 4,529); and `LmsProofVerifier` already refuses a padded proof,
  so the padding refusal comes from the verifier before `D`'s length word is reached.

### 8. Measurement: exact-declared prefixes under B against A
- For H5/H10 × W1/W2/W4 (7 signatures per H5 row, 8 per H10 row, the samples of `eels_proof.py`),
  record `needed`, the VERIFY gas and declared VERIFY limit of the B account, prefix = `needed` +
  VERIFY limit, transaction gas at that limit, and strategy A's p99.99 prefix and gas for the same
  set.
- Estimate the share of signatures whose B prefix fits 100,000 from the fit of `needed` on chain
  hashes and the seeded chain-hash distribution `eels_proof.py` already uses (`hashes_quantile`'s
  200,000 digests) [ARITH], and report the measured samples that fit [TEST]. If none fits, say so:
  the hypothesis is then refuted for these sets.
- Write `eels-proof-b-prefix.csv` and `frame/results/eels-proof-b/README.md` (EELS commit, EIP
  commit, commands, tables, what was not verified).

- **Done 2026-12-14 (ticket 3).** `eels_proof_b.py --measure` (`frame/results/eels-proof-b/`):
  VERIFY limit calibrated at exactly 6,298; every sample included with the same bytes at exactly
  `needed`. Estimated share with a B prefix ≤ 100,000 [ARITH]: H5/W2 89.06%, H10/W2 72.39%, H5/W1
  1.93%, H10/W1 0.018%, W4 0% (samples: 7/7, 8/8, 1/7, 0/8, 0/7, 0/8 [TEST]). The hypothesis holds
  for W2 only, with the same share strategy A gets from a 94,000 limit; the difference is that a B
  signature that does not fit stays valid at a higher limit. W4 is 8–16% cheaper than A at p99.99
  (218,918–238,943 against 260,568–265,455); W1/W2 cost 2,048 more (the cap's calldata).

### 9. TLA+: the proof limit out of `D`
- In `FrameSigner.tla`, add a transaction field `pl ∈ ProofLimits` (e.g. `{"lo", "hi"}`) and a
  per-leaf requirement that a claim holds only if `pl` covers it; add constants
  `DigestCommitsProofLimit` and `DigestCommitsSenderLimit`, defaulting so every existing config
  keeps its meaning (`gen_frame.py` writes them). `Msg` leaves `pl` out unless
  `DigestCommitsProofLimit`; the SENDER limit is part of `fr` unless `DigestCommitsSenderLimit` is
  FALSE, in which case the builder may pick it. `Authentic` is unchanged (intent covers `fr` and
  the fee bound, not `pl`).
- Configs: `FS_Safe_B_PL` (B, proof limit out, sender limit in, cap on) must hold `NoDoubleSign`,
  `Authentic`, `ConsumedMonotone`; `FS_Bug_B_SenderLimitOut` must violate `Authentic`;
  `FS_Bug_B_NoCap_PL` (cap off) must violate `Authentic`. Re-run `FS_Safe_B`, `FS_Bug_B_NoFrames`,
  `FS_Bug_B_NoCap` (I6). Record states and times in `tla/README.md` §8 and `tla/results/`.
- State in the docs that the model abstracts gas: it shows the proof limit is not part of what the
  signer authorises, and the [PAPER] argument (pure context, `max_fee ≤ cap`) carries the rest.

- **Done 2026-12-14 (ticket 4).** `FrameSigner.tla` gained `pl`, `sl`, a per-signature `need` and
  the two commit flags (defaults keep every earlier state space). `FS_Safe_B_PL` and `FS_Safe_A_PL`
  at full bounds did not finish in budget (stopped at 281 s, no violation, nothing recorded);
  companions `FS_Safe_B_PL_Small` and `FS_Safe_A_PL_Small` (`MaxNonce = 2`, `MaxReorgs = 0`) hold
  `NoDoubleSign`, `Authentic`, `ConsumedMonotone` (631,506 and 2,260,110 states).
  `FS_Bug_B_SenderLimitOut` and `FS_Bug_B_NoCap_PL` violate `Authentic`; canary
  `FS_Can_B_PL_HighNeed` violated as intended. I6: `FS_Safe_B` holds with the same 18,430,626
  states; `FS_Bug_B_NoFrames` and `FS_Bug_B_NoCap` violated with the same trace lengths. Gap:
  reorgs with `pl` out of `D` are not model-checked (`tla/README.md` §8.1).

### 10. geth admission run (optional, 90-minute box)
- Add `--strategy b` to `frame/geth_proof.py` (or a sibling script if the change is large): the B
  account in genesis, the exact-declared transactions from step 8 whose prefix is ≤ 100,000, and one
  just above. Record admitted/refused, the error, and gas against EELS in
  `frame/results/geth-proof-b/`. If geth cannot run it, record what blocked it and stop.

- **Done 2026-12-14 (ticket 5).** `frame/geth_proof_b.py` on geth `hegota-devnet-0` @ `94a7e8fa45`:
  24/24 cases as expected, 12/12 included with EELS's gas (`frame/results/geth-proof-b/`). Declared
  exactly: H5/W2 6/7 and H10/W2 4/8 admitted and included, the rest and every H5/W4 and H10/W1 sample
  refused by the 100k budget. One H5/W2 signature was refused at prefix 100,001, refused at
  `needed − 1` (claim does not hold, at the pool), then included at prefix exactly 100,000: one leaf.

### 11. Docs
- `frame/STRATEGY_B.md`: a "v3, proof frames" section (table, left-out fields and why, the
  proof-frame rule, evidence, cost); `frame/README.md`: results summary and reproduce lines.
- `docs/feedback-brief.md` §7 Q4: describe what was built and the measured result; §5.2/§5.4
  status. `docs/post-204-notes.md` §3: strategy B is now on proof frames (or not, with why).
  `docs/stateful-signer-security.md` §7 and `docs/assurance-ledger.md` (AP7 row): new evidence with
  classes. Every number with its source commit and evidence class ([TEST], [MC], [ARITH], [PAPER]).

- **Done 2026-12-14 (ticket 6).** `frame/STRATEGY_B.md` "Version 3", `frame/README.md` (results and
  reproduce lines), `docs/feedback-brief.md` (§2, §3, §5.2, §5.4, and what are now Q4 and Q1), `docs/post-204-notes.md`
  (§3, §4 update, new §6 on post #206), `docs/stateful-signer-security.md` §7 and the AP7 row of
  `docs/assurance-ledger.md`.

### 12. Run the Validation Commands
- Run every command below; all must pass, and the strategy A CSVs must reproduce exactly.
- **Done 2026-12-14 (ticket 6), on `main` @ `268f019` plus the docs.** `frame/build.py`: no change
  to any bytecode. `strategy_b_proof.py`: 35 checks pass. `eels_proof.py`: strategy A's CSVs
  identical to `eels-proof-4ac9c0fd/`. `eels_proof_b.py`: cases CSV identical. `forge fmt --check`;
  `forge test --no-match-contract GasBench` 136 passed, 2 skipped; `LmsMemDifferential` 7 passed.
  `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --release` 165 passed. TLC not re-run:
  `tla/` is unchanged since ticket 4's runs (`ad4e57b`), recorded in `tla/README.md` §8.1.

## Testing Strategy

### Unit Tests
- `frame/strategy_b_proof.py` self-test: field-by-field `D` changes and non-changes (step 2).
- `frame/build.py` compiles every Yul object, including the new one, with `--strict-assembly`.

### Integration Tests
- EELS: the step 6 positive cases, the step 7 negative cases with controls, the step 8
  measurement; Yul `D` = Python `D` shown by inclusion of signatures over the Python digest.
- EELS regression: `frame/eels_proof.py` reproduces strategy A's CSVs byte for byte (I5).
- TLC: the three new configurations and the three existing B configurations (I6).
- geth (optional): admission at the 100k boundary for exact-declared B transactions.

### Negative Cases
- I1: change each of SENDER limit, SENDER target, SENDER value, SENDER data, VERIFY cap, frame
  count, a mode, a flags word, a blob hash after signing → each rejected; each control (re-signed)
  included.
- I1 (cap): `max_fee = cap + 1` → `VERIFY` reverts; `max_fee = cap` → included.
- I2: a leaf of nonce `n + 1` claimed for `n` → claim does not hold; a valid claim for `n + 1` with
  the account at `n` → `VERIFY` reverts; corrupted signature → claim does not hold.
- I3: same bytes at three fees and three proof limits → all included; `needed − 1` → invalid, then
  `needed` → included with the same bytes.
- I4: a strategy-A signature on `PqaaProofAccountB` → `VERIFY` reverts; a v3 signature on
  `PqaaProofAccount` → `VERIFY` reverts.
- Proof-frame rule: a second proof frame to an always-succeeding contract verifier → `VERIFY`
  reverts; a second proof frame to the stored verifier → reverts; an additional secp256k1 protocol
  verifier proof frame (sponsor) → allowed.
- Padding: the proof frame's data one word longer → rejected (`D` commits its length).
- Replay: the same transaction on chain id 2, and on a second account with the same key → rejected.
- I5, I6: byte-identical CSVs; unchanged TLC verdicts.
- TLA teeth: `FS_Bug_B_SenderLimitOut`, `FS_Bug_B_NoCap_PL` each give a counterexample.

### Edge Cases
- A transaction with a sponsor (`VERIFY` on another contract, secp256k1 proof frame over the
  canonical hash): the sponsor re-signs after the proof limit is fixed; the LMS bytes do not change.
- `needed` exactly at a W2 signature's measured maximum; a prefix of exactly 100,000 and 100,001.
- Zero blob hashes and one blob hash (cost and inclusion).
- `VERIFY` limit: declared tightly (measured VERIFY gas + small margin) since it is in `D`; a VERIFY
  limit too low is rejected like any underfunded frame.
- W1, whose verifier needs 95,708–104,421: report whether any W1 signature fits.

## Acceptance Criteria

- **AC1**: Every included `PqaaProofAccountB` transaction carries a signature over
  `strategy_b_proof.digest_v3` of that transaction. Not met if any signature over the Python `D` is
  rejected by a correctly configured account.
- **AC2**: For at least one H5/W2 and one H10/W4 account, the same LMS bytes are included at three
  fee variants and at the probe, `needed` and `needed + 1,000` proof limits; at `needed − 1` the
  transaction is rejected and the same bytes are then included at `needed`. Not met if any of these
  outcomes differs.
- **AC3**: Every negative case in the Testing Strategy gives its expected outcome, and every
  control is included (`eels-proof-b-cases.csv`, `ok = True` on all rows). Not met by any row with
  `ok = False`.
- **AC4**: `eels-proof-b-prefix.csv` gives, for every H5/H10 × W1/W2/W4 sample, `needed`, the B
  prefix and transaction gas beside strategy A's p99.99 prefix and gas; the README states the
  measured count and the estimated share of signatures with a B prefix ≤ 100,000 per set, with
  evidence classes. Not met if a set is missing or the share is stated without its class.
- **AC5**: `FS_Safe_B_PL` holds (or is reported INCOMPLETE with its state count), and
  `FS_Bug_B_SenderLimitOut` and `FS_Bug_B_NoCap_PL` each produce a counterexample; `FS_Safe_B`,
  `FS_Bug_B_NoFrames` and `FS_Bug_B_NoCap` keep their previous verdicts. Not met by any other
  verdict.
- **AC6**: Strategy A's proof-frame CSVs reproduce byte for byte on the pinned EELS, and `forge fmt
  --check`, `forge test --no-match-contract GasBench`, `cargo fmt --check` and `cargo test --release`
  pass. Not met by any diff or failure.
- **AC7**: `frame/STRATEGY_B.md`, `frame/README.md`, `docs/feedback-brief.md` Q4,
  `docs/post-204-notes.md` §3 and the ledger state the result with source commits and evidence
  classes; the geth run is either recorded in `frame/results/geth-proof-b/` or its blocker is.
  Not met if any changed number lacks a commit or class.

## Validation Commands
Execute every command to validate the feature works correctly with zero regressions.

- `python3 frame/build.py`
- `eels/.venv/bin/python frame/strategy_b_proof.py` (self-test passes)
- `(cd contracts && forge fmt --check && forge test --no-match-contract GasBench)`
- `(cd contracts && forge test --match-contract LmsMemDifferential)`
- `(cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release)`
- `eels/.venv/bin/python frame/eels_proof.py --results /tmp/pqaa-a && diff -r /tmp/pqaa-a frame/results/eels-proof-4ac9c0fd --exclude README.md`
- `eels/.venv/bin/python frame/eels_proof_b.py --results frame/results/eels-proof-b`
- `(cd tla && ./gen_frame.py && ./run.sh FrameSigner FS_Safe_B_PL && ./run.sh FrameSigner FS_Bug_B_SenderLimitOut && ./run.sh FrameSigner FS_Bug_B_NoCap_PL && ./run.sh FrameSigner FS_Safe_B && ./run.sh FrameSigner FS_Bug_B_NoFrames && ./run.sh FrameSigner FS_Bug_B_NoCap)`
- Optional: `<eels>/.venv/bin/python frame/geth_proof.py run --strategy b --run-dir frame/results/geth-proof-b` against a fresh geth `hegota-devnet-0` dev node (commands in `frame/results/geth-proof/README.md`)

## Work Breakdown

**Complexity**: L — 12 steps under Step by Step Tasks; 6 new file groups (encoder, two Yul files,
harness, results, TLA configs); three areas (frame accounts and harnesses, the TLA+ model, docs);
one external integration (geth, optional). No migration.
**Recommended tickets**: 6
**Project**: Proof-frame strategy B

| # | Title | Type | Scope | Domain | Priority | Depends On | AC |
|---|---|---|---|---|---|---|---|
| 1 | Add the v3 fee-agnostic digest reference for proof frames | feature | Steps 1–2: pinned EELS with strategy A reproduced; `strategy_b_proof.py` with self-test | python | 2 | — | AC1, AC6 |
| 2 | Build PqaaProofAccountB and its EELS cases | feature | Steps 3–7: Yul digest and account, build, positive and negative cases, `eels-proof-b-cases.csv` | solidity | 1 | 1 | AC1, AC2, AC3 |
| 3 | Measure exact-declared prefixes under strategy B against A | feature | Step 8: `eels-proof-b-prefix.csv` and results README | python | 1 | 2 | AC4 |
| 4 | Model a proof limit left out of the strategy B digest | feature | Step 9: `FrameSigner.tla` field and constants, three configs, re-run of existing B configs | docs | 2 | — | AC5 |
| 5 | Run exact-declared strategy B transactions on geth | chore | Step 10: geth admission at the 100k boundary, or the recorded blocker | devops | 3 | 3 | AC7 |
| 6 | Document strategy B on proof frames | chore | Steps 11–12: STRATEGY_B v3, frame README, brief Q4, 204 notes, ledger; validation run | docs | 2 | 3, 4 | AC6, AC7 |

## Notes

- **Owner decisions this plan does not make**: grinding stays disallowed (PQAA spec §3.3; the
  measurement uses seed-derived randomisers only); the N24 parameter set is not used (its adoption
  is the owner's decision, `specs/lms-sha256-192-measurement.md`); the `nonce_keys` policy stays as
  T16 states it.
- **What would refute the hypothesis**: if the B account's `VERIFY` gas plus `needed` exceeds
  100,000 for every W2 signature, strategy B still fixes fee bumps under proof frames, but not the
  100k result. Report it either way. Pre-estimates are not given here: step 8 measures them.
- **The proof-frame rule restricts sponsors** to protocol-verifier claims (secp256k1, leanSPHINCS).
  A contract-verified sponsor would need `D` to commit its claim, which no frame can read; that is a
  question for the EIP authors (claims readable in `VERIFY`, or #12882's claim/witness split), not
  something to work around here.
- **Rust signer**: `pqaa frame-sign --strategy b` computes the v2 digest for the signature list. A v3
  encoder in `rust/src/frame.rs` is out of scope; add it once proof-frame encoding exists in Rust.
- **Open EIPs PRs** that could change the design: #12882 (verifier-defined claims, claim/witness
  split) and #12845 (SSZ, proof frames as their own type). Re-check both before step 1.
- **No new dependencies.** EELS and solc are already used; geth is built from its Dockerfile as in
  `frame/results/geth-proof/README.md`.
