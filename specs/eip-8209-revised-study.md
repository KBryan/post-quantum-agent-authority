# Feature: EIP-8209 revised specification study

## Feature Description
A second study of concealing a `PqaaLeanAccount` key rotation in EIP-8209 commit-reveal frames, against the text merged on
2026-12-22 (`643ad71e`, EIPs#13000) and today's EIP-8141. It adds a reference model on current upstream EELS, a conformance matrix
(CR-01 to CR-16), an independent commitment encoder, native-client runs of the parts that need no EIP-8209, and a draft reply.

## User Story
As a maintainer of PQAA and author of EIPs#13000
I want reproducible evidence of what the merged text does and does not settle
So that the next upstream contribution rests on tests, including tests of our own wording

## Problem Statement
The study of 2026-12-20 ran on five patches over an older EELS, with leanSPHINCS keys of 36 bytes. EIP-8141 has since moved to 40-byte
keys and messages (`27c690a`), and EELS merged that natively. The merged EIP-8209 text is our own proposal, so agreement between it
and our prototype is not independent confirmation. Its open points were never tested as such.

## Solution Statement
Port the prototype to EELS `forks/bogota` @ `468aed2e` as one patch holding only the merged rule. Run the account built for 40-byte
keys (`PqaaLeanAccountWide`) with real test signatures. Try to break the merged text, first at the fields the commitment leaves out
(`sender`, `nonce`, `fees`). Run the EIP-8141 equivalents on independent clients, and keep those results in separate files.

## Relevant Files
- `docs/hidden-rotation-study.md`, `frame/commit_reveal.py`, `frame/results/hidden-rotation/`,
  `frame/eels-patches/eels-4209-eip8209.patch`: the historical study. Read only.
- `frame/lean_account.py`, `frame/lean_account_run.py`, `frame/lean_wide.py`, `frame/sponsor_sender.py`: account, signers, builders.
- `frame/leansphincs_27c690a.py`, `frame/txid.py`, `frame/rules.py`: signer, encoding and hashes.
- `research/erc8547/`, `docs/research/pq-authority-continuity/`: conventions, and the ERC-8001/8107 background.

### New Files
- `research/eip-8209-revised/`: the documents the brief lists, `model/` (patch, harness), `vectors/`, `results/`, `drafts/`.
- `specs/eip-8209-revised-study.md`: this file.

## Contract
**Risk**: R3 — the subject is authorisation and cryptography. A wrong claim could put a flaw into an EIP. No production path is touched.
**Invariants**:
- A model result is never labelled a client result; the two live in separate files.
- No file of the 2026-12-20 study changes, and its result file still reproduces byte for byte.
- A retired key never authorises a transfer after a successful reveal, in the same block or later.
- A refused reveal never uses up a commitment.
- Escrow is conserved: payer loss = commit cost + reveal gas x base fee, or the whole escrow if nothing is revealed.
**Refusals**: a missing or swapped proof frame, a changed claim, a changed proof length, a reveal without a live commitment, a second use,
a reveal after an ordinary transaction, declared gas over the reservation: each invalid at protocol level. An expired or wrongly signed rotation
reverts in the account and leaves its storage unchanged.
**Failure behaviour**: each scenario runs on its own in-memory chain. A failed expectation is recorded and makes the run exit non-zero.
**Simpler alternative rejected**: rerunning `frame/commit_reveal.py`. It reproduces the old revision only, tests none of the open points,
and uses leanSPHINCS parameters that EIP-8141 has replaced.

## Implementation Plan
### Phase 1: Foundation
Pin upstream texts and commits; reproduce the historical run; port the patch.
### Phase 2: Core Implementation
Harness, conformance matrix, envelope tests, vectors, independent encoder, gas breakdown.
### Phase 3: Integration
Native-client runs of the EIP-8141 equivalents; documents; machine-readable results; draft reply.

## Step by Step Tasks
### 1. Pin the specification history
- Commits, PRs, reviews, forum posts, published page against HEAD, open PRs.
### 2. Port the prototype to EELS 468aed2e
- Only the merged rule. Allow what the text allows: the atomic-batch flag on `REVEAL` frames.
- Run EELS's own EIP-8141 tests with and without the patch.
### 3. Write the harness and the matrix
- CR-01 to CR-16, each with reference, preconditions, expected, observed, layer of refusal, gas and command.
### 4. Test the fields the commitment leaves out
- Same reveal under another `sender`, with generous and with tight limits; a signature-hash claim as a binding.
### 5. Write vectors and an independent encoder
- A second implementation that shares no code with the harness or EELS.
### 6. Run the EIP-8141 equivalents on clients
- Pin images by digest. Same signed bytes on every client. Record how each refuses modes 5 and 6.
### 7. Analyse gas, visibility and agent coordination
### 8. Write the documents, results file and draft reply
### 9. Run the validation commands

## Testing Strategy
### Unit Tests
Commitment vectors: harness, EELS and the independent encoder agree on every one.
### Integration Tests
The matrix on patched EELS; the equivalents on clients.
### Negative Cases
One scenario per refusal above. Controls: weakened rules (proof left out of the commitment, commitment not consumed, ordering not checked)
must make the matching scenario fail.
### Edge Cases
Zero-ETH account; expiry falling in a missed slot; duplicate hashes; two frames in a batch; a base fee under 8 wei.

## Acceptance Criteria
1. The history names commit, PR, author and review for each change. Not met if attribution rests on timing.
2. The historical run gives a file identical to the committed one.
3. Every CR row has an observed result and a command, or is marked blocked or unspecified with the reason.
4. Three commitment encoders agree on all vectors.
5. Each control makes at least one scenario fail.
6. Gas figures are labelled measured, calculated or estimated.
7. Native results are in their own file with image digests.
8. `git diff origin/main` touches only new files under `research/eip-8209-revised/` and `specs/`.
9. The draft reply is not posted.

## Validation Commands
- `<eels>/.venv/bin/python research/eip-8209-revised/model/run.py --results DIR`, then compare DIR with `results/`
- `node research/eip-8209-revised/vectors/check.mjs`
- `<eels-4209>/.venv/bin/python frame/commit_reveal.py --results DIR`, then compare with `frame/results/hidden-rotation/`
- `cd contracts && forge test --no-match-contract GasBench` and `cd rust && cargo test --release` (unchanged code; CI runs both)

## Work Breakdown
**Complexity**: M — nine steps, about 15 new files, two subsystems (EELS model, client runs), no migration.
**Recommended tickets**: 4
**Project**: EIP-8209 revised study

| # | Title | Type | Scope | Domain | Priority | Depends On | AC |
|---|---|---|---|---|---|---|---|
| 1 | Pin the EIP-8209 history and port the model to current EELS | chore | Steps 1-2: history and patch | python | 2 | — | 1, 2 |
| 2 | Add the EIP-8209 conformance matrix and commitment vectors | feature | Steps 3-5: harness, results, encoder | python | 2 | 1 | 3, 4, 5 |
| 3 | Run the EIP-8141 equivalents on Hegotá clients | feature | Step 6: native results | devops | 3 | 1 | 7 |
| 4 | Write up the revised EIP-8209 study and the draft reply | chore | Steps 7-9: documents | docs | 2 | 2, 3 | 6, 8, 9 |

## Notes
- No new dependency in the repository. The model needs an execution-specs checkout with its own virtualenv.
- Nothing is posted, pushed or opened upstream without the owner's approval.
- The client fixtures come from EELS `devnets/hegota/1` @ `8f251b18`, not `forks/bogota`: the clients' images follow that branch, and refused blocks from the other.
