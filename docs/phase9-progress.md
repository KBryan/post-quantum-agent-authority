# Phase 9: proof replacement and transaction identity (progress record)

Research branch `research/phase9-proof-replacement`, from `main` @ `33d3bd4` (2026-12-18).
The owner's brief called this work "Phase 8". The repository already uses Phase 8 for the security
closure (`docs/phase8-*.md`, 230 references), so this phase is **Phase 9**.

The report is [`phase9-report.md`](phase9-report.md). This file records each stage as it ran:
pins, commands, what was executed, and what was not.

Evidence labels are those of the research mandate §13: [SPEC], [PAPER], [MC], [TEST], [INSP],
[ASSUMED], [ARITH] (arithmetic from measured or specified constants). No claim here is [PROOF].

## Stage 0: repository and upstream audit (2026-12-18)

### Repository

| Item | Value |
|---|---|
| Base | `main` = `origin/main` = `33d3bd4` (merge of PR #152, LMS direct-key study) |
| Working tree | Clean, apart from `specs/algorand-native-pq-baseline.md` (untracked, other work, not touched) |
| Open PRs on the repository | None |
| Overlapping branches | None. `research/*` branches are the Chaum privacy track (merged); `feat/strategy-b-*` and `docs/*` are merged |
| Hardware | Apple M5 Pro, 24 GiB, macOS 26.6 (Darwin 25.6.0) |

Prior work this phase builds on:

- `specs/lms-direct-key-claim.md` (PR #152): designs A and D on the `17e50434` claim format, on
  EELS PR #4209.
- `frame/STRATEGY_B.md` v3: strategy B on proof frames (EIP-8141 `2a8d5a46`).
- `tla/FrameSigner*.tla`, `KeyStore*.tla`: signer and account models.
- `docs/stateful-signer-security.md`, `docs/authority-properties.md` (AP1–AP8).

### Upstream state, checked 2026-12-18 between 14:00 and 15:30 UTC

**EIP-8141 master:** `d2bd6d427490825147734314238257fd69b8e35e`, committed 2026-12-18 14:23 UTC.
Its EIP-8141 history since the last pin the repository documents (`17e50434`):

| Commit | Date (UTC) | Change |
|---|---|---|
| `17e50434` | 12-17 05:11 | #12931: 40-byte signature hash; claims `k‖m‖key‖msg`; memory `HASCLAIM` |
| `c1574728` | 12-17 18:47 | #12946: `SELFDESTRUCT` banned in frame transactions |
| `c97a3d15` | 12-17 18:56 | #12954: the signature hash is SHAKE256 (`shake256(preimage, 40)`) |
| `e20631d9` | 12-17 19:51 | #12958: `TXPARAM` 0x08/0x10 removed; `HASCLAIM` resolves a zero 32- or 40-byte `msg` |
| `cd68a8f7` | 12-18 14:16 | #12966: `FRAME_TX_INTRINSIC_COST` 9,000 |
| `d2bd6d42` | 12-18 14:23 | #12617: calldata cost excluded from `MAX_VERIFY_GAS` |

**Proposals (open unless stated):**

| PR | Head | State | What it does | Profile here |
|---|---|---|---|---|
| EIPs #12845 | `63e36f07` (12-18 13:31) | open | SSZ frame transactions, tree hashes with SHAKE256/320; proofs as a list beside the payload; tx hash `keccak(0x06 ‖ txRoot)` | SSZ-45 |
| review 6409573710 | 2026-12-18 11:21 | — | Ben Adams: keep the RPC ID stable (#12974), `compute_full_hash` for gossip, typed root for inclusion proofs | SSZ-45B (analytical) |
| EIPs #12974 | `8fa14ad8` (12-17) | open | tx hash = 32-byte signature hash (RPC); full hash for gossip; witness hash removed | RLP-74 |
| EIPs #12937 | `db1371b0` | open | EIP-8526: SSZ Merkleization with SHAKE256/320, 40-byte chunks | used by SSZ-45 |
| EIPs #12977 | `994ca245` | open | EIP-6493: SHAKE256/320 signing | used by SSZ-45 |
| EIPs #12931 | merged `17e50434` | merged | see above | — |
| EIPs #12954 | merged `c97a3d15` | merged | see above | — |
| EIPs #12958 | merged `e20631d9` | merged | see above | — |
| EIPs #12932 | open | open | 40-byte leanSPHINCS messages | not used |
| EIPs #12930 | closed | closed | earlier variable-length claims | — |
| EELS PR #4209 | `23830a199` | open, **returned to draft 12-18 14:36** ("I need to remove variable lengths claims") | #12931 + #12954; still has `TXPARAM` 0x08/0x10 and a literal zero `msg` in `HASCLAIM` | executor |

Related EIPs at master `d2bd6d42`: EIP-8250 `e20631d9`, EIP-8526 `7dbd3287`, EIP-6493 `23492327`,
EIP-8209 `cae82202`, EIP-7807 `3db38a37`, EIP-8288 `7188434f`. RFC 8554 and NIST SP 800-208 are
the LMS references the repository already pins.

**Signals that the merged text may change soon** [INSP]:

- spencer-tb on EELS #4209 (12-18 14:36): variable-length claims are to be removed.
- #12845 is to be re-based onto #12937/#12977 (Etan, 12-17).
- Ben Adams asks #12845 and #12974 to agree on what a wallet tracks.

All of this phase therefore keeps merged rules and proposals in separate profiles. No result
here depends on an open PR being merged.

### Specification sources read

EIP-8141 at `d2bd6d42`: Proof Frames, Pure Context, Signature Hash, Transaction Hash, `HASCLAIM`,
Mempool (acceptance, replacement), Networking, Rationale (Canonical signature hash, Transaction
identity, Unsigned proof bytes, Aggregation), Security Considerations (Proof Malleability, Nonce
Introspection, Verifier Trust). The diffs, descriptions, reviews and comments of #12845, #12974,
#12937, #12977, #12931, #12954, #12958, and EELS #4209. Our question (issuecomment-7590996968) and
Etan's answer (issuecomment-7812119178).

## Stage 1: specification reconciliation

[`phase9-specification-matrix.md`](phase9-specification-matrix.md).

## Stage 2: baseline reproduction [TEST]

EELS PR #4209 @ `23830a1999da3dcdb1b4b64254d53e42c0aa3df4`, cloned fresh, `uvx uv@latest sync`.

```
python3 frame/build.py                    # every committed frame/out/*.hex reproduced byte for byte
<eels-4209>/.venv/bin/python frame/eels_claim_key.py --results <scratch>/baseline-4209   # 2 min 14 s
python3 -I frame/claim_key_summary.py <scratch>/baseline-4209
```

**Result: identical.** `claim-key-frames.csv` (sha256 `5db63af4…e728e`),
`claim-key-negative.csv` (`2b73f64e…8253`) and `summary.txt` match
`frame/results/eels-claim-key-4209/` byte for byte. Every historical number of the direct-key
study reproduces: −2,048 / +1,332 / −736, +512 / +67, 17/17.

## Stage 3: the claim accounts without a `TXPARAM` signature hash

**What changed upstream.** `PqaaClaimAccount.yul` built its claim's `msg` with `TXPARAM(0x08)`
and `TXPARAM(0x10)`. #12958 removed both and made `HASCLAIM` resolve a zero `msg` of 32 or 40 bytes
in the memory slice, as a proof frame's claim is resolved. On `d2bd6d42` the account halts.

**The port.** `frame/yul/PqaaClaimAccountZ.yul` is the same account with the `msg` written as `m`
zero bytes (329 bytes against 347). The verifiers `LmsClaimVerifierA/D.yul` receive the resolved
claim and are unchanged. `PqaaClaimAccount.yul` is unchanged, so the 17e50434 results stay
reproducible.

**The executor.** No published EELS implements #12958. `frame/eels-patches/eels-4209-eips12958.patch`
(sha256 `4ebf9cf1…d338`) applies the two changes of #12958 to #4209, from the merged text:

1. `TXPARAM` 0x08 and 0x10 are undefined (exceptional halt).
2. `HASCLAIM` resolves its slice with `resolve_claim` and requires `claim_length(slice) == length`.

This is a PQAA patch of an open PR, not a client. Its results carry the profile name
`4209+12958`.

**A copied EELS virtualenv imports the original tree.** The first copy of #4209 loaded
`ethereum` from the unpatched checkout through its editable install, which would have run the old
rules silently. The patched tree has its own virtualenv. `eels_claim_z.py` records the source it
imported (`claim-z-profile.json`) and runs cross-profile controls, so a run on the wrong tree fails.

**Harness.** `frame/eels_claim_z.py` imports `eels_claim_key.py`, swaps in account Z, and adds
24 cases. Expected outcomes were written in the harness before it ran.

```
<eels-4209>/.venv/bin/python frame/eels_claim_z.py --results DIR --controls-only          # unpatched
<eels-4209-12958>/.venv/bin/python frame/eels_claim_z.py --results DIR                    # patched
```

**Results** [TEST, EELS 4209+12958]
(`frame/results/eels-claim-z-4209-12958/`, `frame/results/eels-claim-z-4209-unpatched-controls/`):

- **Controls, 16/16 as expected.** On the patched tree, account Z includes at A/D × m 32/40 and the
  old account is refused (its `TXPARAM` halts `VERIFY`). On the unpatched tree, the reverse: Z is
  refused (a zero `msg` is literal there) and the old account is included. So the two profiles
  are distinct and each run is on the tree it names.
- **DH6, 17/17**, `claim-key-negative.csv` byte-identical to the 17e50434 run.
- **Extra cases, 24/24 as expected**, per design:
  - refused: a claim proven by an accept-all contract verifier; one proven by the other design's
    verifier; no proof frame; an all-zero key; `k = 31`; `m = 65`; a truncated signature; a
    signature with one zero byte appended (the sighash re-made over the padded length); an empty
    signature; a valid signature under a key the account does not store;
  - included: two proof frames with the same claim and two leaves of one window (`q = 8, 9`).
    One transaction can thus spend two leaves.
  - Which check refuses each one: `claim does not hold` (verifier), `VERIFY frame failed` (account),
    or a format error (static).
- **Measurement, 720 rows**, all included at the declared worst case. Against the 17e50434 account,
  paired by set, nonce and leaf:
  - verifier gas, proof-frame gas, limits and bytes: identical;
  - `VERIFY`: −9 gas at `m = 32`, −38 at `m = 40`, in all four variants; at `m = 40`,
    `VERIFY` now costs the same as at `m = 32`;
  - transaction gas: −9 / −38 where execution binds (W4, W8), 0 where the floor binds (W1, W2).

**Historical baselines after the port:**

| Baseline (17e50434) | After #12958 | Why |
|---|---|---|
| D − A: −2,048 (floor), +1,332 (storage), −736 (code) | **unchanged** | both designs lose the same `TXPARAM` reads |
| `m = 40` − `m = 32`: +512 where the floor binds | **unchanged** | 8 bytes × 64 |
| `m = 40` − `m = 32`: +67 where execution binds | **+38** | `VERIFY` no longer pays +29 for the second `TXPARAM` and its write; +38 = the verifier's +6 and 8 zero claim bytes at one token each (+32) [ARITH] |
| 17/17 soundness cases | **17/17** | identical file |

Not measured here: #12966 (intrinsic 9,000) and #12617 (calldata out of `MAX_VERIFY_GAS`), which
master also has. #4209 implements neither. Their effect is in Stage 6.

## Stage 5: TLA+ (`tla/ProofReplacement.tla`)

The full write-up is in `phase9-proof-replacement.md` §5 and `tla/README.md` §23. Raw output is in `tla/results/PR_*.out`;
the summary is in `tla/results/PR_SUMMARY.md`. There are 24 configurations.

- **Matched their expectations:** 19.
- **Expectations were wrong:** 3, kept as written:
  - The Safe swap canary holds. The Safe signer never makes a second proof of a message.
  - Both no-replacement inference controls fail. A weakened signer's own retries act as the relayer.
- **Hit the 30-minute budget:** 2 (`_Large`). No violation was found in 54 M and 58 M distinct states. These runs are incomplete.

The configurations added after the first run (the fresh-retry, Rpc canary and `_Large` configurations) had their expectations
written before they ran. The model fix found during the run: RpcObserve's outer UNCHANGED listed `wrongMiss`, which its miss
branch assigns. TLC warned about it, and the first PR_Rpc_A_M output was discarded and re-run.

## Stage 6: gas, admission, signer cost, second client

The full results are in `phase9-measurements.md`.

- **#12966** (intrinsic 9,000) was measured on EELS with a one-line patch: −3,000 on all 720 rows,
  and nothing else changes.
- **#12617** has no executable effect.
- **Admission at master's 100k:** only a wallet that counts chain hashes before signing gets anything in:
  - W2: 61–99.9%, depending on the design and where the key is stored;
  - W1: under 48%;
  - W4 and W8: none.
- **Counting:**
  - 1 attempt on average when the wallet declares the cap and bumps the fee on a miss;
  - 184–444 attempts (13–20 ms in Python) for the exact limit, which saves 54k gas at H5/W4 and
    nothing at H5/W2, where the floor binds.
- **Nethermind PR #17051 @ `a24e8a9956`:** 36/36 as expected; gas 8/8 equal to EELS; hashes 14/14 equal
  to `txid.py`. On this pool, a same-fee proof swap is refused, and a replaced transaction's hash looks
  up to `null` while its nonce is consumed by the replacement (corrected in stage 8).
- **Geth `hegota-devnet-0` @ `189a6185d5`:** pre-#12931. Blocked.

Process notes:
- The patched EELS tree was restored after the #12966 run (`git status` shows only the #12958 changes).
- The Nethermind node ran on port 8546 as `pqaa-nm-claimz` and was stopped after the run.
- The other session's container on 8545 was not touched.
- One expectation was changed before the run: the two-proof-frame cases were moved to 140,000 per
  frame, because 2 × 200,000 is over the node's 300,000 budget, which would have refused them for a
  reason unrelated to claims.

## Stage 8: upstream feedback preparation (2026-12-18)

Read the #12845 and #12974 threads (read-only `gh api`, about 21:00 UTC):
- **#12845** `63e36f07`: the open question is Ben Adams's review 6409573710, on what a wallet tracks
  when a proof is replaced.
- **#12974** `8fa14ad8`: a draft with no comments. Its text already explains why announcements use
  the full hash. It says JSON-RPC uses only the signature hash.

Written: [`phase9-upstream-feedback.md`](phase9-upstream-feedback.md).
- A brief.
- A draft comment for #12845 (about 570 words, three questions).
- A draft for #12974 (about 180 words, one question), held while #12974 is a draft.
- A checklist before posting: push, pin links to a commit, re-check heads, re-run vectors if they
  moved. Links carry a `PIN` placeholder, because the branch is not pushed.

**Nothing was posted, submitted or sent.**

**Correction made while drafting.** Stage 6's R2 had been described in four documents as Nethermind
returning `null` "for a replaced transaction whose payload was included". In R2 the replacement is a
re-signed fee bump, a different payload. R2 shows a lookup miss with the nonce consumed. The
same-payload case is [MC] only, and Nethermind refuses the same-fee swap that would show it. Fixed in:
- `phase9-report.md`, `phase9-measurements.md`, `phase9-agent-authority.md`;
- `phase9-specification-matrix.md`, `threat-model.md`, `assurance-ledger.md`.

The report gained §1a, answering the mandate's eight questions.

## After stage 8: #12845 comment posted (2026-12-19)

On the owner's instruction, the #12845 draft was posted at 01:39 UTC as
[issuecomment-7858569262](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7858569262). Its
links are pinned to `6112dac` (the merge of PR #153).

The §4 checklist was applied first:
- #12845 had moved to `28729d6a`, with byte-identical vectors.
- The identity cross-check was re-run: 90/90, 60/60 and 48/48, identical to the committed output.
- Question 3 was reworded for the merged EIP-8526.
- All five links were checked at `6112dac`.

The posted text and how it differs from the draft are in
[`phase9-upstream-feedback.md`](phase9-upstream-feedback.md) §2a. The #12974 draft is still held.
