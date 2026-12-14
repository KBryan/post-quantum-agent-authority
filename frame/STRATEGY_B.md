# Strategy B: a fee-agnostic digest for PQAA frame transactions (v2)

Under strategy A, the LMS signature covers EIP-8141's canonical signature hash. That hash
commits to `max_fee` and `max_priority_fee_per_gas`, so every fee bump is a new message and costs
a new one-time leaf: at most `K` variants per nonce.

Under strategy B, the account verifies the signature over a digest `D` that leaves the fees out.
It enforces a fee cap the signer committed to instead. One leaf then serves every fee variant
of a nonce. The account is `yul/PqaaFrameAccountB.yul`, and the docs call this strategy B
(`docs/stateful-signer-security.md` §7, `tla/FrameSigner.tla` `FS_Safe_B`).

This is a research artifact: not audited, and not part of any standard.

Versions 1 and 2 (below, to "Open") are for EIP-8141 at `dc5d5fa6`, with signature entries.
**Version 3** is for proof frames (EIP-8141 `2a8d5a46`): see "Version 3: proof frames" at the end.

## The digest

`D` is `keccak256` over a sequence of 32-byte big-endian words:

| # | Word | Source on chain |
|---|---|---|
| 1 | `TAG = keccak256("PQAA frame transaction, fee-agnostic digest, v2")` | constant |
| 2 | chain id | `CHAINID` |
| 3 | sender (left-padded) | `TXPARAM(0x02)` |
| 4 | nonce | `TXPARAM(0x01)` |
| 5 | `F`, the number of frames | `TXPARAM(0x09)` |
| | for each frame: `mode`, `flags`, resolved target, execution gas limit, state gas limit, `value`, `keccak256(data)` | `FRAMEPARAM` 0x02, 0x03, 0x00, 0x01, 0x09, 0x08; `FRAMEDATACOPY` |
| | `S`, the number of signature entries | `TXPARAM(0x0B)` |
| | for each entry: `scheme`, resolved signer, `msg` (0 if empty), signature length; see below | `SIGPARAM` 0x01, 0x00, 0x02, 0x03 |
| | `B`, the number of blob versioned hashes, then each hash | `TXPARAM(0x07)`, `BLOBHASH` |

Every list is preceded by its length, and every item has a fixed width (variable-length data
enters only as a hash), so the encoding is injective.

**The fee cap.** A `VERIFY` frame targeting the account carries exactly 32 bytes of data, `cap`.
The account requires `TXPARAM(0x04) ≤ cap`. `max_fee` is EIP-8141's **total** fee in wei, not a
per-gas price, so this single comparison bounds what the payer can be charged. The cap is in
`D` through that frame's data hash.

**Left out on purpose:**
- `max_fee` and `max_priority_fee_per_gas`. The cap bounds the first. The second only splits a
  total that `max_fee` already bounds.
- The raw signature bytes of every entry. For an `ARBITRARY` entry only the length is in `D`,
  which fixes what the payer is charged for them. The canonical hash leaves out the bytes of
  empty-`msg` entries in the same way. Entry 0 is the account's own signature and cannot commit
  to itself. For a protocol-validated entry, see below.
  Because `D` leaves out every `ARBITRARY` entry's bytes, B and RB refuse any `ARBITRARY`
  entry after entry 0, with or without a `msg` (Phase 8, S1 and S1b; `eels_phase8_s1.py`).
  The canonical hash (strategy A, R's recovery path) commits an explicit `msg`'s bytes, so
  there only empty-`msg` ones are refused.

**Resolved values.** `D` holds the resolved target: an empty target is the sender. On chain the
empty form and the explicit form are the same frame, and no opcode can tell them apart. The
same holds for a protocol-validated entry's signer: an empty `signer` and one equal to the
sender resolve alike. Every on-chain reader therefore sees those pairs as equal, and so does
`D`. The canonical hash does not. The explicit forms cost more calldata, so a relayer can switch
between them and change the payer's charge, but only within `max_fee ≤ cap`. For a signer this
is possible only on an explicit-`msg` entry: with an empty `msg` the entry's own signature
covers its `signer` field.

`SIGPARAM` also reads an empty `msg` as 0. An explicit all-zero `msg` would collide with it, but
EELS refuses one (`validate_signature`), and so do both off-chain encoders (`ZeroMsg`).

**Signature entries (version 2).** Each entry contributes four words, the ones `SIGPARAM` can
read for its scheme. EELS halts on a resolved-signer read of an `ARBITRARY` entry and on a
length read of a protocol-validated one:

| Scheme | Words |
|---|---|
| `ARBITRARY` (0) | `0`, 0, `msg`, signature length. `signer` must be empty (EELS) |
| `SECP256K1` (1), `P256` (2) | `scheme`, resolved signer, `msg`, 0 |

The resolved signer is the entry's `signer` field, or the sender if it is empty, as EELS
`validate_signature` resolves it. The wallet knows it before anyone signs. A protocol-validated
entry's length is fixed by its scheme (65 or 128 bytes), and its bytes are not in `D`. The
protocol checks them against the resolved signer and `msg` before any frame runs, and no opcode
reads them: `SIGPARAM`'s length and `SIGDATACOPY` halt for these schemes.

What the bytes cost the payer: with an empty `msg` they are priced by length, so the scheme
fixes it. With an explicit `msg` they are priced as calldata, so a re-signature (another ECDSA
nonce) can change the cost by a few zero bytes. Only the entry's key holder can make one, and
`max_fee ≤ cap` still bounds the charge. Leaving them
out is what lets a sponsor (an EOA, or `SigSponsor`'s authoriser) re-sign each fee variant over
the canonical hash while the LMS signature, and its leaf, stay the same. The Python and Rust
encoders refuse entries the protocol would refuse: a non-empty `ARBITRARY` signer, a signer of
another length, a wrong length for the scheme, an unknown scheme, an all-zero explicit `msg`.
Both take an empty-`msg` entry's bytes as a length and an explicit-`msg` entry's as bytes, as
the canonical hash does. For an explicit-`msg` protocol-validated entry that means the wallet
needs the cosigner's bytes (or placeholder bytes of the right length) to compute `D`, though
`D` does not depend on them.

Version 1 had three words per entry and refused every protocol-validated entry. Its `TAG`
differs, so no v1 signature is valid under v2.

## Why each field is there

| Field | Leaving it out lets a relayer… |
|---|---|
| chain id, sender, nonce | replay a signature on another chain, another account holding the same key, or another nonce. The range check alone does not stop that |
| frames: target, value, data | redirect, inflate or rewrite what the transaction does |
| frames: gas limits | starve the `SENDER` frames: the transaction is included, execution fails, the nonce is consumed and fees are charged |
| frames: mode, flags, count, order | change who pays, add or drop frames, or move approvals (`FS_Bug_B_NoFrames`) |
| signature entries: count, scheme, msg, length | add entries that change the payer's cost or the verification work |
| signature entries: resolved signer | swap the party a frame trusts. A contract that reads an entry's signer (as `SigSponsor` does) would see whoever the relayer chose. `D` binds it even when no frame reads it |
| blob hashes | attach blobs that the payer pays for |
| cap (VERIFY data), and the cap check | charge any fee (`FS_Bug_B_NoCap`) |

## Evidence

| Claim | Evidence |
|---|---|
| The Yul encoder computes the same `D` as `strategy_b.py` | [TEST] EELS: every included strategy-B transaction (45 measured, 14 in the case table) verifies a signature over the reference `D` |
| The Rust encoder (`FrameTx::fee_agnostic_digest`) computes the same `D` as `strategy_b.py` | [TEST] 20 vectors from `strategy_b_vectors.py` (`rust/tests/frame_strategy_b.rs`), 6 with protocol-validated entries; 8 invalid entries refused by both with the same error |
| Protocol-validated entries work, and their resolved signer is in `D` | [TEST] EELS (`eels_rotation_b.py`), on `PqaaFrameAccountB` and `PqaaFrameAccountRB`: a drained account paid for by an EOA sponsor, by `SigSponsor` (secp256k1) and by `P256Sponsor` (P256), each at two fees with the same LMS bytes, is included. An unused secp256k1 or P256 entry whose signer is swapped after signing is rejected; its control is included. Rust: the signer and `msg` change `D`, the bytes do not. Nethermind: the same cases, identical. Rust end to end: `pqaa frame-sign --strategy b` signs an EOA-sponsored transaction, included; its fee variant reuses the leaf |
| Rust equals Yul directly | [TEST] `rust_signer_e2e.py`: `pqaa frame-sign --strategy b` signatures are included on EELS |
| Fees are out of `D`; every other field is in it | [TEST] Rust: 18 field changes each change `D`, fee changes do not. EELS: each of 10 changes made after signing is rejected, and its control (the same change, re-signed) is included, so the rejection comes from `D` alone |
| One leaf serves every fee variant | [TEST] EELS: the same signature bytes are included at `max_fee` = cap, cap/2, and another priority fee. Rust end to end: four fee variants, one leaf (`reused`), all included |
| `max_fee > cap` is refused | [TEST] EELS (account) and Nethermind (pool); the Rust signer refuses before using a leaf |
| No cross-strategy validity | [TEST] EELS: an A signature on the B account and a B signature on the A account are rejected (the `TAG` separates the domains) |
| Cross-client | [TEST] Nethermind `master-71667a0`: 4 strategy-B transactions included with gas identical to EELS, and the over-cap one refused. All 33 cases above give the same outcome on Nethermind as on EELS, and the 16 included ones have identical gas (`nethermind_run.py negatives`) |
| Safety of the strategy | [MC] `FS_Safe_B` holds; `FS_Bug_B_NoFrames` and `FS_Bug_B_NoCap` fail (`tla/README.md` §8) |

`mode` and `flags` changes are tested in Rust only. No other value of them keeps the EELS test
transaction valid.

## Cost

**Since the S1 fix (Phase 8)** every VERIFY frame costs **59 gas more** than the figures below, which were measured before it and are kept as the reference output. With one signature entry the check is one `TXPARAM` and an empty loop; each further entry adds two `SIGPARAM`s. Measured: `results/2026-12-06-07e5da3/`.

VERIFY gas, EELS, from `results/eels-strategy-b.csv` and `results/eels-strategy-b-scaling.csv`:
- **About +1,340 gas over strategy A** for a two-frame transaction. Version 1 measured
  1,301–1,307 across H5/H10 × W1/W2/W4, from a joint fit with a shared per-hash slope
  (266.6–267.1 gas per hash, maximum residual 29). Version 2 adds **35 gas per `ARBITRARY`
  entry**: measured exactly on every H10 sample whose hash count is unchanged, and on every
  scaling row with hashes subtracted (40 at 8 KiB of data, from memory expansion). The cost of
  a protocol-validated entry (a resolved-signer read instead of a length read) is not
  measured separately.
- **+340 gas per additional frame.** From 2 to 8 frames it is exactly 340 per frame.
- **About 0.36 gas per byte of frame data**, from copying, hashing and memory: +2.9k at 8 KiB.

The 32-byte cap adds calldata. Where the EIP-7976 floor binds (W1 and W2), the transaction costs
exactly 2,048 gas more than under strategy A, at every parameter set measured. At W4, where
execution binds, the difference is the VERIFY overhead plus the cost of the extra data.

## Using it

```sh
pqaa keygen --dir D --lms H10 --ots W4 --frame-k 4     # must equal the account's K (4 here)
pqaa frame-hash --tx tx.json --strategy b              # D
pqaa frame-sign --dir D --tx tx.json --strategy b      # refuses if maxFee > cap
```

Re-signing the same `D` returns the same leaf and the same bytes, so a wallet can give the
signature to a relayer once and let it bump the fee up to the cap. **Any party holding the
signature can submit the transaction at any fee up to the cap**, so set the cap to what you are
willing to pay.

`K` is a code constant of the account (4, as under strategy A, for comparable measurements), and
the key's `--frame-k` must equal it. Under B, fee bumps no longer need `K > 1`. A deployment
could use `K = 1` in both, and a tree would then last `2^h` nonces instead of `2^h / 4`. The
remaining leaves of a window cover changes to the frames themselves (another call or gas
limit), each of which is a new `D`.

## Open

- Not audited. The encoding is hand-written: an omission is an authorisation bug, which is the
  class of risk the EIP warns about for unchecked fields.
- A P256 entry and a secp256k1 entry cannot share a resolved signer (their keys hash to
  different addresses), so the scheme word's role is tested off chain only.
- Version 2 has had one independent review: no Critical, High or Medium issue. Its findings
  are fixed (an all-zero explicit `msg`, and one input form in Python and Rust) or documented
  above (resolved-signer forms, explicit-`msg` byte cost, gas per entry kind).
- The rotation-capable variant is `PqaaFrameAccountRB` (`ROTATION.md`, "Strategy B"). It shares
  this digest through `yul/fee_agnostic_digest.yul`.
- Mempool replacement of a strategy-B transaction is not tested on Nethermind: the dev chain
  seals each transaction immediately.
- **Later EIP-8141 revisions** (update, 2026-12-08). `D` is defined for EIP-8141 at `dc5d5fa6`.
  - **Keyed nonces.** `D` binds the nonce (`TXPARAM(0x01)`) but not `nonce_keys`, which
    `d44d2fd4` reserves for EIP-8250. Under keyed nonces, a strategy B signature could be
    included again under another key set, with the same nonce. EIP-8141's "Nonce
    Introspection" section warns about this case. A later version would have to refuse
    non-empty `nonce_keys` (`TXPARAM(0x0D) == 0`) or add the key set to `D`. Version 2 does
    neither, but at `dc5d5fa6`, which has no `nonce_keys`, it does not need to, and at
    `d44d2fd4` the protocol requires the list to be empty. The refusal needs EIP-8250:
    `TXPARAM(0x0D)` is defined there, and on EIP-8141 alone it halts (`README.md` Caveats).
    B and RB have no upgrade path, so an instance deployed before EIP-8250 cannot add the
    refusal: it becomes replayable at activation and must be retired before then, in favour
    of an account built for EIP-8250 (`docs/threat-model.md` T16). The open EIPs PR #12855
    makes the same point for any immutable code that authorises on `TXPARAM(0x01)` without
    binding the canonical signature hash.
  - **Proof frames.** `7188434f` replaces signature entries with proof frames, so the entry
    words (`SIGPARAM`) no longer exist. Built as version 3 (below).
  - The `nonce_keys` refusal is not built, in any version (`docs/threat-model.md` T16).

## Version 3: proof frames

For EIP-8141 `2a8d5a46` (EELS `forks/bogota` @ `ab54779a2`). Account `yul/PqaaProofAccountB.yul`
(477 bytes), digest `yul/proof_fee_agnostic_digest.yul`, Python reference `strategy_b_proof.py`
(with a self-test), plan `specs/proof-frame-strategy-b.md`.

```
D = keccak256(TAG_V3, chainid, sender, nonce,
              F, F x [mode, flags, resolvedTarget, executionGas*, stateGas, value, dataWord],
              B, B x blobVersionedHash)
non-proof frame: executionGas* = limits.execution, dataWord = keccak256(data)
proof frame:     executionGas* = 0,               dataWord = len(data)
TAG_V3 = keccak256("PQAA frame transaction, fee-agnostic digest, v3 (proof frames)")
```

**Left out, and why:**
- **The fees**, as in version 2; the VERIFY frame's 32-byte data is the signed cap, and the account
  requires `max_fee ≤ cap`.
- **Every proof frame's data** (its claim and proof): no frame can read proof-frame data, and the
  claim that carries `D` cannot contain it. `D` commits the data's length instead.
- **Every proof frame's declared execution limit**, on purpose: the wallet signs first, measures the
  gas its signature needs, and declares just that. A limit that is too low makes the transaction
  invalid without spending the leaf. Everything else about the frame (mode, flags, target, state
  limit, value) is in `D`; proof frames must have zero flags, value and state limit.
- The SENDER and VERIFY execution limits are **in** `D` (the signed call-gas check).

**The proof-frame rule.** `D` cannot commit another proof frame's claim, so a contract verifier
other than the account's own could let a relayer swap a claim that a later frame tests (the
proof-frame counterpart of S1b). The account requires every proof frame to target its stored
verifier (exactly once) or a protocol verifier (`0x81a1`, `0x81a3`).

**Nonce binding:** unchanged from `PqaaProofAccount` (`README.md`, "Nonce binding"): the claim key is
`keccak256(pkHash || floor(q / K))` and the account tests `keccak256(pkHash || nonce)`. Unreviewed.

**Evidence** (source commits `3506d51`, `6d28d66`, `9f46d05`, `a17e78f`):

| Claim | Evidence |
|---|---|
| The Yul `D` equals the Python `D` | [TEST] EELS: every signature is made over the Python `D` before the transaction exists, and every included transaction (47-case run, 45-sample measurement, geth's 12) verifies it |
| Fees and proof limits are out of `D`; every other field is in it | [TEST] self-test: 18 field changes each change `D`, fee and proof-limit changes do not; 9 malformed inputs refused. EELS: 9 changes made after signing each rejected, each re-signed control included |
| One leaf serves every fee variant and every sufficient proof limit | [TEST] EELS: the same bytes at three fees and three proof limits, H5/W2 and H10/W4; at `needed − 1` rejected, then included at `needed`. geth: one signature refused at prefix 100,001 and at `needed − 1`, included at exactly 100,000 |
| Proof-frame rule | [TEST] EELS: a second contract verifier and a second proof frame to the stored verifier refused; a secp256k1 sponsor proof frame allowed |
| No cross-strategy validity | [TEST] EELS: a strategy-A claim on `PqaaProofAccountB` and a v3 claim on `PqaaProofAccount` rejected |
| What fits `MAX_VERIFY_GAS = 100,000` | [ARITH] 89.06% of H5/W2 and 72.39% of H10/W2 signatures; W1 under 2%; W4 0%. [TEST] EELS 7/7 and 8/8; geth 6/7 and 4/8 (other signatures) |
| The proof limit is not part of what the signer authorises | [MC] `FS_Safe_B_PL_Small` holds; `FS_Bug_B_SenderLimitOut`, `FS_Bug_B_NoCap_PL` fail (`tla/README.md` §8.1). Small bounds only: no reorgs |

**Cost** [TEST, EELS]: VERIFY 6,298 gas with three frames (4,529 under A), +439 for a fourth frame,
+467 for a sponsor's proof frame. The VERIFY limit is in `D`, so it is declared exactly before
signing. Transaction gas at the exact proof limit: W4 218,918–243,717 (A at p99.99: 260,568–265,455);
W1 and W2 at the calldata floor, 2,048 more than A (the cap).

**Open:** not audited; the nonce binding and the proof-frame rule are unreviewed; Nethermind not
run (no build implements `2a8d5a46`); fee bumps through a pool's replacement rules not tested on a
client; the `nonce_keys` refusal is not built (T16); reorgs with the limit out of `D` are not
model-checked.
