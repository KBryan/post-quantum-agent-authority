# Study: the LMS public key directly in the claim key

## Question

EIPs PR #12931 was merged into EIP-8141 on 2026-12-17 (`17e50434`). A proof frame's claim is now
`k || m || key || msg`, and `key` and `msg` may each be 32 to 64 bytes. The new claim format
allows a different LMS claim, and this study asks whether that claim is better than the current
one.

**Today's claim (design A).** `LmsProofVerifier` and `PqaaProofAccount` were built for the
fixed 32-byte key. The claim key is `keccak256(keccak256(k0 || T1) || floor(q / K))`. The
verifier recomputes it from the proof, which carries the public key as `k0 || T1` (64 bytes).
The account recomputes it from its stored `pkHash` and its own nonce. The key does two jobs: it
names the LMS public key, and it binds the leaf `q` to the nonce window
(`q in [K·nonce, K·nonce + K)`). It does both through Keccak-256.

**The candidate (design D).** The LMS public key is 56 bytes:
`u32 lmsType || u32 otsType || I (16) || T1 (32)`. Together with an 8-byte window index (the
nonce is 64 bits, EIP-2681), it fills the 64-byte maximum exactly:

```
key = u32 lmsType || u32 otsType || I || T1 || u64 window      (64 bytes)
```

The verifier checks the signature under the public key it reads from the key and checks
`floor(q / K) = window`. The account builds the same 64 bytes from its stored public key and its
nonce. The proof is the bare signature, because `k0 || T1` no longer travels in it. No hash is
computed to bind the key.

leanSPHINCS already works this way under #12931: its 36-byte public key is the key (`k = 36`).

## What changes, by arithmetic **[ARITH]**

Per proof frame, at the same message length, against design A ported to the #12931 format:

| | A | D | D − A |
|---|---|---|---|
| claim (`2 + k + m`), `m = 32` | 66 | 98 | +32 |
| proof | `64 + sig` | `sig` | −64 |
| encoded data | `130 + sig` | `98 + sig` | **−32 bytes** |
| hashes binding the key | 2 Keccak in the verifier, 1 in the account | 0 | −3 `KECCAK256` |
| public-key storage the account reads | `pkHash` (1 word) | `k0`, `T1` (2 words) | +1 word |

At the `4ac9c0fd` floor, 64 gas per encoded frame byte, 32 bytes is 2,048 gas. That saving
applies only where the floor binds. Otherwise the saving is in standard data tokens: the proof
is priced as all non-zero (4 tokens a byte) and the claim by its zero and non-zero bytes. In
exchange, design D reads one more storage word in the `VERIFY` frame, a cold `SLOAD` of
2,100 gas, unless the public key lives in the account's code. The EIP-8141 decision log has an
open item on that ("the public key must [be] in the initcode so the address can be derived from
the code"). So the answer depends on where the key is stored, and both places are measured.

The 40-byte signature hash (`m = 40`, a 40-byte zero `msg`) adds 8 bytes to either design. For
LMS, the message is part of `Q = H(I || q || D_MESG || C || msg)`, whose preimage grows from
86 to 94 bytes. Both lengths fit in two SHA-256 blocks.

## Hypotheses

- **DH1 (bytes).** At equal `m`, every design D transaction is exactly 32 encoded bytes shorter
  than design A. Where the floor binds, its gas is exactly 2,048 lower.
- **DH2 (verifier).** The design D verifier needs less execution gas than design A at the same
  signature. It drops two `KECCAK256` and the `k0`/`T1` loads, which is on the order of
  100 gas. Its declared worst-case limit is no higher.
- **DH3 (storage decides the account).** With the public key in storage, the design D `VERIFY`
  frame costs about 2,100 gas more than design A. With the public key and verifier address in
  code, it costs no more than design A with the same data in code.
- **DH4 (net).** With the key in code, design D lowers transaction gas against design A in
  every parameter set. With the key in storage, design D wins only where the floor binds
  (W1 and W2 at the declared limit) and loses elsewhere.
- **DH5 (40-byte message).** `m = 40` costs the verifier no extra SHA-256 compression. It
  changes transaction gas only through its 8 extra bytes (512 gas where the floor binds).
- **DH6 (soundness).** Design D refuses each of these:
  - a leaf from another window;
  - a valid claim for another nonce;
  - a corrupted signature;
  - a claim under another public key;
  - a claim whose key splits differently: same 98 bytes but `k = 32, m = 64`, or a 32-byte key;
  - a 40-byte claim tested as a 32-byte one, and a 32-byte claim tested as a 40-byte one.

  The control is included. Design A under the new format refuses the same cases, where they
  apply.

A hypothesis is falsified if a measurement contradicts its direction or its stated size.

## Method

- **EELS.** `ethereum/execution-specs` PR #4209 (`spencer-tb/execution-specs`,
  `feat/frames-40-byte-sig-hash` @ `23830a199`). It implements #12931 with the signature hash
  of EIPs PR #12954 (SHAKE256/320), which is still open. Master's `17e50434` takes the 40 bytes
  from the Keccak-256 sponge instead. The hash function changes the signed bytes, not the gas a
  transaction pays, because the client computes the hash. The PR is open, not merged.
- **Code.**
  - `frame/yul/lms_mem_msg.yul`: a copy of `lms_mem.yul` that takes the message from memory, of
    any length up to 64 bytes. The original is not changed, so existing bytecode is not changed.
  - `frame/yul/LmsClaimVerifierA.yul`: design A on the new claim format.
  - `frame/yul/LmsClaimVerifierD.yul`: design D.
  - `frame/yul/PqaaClaimAccount.yul`: one account for both designs. A 4-byte tail appended to
    its runtime code selects the design (A or D), `m` (32 or 40), and where the public key and
    verifier address live (storage or code). When they live in code, they follow the tail.
    Every variant runs the same instructions apart from the loads and the key construction.
- **Harness.** `frame/eels_claim_key.py`, adapted from `eels_proof.py`. It uses the same keys,
  leaves, nonces, two passes (probe, then re-signed at the fitted worst-case limit) and
  `VERIFY` limit. It covers H5 and H10 × W1, W2, W4, W8 for each of the 8 variants:
  A/D × `m` 32/40 × storage/code. It also runs the DH6 cases with a control for each design.
  Outputs go to `frame/results/eels-claim-key-4209/`.
- **Out of scope.**
  - Porting the production accounts (`PqaaFrameAccount*`, strategy B, rotation).
  - Nethermind and geth: no build implements #12931.
  - Whether #12958 (no `TXPARAM` signature hash) changes the `HASCLAIM` input. Under #12958
    both designs would write a zero `msg` instead of `TXPARAM(0x08)`/`TXPARAM(0x10)`, which
    makes the account slightly cheaper and does not affect the comparison. This is recorded,
    not measured.

## Security note (to be confirmed by DH6, not by measurement)

In design A, the key binding rests on Keccak-256. Changing the public key or the window without
changing the key needs a second preimage of the claim key, which the account fixes. Design D
binds by equality of bytes, so no hash assumption is involved. Design D therefore removes
Keccak-256 from the leaf-to-nonce binding. Under a 160-bit target, that is one fewer place where
a 32-byte hash sets the bound (`docs/threat-model.md` §3.1). The LMS signature itself is
unchanged.

## Results (recorded 2026-12-17)

EELS PR #4209 @ `23830a199`. `frame/eels_claim_key.py`; data in
`frame/results/eels-claim-key-4209/` (720 transaction rows, 17 soundness cases), summary from
`frame/claim_key_summary.py`. Each comparison pairs the same parameter set, nonce and leaf `q`, so
the leaf's Merkle path is the same in both rows. Every difference below is exact or varies by at
most 12 gas across the 7–8 samples of a set. All rows are [TEST] on EELS.
Pass 1 checked the 267-gas cost per chain hash: within every set, fixed costs spread by 60 gas,
which is the variation between Merkle paths.

**Which sets the floor binds.** At the declared worst-case limit, the floor binds for W1 and W2 at
both H5 and H10. Execution gas binds for W4 and W8. This is the same split as `eels-proof-4ac9c0fd`.

### Design D against design A (transaction gas, D − A)

| Sets | Key and verifier in storage | Key and verifier in code |
|---|---|---|
| W1, W2 (floor binds), H5 and H10 | **−2,048** | **−2,048** |
| W4, W8 (execution binds), H5 and H10 | **+1,332** | **−736** |

The same at `m = 32` and `m = 40`. Relative to design A, design D's saving is 0.35% (W1), about
0.65% (W2), 0.21% (W4) and 0.03% (W8) with the key in code.

What makes up the execution-bound differences:

| | Storage | Code |
|---|---|---|
| verifier: declared limit | −125 | −125 |
| standard data tokens: −167 × 4 | −668 | −668 |
| `VERIFY` frame | +2,125 (a third cold `SLOAD`) | +57 |
| **total** | **+1,332** | **−736** |

### Where the public key lives (transaction gas, code − storage, same design)

| Sets | Design A | Design D |
|---|---|---|
| W1, W2 (floor binds) | 0 | 0 |
| W4, W8 (execution binds) | **−4,138** | **−6,206** |

`VERIFY` gas is 4,861 (A) and 6,986 (D) with storage, and 723 (A) and 780 (D) with code. Where the
floor binds, the floor hides the difference completely.

### 40-byte signature hash (transaction gas, `m = 40` − `m = 32`)

The cost is +512 where the floor binds (8 bytes × 64) and +67 where execution binds, the same in
every design and source. The verifier's fixed cost grows by 6 gas, from one more word of message
copy, and its chain hashes do not change. `VERIFY` grows by 29 gas.

### Hypotheses

- **DH1 (bytes): confirmed.** Design D's encoded proof frame is exactly 32 bytes shorter in all
  16 sets (overhead beyond the signature: A 130/138, D 98/106 at `m` = 32/40). Where the floor
  binds, the saving is exactly 2,048.
- **DH2 (verifier): confirmed.** Design D's fixed cost is exactly 125 gas lower in every set, and
  so is its declared limit.
- **DH3 (storage decides the account): confirmed for storage, falsified in its letter for code.**
  - Storage: design D's `VERIFY` frame costs +2,125.
  - Code: design D still costs 57 gas more than design A. It writes a 98-byte claim against
    66 bytes, which is one more `HASCLAIM` word and more memory. It also copies two words from
    code instead of one. These outweigh design A's `KECCAK256`.
  - The direction holds: with the key in code, design D wins overall.
- **DH4 (net): confirmed.**
  - With the key in code, design D is cheaper in all 16 sets.
  - With the key in storage, design D is cheaper only where the floor binds, and costs 1,332
    more elsewhere.
- **DH5 (40-byte message): confirmed.** The verifier does no extra SHA-256 compression
  (+6 gas). The transaction pays +512 where the floor binds and +67 where execution binds.
- **DH6 (soundness): confirmed.** All 17 cases behave as expected
  (`claim-key-negative.csv`):
  - Both designs include their controls at `m = 32` and `m = 40`.
  - Both refuse a leaf from another window, a claim for another nonce, a corrupted signature, a
    valid signature under another public key, and both cross-length mismatches (`m = 40` claim
    with an `m = 32` account, and the reverse).
  - Design D also refuses the same 96 bytes split as `k = 32, m = 64`.
  - A refusal that depends on the account fails in `VERIFY`. One that depends on the verifier
    fails as "proof frame claim does not hold".

### What this means

1. **Design D is a small gas improvement and a structural simplification. It is not a large
   saving.**
   - It saves 2,048 gas where the floor binds and 736 elsewhere, provided the public key is not
     read from storage.
   - It removes Keccak-256 from the binding between leaf and nonce: the key is compared byte for
     byte, with no hash assumption.
   - It moves the public key out of the proof and into the claim, which the signature hash
     covers.
2. **Where the public key is stored matters more than the claim design.**
   - Reading the key and verifier address from code instead of storage saves 4,138 gas
     (design A) or 6,206 gas (design D) wherever execution binds.
   - The saving is larger than any difference between the designs, and it applies to the
     existing `PqaaProofAccount` too.
   - It fits the open decision-log item that the public key should be in the initcode.
   - It conflicts with key rotation, which rewrites the stored key (`frame/ROTATION.md`). A
     rotating account would need the new key in new code, by redeploying or redelegating,
     which this study does not examine.
3. **Under a 160-bit target, the 40-byte signature hash costs LMS almost nothing:** 512 gas at
   most, and no extra verifier work.
4. **Recommendation, for the owner:** if the accounts are ported to the #12931 claim format, use
   design D with the public key in code where the account does not rotate. Keep design A only
   for an account whose key stays in storage and whose sets are execution-bound (W4, W8). There,
   design A is 1,332 gas cheaper.

### Limits

- **EELS only, on an open PR.** #4209 takes the 40-byte hash with SHAKE256 (EIPs #12954, open),
  while master `17e50434` reads it from the Keccak-256 sponge. Gas is unaffected, because the
  client computes the hash. Nothing has been run on Nethermind or geth: neither implements #12931.
- **#12958 is not modelled.** It would drop `TXPARAM` 0x08/0x10 and make a zero `msg` the
  sentinel in `HASCLAIM`. Both designs would write zero bytes instead of calling `TXPARAM`, which
  saves the same few gas in each. The comparison would not change.
- **`lms_mem_msg.yul` has not been through the Foundry differential test** that covers
  `lms_mem.yul`. Its evidence is that EELS accepts signatures made by `frame/lms.py`
  (720 transactions) and the soundness cases above.
- **One configurable account serves all variants.** Its 4-byte tail and branches cost the same
  in every variant, so they cancel in the differences. The absolute `VERIFY` gas is a few
  hundred gas above a dedicated account's.
- The production accounts (rotation, strategy B, `PqaaFrameAccount*`) are not ported.
