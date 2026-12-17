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
