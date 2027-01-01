# PQAA frame transactions on EELS and Nethermind (EIP-8141)

PQAA frame transactions, executed on the EIP-8141 reference specification (EELS) and on a
Nethermind node. Recorded 2026-12-04.

| Client | Version | How it runs here |
|---|---|---|
| EELS | `ethereum/execution-specs` branch `eips/bogota/eip-8141` @ `52ca492` | In-process t8n, fork `Bogota`, state-test mode |
| Nethermind | `nethermindeth/nethermind:master-71667a0` | Local NethDev chain (spaceneth + Osaka + Amsterdam + EIP-8141 at genesis), JSON-RPC on 127.0.0.1 |

Nothing here was sent to a public network.

## What runs

`yul/PqaaFrameAccount.yul` is the account's validation path. It is **not** the PQAA account in
`contracts/src`: it has no execution path, grants or key rotation, and it is not audited.
`yul/PqaaFrameAccountB.yul` (strategy B), `yul/PqaaFrameAccountR.yul` (rotation) and
`yul/PqaaFrameAccountRB.yul` (rotation with strategy B) are variants of it, described below. In a `VERIFY` frame it does
the following:

1. Requires `CALLER` to be the frame entry point and the frame mode to be `VERIFY`.
2. Requires `TXPARAM(0x02)` (the transaction's sender) to be the account itself. It approves
   only its own transactions, never as a payer for another sender, whose nonce would select
   its leaves (`docs/stateful-signer-security.md`, M1).
3. Requires signature entry 0 to be `ARBITRARY` over the canonical signature hash, and refuses any
   later entry that is `ARBITRARY` with an empty `msg`: nothing commits its bytes, so anyone could
   rewrite them (Phase 5 S1, fixed in Phase 8; `yul/unbound_entries.yul`, in all four accounts).
   `PqaaFrameAccountB` and `RB` refuse every later `ARBITRARY` entry, since `D` does not commit
   an explicit `msg`'s bytes either (S1b).
4. Copies the signature into memory with `SIGDATACOPY`.
5. Loads the LMS public key from storage (two cold `SLOAD`s).
6. Verifies the signature over `TXPARAM(0x08)`.
7. Binds the leaf to the nonce, rejecting any `q` outside `[K·nonce, K·nonce + K)` with `K = 4`.
8. Calls `APPROVE` with the frame's allowed scope.

Every transaction has two frames:
- `VERIFY` (target the sender, flags `APPROVE_PAYMENT | APPROVE_EXECUTION`, execution limit 290,000);
- `SENDER`, which sends 1 wei to an existing account.

The LMS code (`yul/lms_mem.yul`) is a port of `contracts/src/LmsVerifier.sol` from calldata to
memory. `contracts/test/LmsMemDifferential.t.sol` fuzzes it against the Solidity library (7
properties, 2,000 runs each).

Mutation testing caught two of three injected bugs: the checksum mask and the Merkle sibling
order. The third, which loosened `q < 2^h` to `q < 2^(h+1)`, is an equivalent mutant. Out-of-tree
leaf indices also fail the Merkle check, so the explicit bound is defence in depth.

`lms.py` is an RFC 8554 signer. It reproduces the public keys and signature bytes of
`contracts/test/vectors/rust-lms.json`, which come from the Rust signer, exactly. With attempt 0
its randomiser is PQAA spec §3.3. The `grind = 256` rows try 256 randomisers and keep the
cheapest, which the spec does not allow today (see `docs/standards-analysis.md`).
`lms.py` keeps no state. It is a test signer, not a key store.

The durable signer is the Rust key store (`rust/`, `pqaa frame-sign`). It allocates leaves by
the account's per-nonce window `[K·(n − n₀), K·(n − n₀) + K)`. `rust_signer_e2e.py` has EELS
include transactions it signed (see "Rust signer end to end" below).

## Results

### Gas per VERIFY frame (EELS)

**Since the S1 fix (Phase 8)** every VERIFY frame costs **59 gas more** than the figures below, which were measured before it and are kept as the reference output. With one signature entry the check is one `TXPARAM` and an empty loop; each further entry adds two `SIGPARAM`s. Measured: `results/2026-12-06-07e5da3/`.

7–8 signatures per row, from `results/eels-frames.csv`.

| LMS | Sig bytes | VERIFY gas, §3.3 `C`: mean (min–max) | Best of 256 `C`: mean (min–max) | Transaction gas | What binds |
|---|---|---|---|---|---|
| H5/W1 | 8,688 | 99,373 (96,862–101,119) | 93,842 (92,842–94,726) | 575,082 | calldata floor |
| H10/W1 | 8,848 | 101,880 (97,328–105,842) | 96,340 (94,643–97,061) | 585,322 | calldata floor |
| H5/W2 | 4,464 | 91,327 (86,886–97,254) | 81,258 (79,647–82,881) | 304,746 | calldata floor |
| H10/W2 | 4,624 | 92,885 (86,768–96,395) | 83,774 (81,962–85,196) | 314,986 | calldata floor |
| H5/W4 | 2,352 | 159,167 (147,701–175,751) | 131,132 (127,706–131,726) | 187k–235k | execution |
| H10/W4 | 2,512 | 160,051 (150,029–174,089) | 134,519 (122,024–138,029) | 184k–236k | execution |

The sender check (step 2 above, added for M1) costs 23 gas in every `VERIFY` frame. That
moved each row of the table above by +23. Where execution binds, the transaction total also
moved by +23. Where the calldata floor binds, the total did not change.
| H5/W8 | 1,296 | over the 290k limit (rejected) | over the 290k limit (rejected) | n/a | n/a |

VERIFY gas is linear in the number of chain hashes. A fit per row gives **≈ 267 gas per hash**
(266.7–267.2, maximum residual 27 gas), plus a fixed part. The fixed part covers the account's own
work and the per-chain bookkeeping: 37.2k at H5/W2, 39.5k at H10/W2, 23.6k at H5/W4 and 25.9k at
H10/W4.

What a transaction pays is `max(intrinsic + frame gas, calldata floor)` (EIP-7976). The floor
charges 64 gas per signature byte, because canonical-hash signature bytes are priced as non-zero.
At W1 and W2 the floor binds, so verification cost does not change the price. **At Amsterdam
pricing, H10/W4 (184k–236k) costs less per transaction than H10/W2 (315k).**

### LMS under proof frames (EELS `forks/bogota`, EIP-8141 `d44d2fd4`)

Recorded 2026-12-09 on `ethereum/execution-specs` branch `forks/bogota` @ `cd005b050`, which
implements EIP-8141 at `d44d2fd4`: proof frames, no `PROOF_COMMIT_FLAG`, `nonce_keys` reserved.
Everything else in this README is at `dc5d5fa6`. `eels_proof.py`, `results/eels-proof-frames.csv`,
`results/eels-proof-negative.csv`.

The LMS check moves out of the account. `yul/LmsProofVerifier.yul` is a contract verifier: it
runs in a proof frame, in the pure context (no `SLOAD`, `TXPARAM` or `CALLER`), on
`key || msg || k0 || T1 || sig`. `yul/PqaaProofAccount.yul` only tests the claim with `HASCLAIM`
and approves. It is a measurement artifact like the others: not audited, no rotation, no strategy B.

**Nonce binding.** The verifier cannot read the nonce, and no frame can read a proof. The leaf is
bound to the nonce through the claim key instead: the verifier accepts only
`key = keccak256(keccak256(k0 || T1) || floor(q / K))`, and the account tests
`HASCLAIM(verifier, keccak256(pkHash || nonce), sig_hash)`. The claim holds only for
`q ∈ [K·nonce, K·nonce + K)`, the same rule as `PqaaFrameAccount`. Three negative cases are rejected:
a leaf from another window (the claim does not hold), a valid claim for another nonce (VERIFY
reverts), and a corrupted signature. A control is included.

**The declared limit is what counts.** A proof frame is charged its full `limits.execution`, and
the mempool counts declared limits against `MAX_VERIFY_GAS`. The limit is covered by the signature
hash, so the wallet fixes it before signing, and it cannot re-sign with another limit: that would
sign a second message with the same one-time leaf. It must declare a bound for its parameter set.
The worst case (every chain hash) is far above what signatures use. The table also gives the bound
at the 99.99th percentile of chain hashes, over 200,000 random digests (seeded). A signature above
it fails and costs that leaf, and the window holds `K = 4`.

That cost falls only on a signer that signs before counting. The chain steps, and so the gas,
follow from `Q = H(I || q || D_MESG || C || message)`, which is fixed before the one-time
signature is computed. A wallet can count them for the exact message, raise the limit until it
covers them, or change the message (the fee by one wei) when it misses a cap, and only then sign:
a miss then costs a hash, not a leaf (ethereum-magicians #206 and its
[PR #12644 comment](https://github.com/ethereum/EIPs/pull/12644#issuecomment-7686193019)). This
holds for PQAA's signer too: `C` is fixed per leaf (`rust/src/lms.rs`, `randomiser`), so a retry
changes the message, but `Q` is known before `ots_sign` computes a chain [INSP]. PQAA's signer
does not count today, and the exact map from step count to gas is not built
(`docs/post-204-notes.md` §6).

`Needed` is the smallest limit that admits the signature, read from a tracer (limit minus the gas
left when the verifier stops); 7 signatures per H5 row, 8 per H10 row. It is linear in chain hashes,
about 267 gas per hash (maximum residual 40 gas). The account's VERIFY frame uses 4,529 gas
(declared 6,000). Prefix = proof limit + 6,000, as the mempool counts it.

| LMS | Sig bytes | Needed, min–max | Worst case: limit / prefix / tx gas | p99.99: limit / prefix / tx gas | Fits 100k | Fits 300k |
|---|---|---|---|---|---|---|
| H5/W1 | 8,688 | 95,708–102,368 | 133,806 / 139,806 / 583,649 | 106,400 / 112,400 / 583,649 | no | yes |
| H10/W1 | 8,848 | 99,822–104,421 | 136,361 / 142,361 / 593,889 | 108,721 / 114,721 / 593,889 | no | yes |
| H5/W2 | 4,464 | 83,848–95,878 | 142,372 / 148,372 / 313,313 | 100,715 / 106,715 / 313,313 | no | yes |
| H10/W2 | 4,624 | 88,491–96,531 | 144,670 / 150,670 / 323,553 | 102,979 / 108,979 / 323,553 | no | yes |
| H5/W4 | 2,352 | 150,360–162,330 | 290,184 / 296,184 / 356,434 | 194,318 / 200,318 / 260,568 | no | yes |
| H10/W4 | 2,512 | 144,558–176,613 | 292,715 / 298,715 / 361,513–361,525 | 196,645 / 202,645 / 265,443–265,455 | no | yes |
| H5/W8 | 1,296 | 1,104,630–1,308,930 | 2,330,380 / 2,336,380 / 2,379,722–2,379,734 | n/a | no | no |
| H10/W8 | 1,456 | 1,106,882–1,379,252 | 2,332,560 / 2,338,560 / 2,384,474 | n/a | no | no |

What changed from `dc5d5fa6`:

- **Nothing fits 100k.** Before, W2 and (sometimes) W1 fitted in one VERIFY frame. Now the declared
  proof limit alone is above 100k at p99.99 for every set. A wallet that declares 94,000 (a 100k
  prefix) gets 89% of H5/W2 and 72% of H10/W2 signatures through, about 2% at H5/W1 and 0.1% at
  H10/W1; each one that does not fit costs a leaf, unless the wallet counts the steps before
  signing and re-rolls the message (above). At 300k, W1, W2 and W4 fit at p99.99
  (106k–203k), and W4 fits even at its worst case (296k–299k, with little room).
- **W4 is still the cheapest, by less.** The proof frame charges the declared limit, not the gas
  used, so W4 pays for its bound: 261k–265k per transaction at p99.99 against 313k–324k for W2
  (calldata floor). At `dc5d5fa6`, H10/W4 cost 184k–236k. Declared at its worst case, W4 costs more
  than W2 (356k–362k).
- **Per-signature verification cost is about the same.** `Needed` is within a few thousand gas of
  the old VERIFY figures, which included the account's own checks. The new account path adds a cold
  `SLOAD` of the verifier address, and the proof frame's entry charge is always cold.
- W8 does not fit any cap discussed (about 1.1M–1.4M), as before.

Not measured here: strategy B (see "Strategy B on proof frames" below), rotation, and grinding
(still not allowed by PQAA spec §3.3). The
binding through the claim key is a design choice for this measurement, not reviewed.

**Re-run 2026-12-10, with the `4ac9c0fd` floor.** `forks/bogota` @ `ff8319abe` reproduces the two
CSVs above byte for byte. EELS PR #4167 @ `bc50ba3c0` (open, not merged, based on `ff8319abe`)
implements the `4ac9c0fd` floor, `12,000 + 64 × sum(len(rlp(frame)))`. On it, only the
floor-bound rows change. Every W1 and W2 transaction at a declared limit costs 2,049 gas less:

| LMS | p99.99 tx gas, `d44d2fd4` | p99.99 tx gas, `4ac9c0fd` floor |
|---|---|---|
| H5/W1 | 583,649 | 581,600 |
| H10/W1 | 593,889 | 591,840 |
| H5/W2 | 313,313 | 311,264 |
| H10/W2 | 323,553 | 321,504 |
| H5/W4 | 260,568 | 260,568 |
| H10/W4 | 265,443–265,455 | 265,443–265,455 |

The worst-case rows move the same way (W1 and W2 down 2,049; W4 and W8 unchanged). The
2,049 is the change of formula: the floor drops 3 × 475 per-frame gas and the 6,000 value cost
of the 1-wei `SENDER` frame (7,425), and adds 64 gas for each of the 84 frame bytes outside
`data` (5,376). The 84 bytes are counted from the encoded frames of the measured transactions. Limits, `Needed`, prefixes and the negative cases are unchanged,
so nothing above changes: nothing fits 100k, and W4 is still the cheapest (about 261k–265k
against 311k–322k for W2). `results/eels-proof-4ac9c0fd/`.

#### On Nethermind (`bogota-devnet-3` @ `3491aba`)

Recorded 2026-12-09. `nethermind_proof.py`, `results/nethermind-proof/`. No Nethermind build
implements `d44d2fd4`: `master` has no proof frames, and the `bogota-devnet-3` branch follows an
earlier revision (EIPs#12714 @ `040e94a4`). Built from source (`docker build`, image
`pqaa-nethermind:devnet3-3491aba`), on a local spaceneth chain with the EIPs of Nethermind's
`Eip8141Prototype` fork, EIP-8250 off. Two encoding differences, which the script follows: PROOF is
frame mode 4 (3 in `d44d2fd4`), and a plain-nonce payload has no `nonce_keys` field (`d44d2fd4`
reserves an empty list). These proofs do not set `PROOF_COMMIT_FLAG`, so the signature hash
elides them to `[claim, len]` in both.

The same accounts, verifier and LMS keys as on EELS, at the limits EELS derived (p99.99 and worst
case), one account per transaction. The signature hash differs from EELS's, so the signatures do
too. **98 of 98 cases behave as expected:**

- All 90 W1, W2 and W4 transactions are admitted by the pool and included, at both limits,
  including H10/W4 at its worst case (prefix 298,715).
- **Every transaction pays the gas EELS computes**, and every frame's charge matches (proof frame
  = declared limit, VERIFY 4,529, SENDER 3,000).
- **The verifier uses the same gas on both clients, signature by signature (90 of 90).** Nethermind's
  `debug_traceTransaction` gives the gas left when the verifier stops. EELS runs the same verifier
  on the same calldata: a proof frame with the same key and proof and `msg` set to Nethermind's
  signature hash. The entry charge is 3,000 on both.
- The pool refuses the three negative cases (a leaf from another window and a corrupted signature:
  "PROOF frame claim does not hold"; a claim for another nonce: "validation prefix frame reverted")
  and admits the control.
- **The budget is a sum of declared limits.** A prefix of exactly 300,000 is admitted and 300,001
  is refused ("frame transaction validation prefix exceeds the node verification budget"), as is
  W8 (2.34M).

Nethermind's budget is `Eip8141Constants.MaxVerifyGas = 300,000` on this branch, and
`TxPool.FrameTxMaxVerifyGas` raises lower values to it, so a 100k budget cannot be set without a
code change. **"Admitted" above means admitted at Nethermind's 300k, not at the EIP's 100,000.**
Nethermind PR #15762, which would have set the pool default to 100,000, was closed unmerged on
2026-11-10; its description says the 300k default admitted prefixes "that Geth, Reth and Ethrex
refuse". Master still defaults to 300,000 (`TxPoolConfig.DefaultFrameTxMaxVerifyGas`, `9c9ec3a26b`,
checked 2026-12-13). geth refuses an LMS H10/W4 proof-frame transaction at 100k (ethereum-magicians
#204, geth `hegota-devnet-0`). The 100k findings above rest on the declared limits, which both
clients charge identically. Thread post #206 (2026-12-14) reports that the
`ethpandaops/nethermind:hegota-devnet-0` image defaults `TxPool.FrameTxMaxVerifyGas` to 100,000; not
checked here. `eth_sendRawTransaction` took 2.2 ms (median; at most 10.7 ms) for
the 90 measured transactions, round trip (the first transaction sent, the control, took 156 ms), on an Apple-silicon Mac in Docker: an indication, not a benchmark.

#### On geth (`hegota-devnet-0` @ `94a7e8fa45`)

Recorded 2026-12-13. `geth_proof.py`, `results/geth-proof/`. geth in dev mode, built from source,
accounts deployed by genesis. Its encoding is the EELS `forks/bogota` one (PROOF mode 3, empty
`nonce_keys`, the `4ac9c0fd` floor): all 100 transactions are byte-identical to what EELS builds.
**100 of 100 cases behave as expected** [TEST]:

- **Every LMS set is refused at 100k**, at its p99.99 and its worst-case limit (90 transactions,
  plus W8), with "frame validation prefix exceeds gas limit", on the declared limits alone.
- **The boundary is the declared sum:** a prefix of 100,000 is admitted and 100,001 refused.
  geth's `MaxVerifyGas = 100_000` is a constant in `core/txpool/framepool/prefix.go`, with no
  flag or config, so no 300k run was possible [INSP].
- At a 100,000 prefix the three negative cases are refused and the control admitted. The four
  included H5/W2 transactions pay exactly EELS's gas (311,264, floor-bound), with the same frame
  charges and the same verifier gas, signature by signature. Their signatures were picked by
  varying `max_priority_fee_per_gas` until one fitted 94,000: grinding over a fee field, test-only,
  outside PQAA spec §3.3.

### Strategy B on proof frames (EELS `forks/bogota` @ `ab54779a2`; geth `hegota-devnet-0`)

`yul/PqaaProofAccountB.yul` (477 bytes) tests the claim (`LmsProofVerifier`,
`keccak256(pkHash || nonce)`, `D`), where `D` is the version 3 digest of `STRATEGY_B.md`: it leaves
out the fees and every proof frame's claim and declared execution limit. With a signed fee cap, and
a rule that every proof frame targets the stored verifier (exactly once) or a protocol verifier.
Plan: `specs/proof-frame-strategy-b.md`. All [TEST] unless marked; source commits `3506d51`
(account and cases), `6d28d66` (measurement), `a17e78f` (geth).

- **47 of 47 EELS cases as expected** (`results/eels-proof-b/`). The same LMS bytes are included at
  three fees and at three proof limits; at `needed − 1` the transaction is rejected ("proof frame
  claim does not hold") and the same bytes are then included at `needed`, so no leaf is spent. Each
  change after signing is rejected, with a re-signed control included.
- **Declared exactly, W2 mostly fits 100k.** Prefix = the gas the signature needs + VERIFY (6,298,
  against 4,529 under A):

  | LMS | Prefix under B | Share ≤ 100,000 [ARITH] | EELS samples ≤ 100k | Tx gas under B (A at p99.99) |
  |---|---|---|---|---|
  | H5/W1 | 99,885–106,056 | 1.93% | 1/7 | 583,648 (581,600) |
  | H5/W2 | 90,161–98,972 | 89.06% | 7/7 | 313,312 (311,264) |
  | H5/W4 | 156,613–176,638 | 0% | 0/7 | 218,918–238,943 (260,568) |
  | H10/W1 | 103,450–109,057 | 0.018% | 0/8 | 593,888 (591,840) |
  | H10/W2 | 90,799–99,595 | 72.39% | 8/8 | 323,552 (321,504) |
  | H10/W4 | 158,851–170,896 | 0% | 0/8 | 223,716–235,761 (265,443–265,455) |

  The share is a fit of needed gas on chain hashes applied to 200,000 sampled digests. It equals
  what A gets from a 94,000 limit: B does not fit more signatures, but one that does not fit stays
  valid at a higher limit. W4 costs 8–16% less than A at p99.99; W1 and W2 cost 2,048 more (the cap).
- **geth admits them** (`results/geth-proof-b/`): 24/24 as expected, 12/12 included with EELS's
  gas. H5/W2 6/7 and H10/W2 4/8 (other signatures: chain id 1337) admitted and included at exactly
  `needed`; every H5/W4 and H10/W1 sample refused. One H5/W2 signature is refused at prefix 100,001,
  refused at `needed − 1` (at the pool: "proof frame claim does not hold"), then included at exactly
  100,000.
- **Model** [MC]: leaving the proof limit out of `D` keeps `NoDoubleSign`, `Authentic` and
  `ConsumedMonotone` at small bounds (`MaxNonce = 2`, no reorgs; `tla/README.md` §8.1); leaving the
  SENDER limit out, or the cap off, breaks `Authentic` (`9f46d05`).

### LMS claim designs on the 17e50434 claim format (EELS PR #4209)

EIPs #12931 (merged as `17e50434`) lets a claim's key and message each be 32 to 64 bytes. Two
designs are compared:
- **Design D:** the 56-byte LMS public key plus a u64 window is the key.
- **Design A:** today's binding, `keccak256(pkHash || window)`.

Each is measured with the key in storage and in code, at `m` = 32 and 40.

Findings:
- Design D saves exactly 2,048 gas where the floor binds (W1, W2).
- Where execution binds (W4, W8), design D saves 736 gas with the key in code and costs 1,332
  more with it in storage.
- Reading the key from code saves 4,138 to 6,206 gas wherever execution binds, more than the
  choice of design.
- The 40-byte hash costs 512 gas at most.
- 17/17 soundness cases behave as expected.

`eels_claim_key.py`, `yul/LmsClaimVerifier{A,D}.yul`, `yul/PqaaClaimAccount.yul`,
`yul/lms_mem_msg.yul`, `results/eels-claim-key-4209/`. Study: `specs/lms-direct-key-claim.md`.

### Phase 9: master `d2bd6d42`, proof replacement and transaction identity

Report: `docs/phase9-report.md`. All of these run without changing the files above.

- **`yul/PqaaClaimAccountZ.yul`**: `PqaaClaimAccount` with the claim's `msg` written as zeros
  instead of read from `TXPARAM`, which #12958 removed. `HASCLAIM` resolves a zero `msg` to the
  signature hash.
- **`eels_claim_z.py`**: runs on EELS 4209 with `eels-patches/eels-4209-eips12958.patch`, and
  optionally `eels-4209-eips12966.patch`. It covers:
  - cross-profile controls;
  - 24 further negative cases;
  - then the 720-row measurement of `eels_claim_key.py` on `PqaaClaimAccountZ`.

  Results: `results/eels-claim-z-4209-12958[-12966]/`.
- **`txid.py`**: every identity of RLP-M, RLP-74, SSZ-45 and SSZ-45B, from the field definitions,
  using hashlib only. `identity_vectors.py` checks it against the upstream vectors pinned in `upstream/`.
  `--profile SSZ-45R` checks #12845 @ `0bbcebe8`; `floor_12845.py` calculates that revision's floor.
  `--profile SSZ-45T SSZ-45T-8250` checks #12845 @ `c3fefb29` (transaction hash = signature hash; EIP-8141 and
  EIP-8250 vectors). Results: `results/identity-c3fefb29/`. `--profile SSZ-45U SSZ-45U-8250 SSZ-45U-mixed` checks
  #12845 @ `1d62dd5e` (the same vectors, plus its mixed-signatures vector). Results: `results/identity-1d62dd5e/`.
  `--profile SSZ-45U-30041216` checks the vectors of `30041216`, one more. Results: `results/identity-30041216/`.
  The devnet: `devnet/treehash/`. `PQAA_RULES=1d62dd5e` (`rules.py`) builds for that head, with leanSPHINCS of
  lean-sphincs 27c690a (`leansphincs_27c690a.py`, vendored signer in `upstream/lean-sphincs-27c690a/`) and the account's
  40-byte claim msg (`lean_wide.py`, run on EELS by `wide_msg_eels.py`, results `results/wide-msg-eels/`; `build.py` writes
  its init code to `out/PqaaLeanAccountWide.hex`).
  `any_msg.py` is the change for EIPs #13074 (open): a 32-byte hashed leanSPHINCS key with a 40-byte msg. It builds
  `PqaaLeanAccountAnyMsg` and `PqaaClaimAccountRAnyMsg`, run by `any_msg_eels.py`. Results: `results/any-msg-13074/`.
  `treehash_builder.py` builds, checks and sends `PqaaLeanAccount` transactions for the devnet. Results:
  `results/treehash-builder-1d62dd5e/`. It replaced `c3fefb29_builder.py` (`results/c3fefb29-builder/`, now stale).
  `--profile RLP-M2` checks master @ `c1f411a6`; `--controls` breaks its rules one at a time. Results:
  `results/identity-c1f411a6/`.
- **`rules.py`**: the EIP-8141 revision that the claim, floor, recovery, sponsor-sender and replacement harnesses follow.
  The default is `c1f411a6`; `PQAA_RULES=d2bd6d42` reproduces the earlier results. Runs at `c1f411a6`:
  `results/eels-claim-z-c1f411a6/`, `results/phase9-identity-c1f411a6/`, `results/nethermind-c1f411a6/`. EELS needs the four
  patches of `eels-patches/`, in the order `eips12958`, `eips12966`, `eips12919`, `c1f411a6`.
- **`eels_identity_vectors.py`**: checks such a patched EELS against the upstream vectors.
- **`frame_layout_proofs.py`**: Merkle proof sizes for a proof frame's key, message and proof length, under #12845's
  single frame type and two separate types. Results: `results/frame-layout-12845/`.
- **`sponsor_sender.py`**, `geth/pqaa_sponsor_sender_test.go`: recovery of a drained account with the sponsor as the
  sender, on Nethermind and in go-ethereum #36447's pool. Test-only accounts. Results: `results/sponsor-sender/`.
  Under `PQAA_RULES=1d62dd5e` the Nethermind plan uses `yul/RecoveryFixtureSWide.yul` (40-byte leanSPHINCS msgs) and is
  checked against #12845's reference; `sponsor_sender_wide_eels.py` runs that fixture on EELS.
- **`yul/PqaaLeanAccount.yul`** (body in `lean_account.yul`), `lean_account.py` (reference), `lean_account_run.py`,
  `geth/pqaa_lean_account_test.go`: an account whose operational key any sender can rotate with the recovery key's
  signature, on EELS, Nethermind and go-ethereum #36447's pool. Results: `results/lean-account/`.
- **`yul/PqaaClaimAccountR.yul`** (body in `claim_account_r.yul`), `claim_account_r.py` (reference), `claim_account_r_run.py`,
  `geth/pqaa_claim_account_r_test.go`:
  `PqaaFrameAccountR` ported to proof frames, with an LMS operational key (design D) and a rotation any sender can submit with
  a leanSPHINCS recovery key's signature (`docs/sponsor-sent-rotation-lms-alternative.md`). On EELS, Nethermind and go-ethereum
  #36447's pool (test-only variants `PqaaClaimAccountRGeth.yul` and `LmsClaimVerifierDGeth.yul`, for its older claims); under
  `PQAA_RULES=1d62dd5e` a plan checked against #12845's reference. Results: `results/claim-account-r/`.
- **`geth/eips-13025-vouch/`**: the relayed `vouch` of EIPs#13025, with the `ecRecover` rule of #13032, in a patched go-ethereum,
  with a script that fetches geth and runs the tests: ERC-1271 separation holds, a vouch can be replayed on another chain, also
  with the mainnet code of Safe v1.1.1.
- **`ens-multichain-signature/`**: one ENS signature for five chains, through `eth_call` on the deployed registrars: it works with the
  `isValidSignature` message of EIPs#13025 and stops working on the other four chains if the chain ID is added.
- **`geth/eips-13028-deploy/`**: accounts that deploy themselves through the public mempool (EIPs#13028, and #13025 with calls to
  the Keystore), in a patched go-ethereum pool. Tests, measured gas and one gap in the rules.
- **`geth/erc8580-upgrade/`**: the two-phase code upgrade proposed for the Private Policy Keystore (ERC-8580, ERCs#2413), in a
  patched go-ethereum with EIPs#13018's recent roots: a stolen key can finish an upgrade after it was replaced; a delay stops it.
  A key that can only spend can upgrade too, unless upgrades need the approval level of a policy change.
- **`geth/erc8580-erc1271/`**: two ways for an ERC-8580 account to answer ERC-1271 `isValidSignature`, on the same chain, with the
  unchanged ERC-8001 reference implementation as the app. A proof in the signature also works off chain, a proof frame does not. If the
  policy signs the app's hash as it is, a signature can be used as a payment.
- **`claim_signer_eels.py`**: that account with its recovery signer, rust `pqaa-lean sign-claim-r`, and real leanSPHINCS test keys:
  the signed rotation runs on EELS (`e03316df`), or is checked against #12845's reference (`PQAA_RULES=1d62dd5e`). `claim_state.py`
  fetches the state it needs. Results: `results/claim-signer/`; `docs/claim-recovery-signer.md`.
- **`claim_op_signer_eels.py`**: that account with both signers, rust `pqaa claim-sign` (operational) and `pqaa-lean sign-claim-r`
  (recovery), and real keys: two transfers, a rotation, two transfers with the new tree, on EELS or checked against #12845's
  reference. Each proof frame's gas is traced against what the signer fitted its limit to. `claim_tx_vectors.py` writes the
  signature-hash vectors of `rust/src/claim_tx.rs`. Results: `results/claim-op-signer/`; `docs/claim-operational-signer.md`.
- **`commit_reveal.py`**: that account's rotation hidden in EIP-8209's commit-reveal frames, on EELS with a fifth patch of ours,
  `eels-patches/eels-4209-eip8209.patch`. Results: `results/hidden-rotation/`; analysis in `docs/hidden-rotation-study.md`.
- **`eels_composable_verifiers.py`**: EIPs#13055 (`HASCLAIM` in proof frames, protocol verifiers as precompiles), on EELS with
  `eels-patches/eels-4209-eips13055.patch` on top of the four. Return values, zero messages and groups of keys, with the
  `GroupVerifier` of the EIP-8571 draft (`upstream/eip-8571-858ff987/`). Results: `results/eels-composable-verifiers/`.
- **`continuity/run_8585.sh`**: EIP-8585 on EELS `f3ca78c839` with `eels-patches/eels-f3ca78c8-eip8585.patch`. Shows when
  a retired ECDSA key is returned by `ECRECOVER` again. Results: `results/eip8585-codeless/`.
- **`lean_signer_e2e.py`**: that account with its recovery signer, rust `pqaa-lean`, on Nethermind. `lean_state.py` fetches the
  state it needs; `lean_test_signer.py` signs with test keys. With `--final-tag finalized` it runs on `devnet/finality/run.sh`, a
  chain that finalises, and waits for the rotations to become final. Results: `results/lean-signer/`; `docs/lean-recovery-signer.md`.
  Under `PQAA_RULES=1d62dd5e` it makes 27c690a stores (`pqaa-lean --lean-sphincs 27c690a`); no node runs that yet.
  `lean_signer_offline.py` runs the signer with real test keys and no node, under either rules: `results/lean-signer-offline/`.
- **`eels_start_nonce.py`**: which `n0` such a rotation may install, on R's operational path (EELS `52ca492`). Results:
  `results/eels-start-nonce.csv`; analysis in `docs/rotation-start-nonce.md`.
- **`proof_replacement.py`**: the replacement matrix (24 cases, 26 at `c1f411a6`) and the OTS-reuse experiment.
  Results: `results/phase9-identity/`.
- **`phase9_verify_budget.py`, `phase9_limit_search.py`, `phase9_limit_gas.py`**: admission at
  `MAX_VERIFY_GAS`, and the count-before-sign limit search. Results: `results/phase9-gas/`.
- **`nethermind_claim_z.py`**: the claim accounts on Nethermind PR #17051.
  Results: `results/nethermind-claim-z-pr17051/`.

`txid.py` needs a `hashlib` with Keccak-256: run it with the EELS virtualenv's Python. The system
Python 3.9 lacks it.

### Cross-client (Nethermind vs EELS)

`nethermind_run.py send` submitted 19 transactions:

- **10 accepted and included**: W1, W2 and W4, with §3.3 and ground `C`, in blocks 1–10.
- **Strategy B: 4 accepted and included, 2 refused**. On the H5/W2 and H10/W4 B accounts,
  `max_fee` = cap and `max_fee` = cap / 2 were included. `max_fee` = cap + 1 was refused by the
  pool, because the account's cap check reverted its VERIFY frame (`STRATEGY_B.md`).
- **H5/W8 refused by the pool**: with a VERIFY limit of 1.6M it would execute, but the pool
  refused it with `frame transaction validation prefix exceeds the node verification budget`.
  Nethermind's pool budget is 300,000 by default, Nethermind's own choice (EIPs PR #12644, which
  would make it the EIP's value, is still open; the EIP says 100,000, which other clients enforce).
- **Out-of-range `q` refused by the pool**: `frame transaction validation-prefix simulation failed,
  validation prefix frame reverted`.
- **The account named as payer for another sender (M1) refused by the pool**: same error. The
  account's sender check reverts its `VERIFY` frame. With the account **before** that check,
  Nethermind's pool also refused the transaction, but by mempool policy: `SLOAD outside
  tx.sender storage`. EELS, which applies the consensus rules, included it. A builder that does
  not apply Nethermind's validation-prefix rules could therefore have included it.

`nethermind_run.py compare` re-executes the 14 included transactions (10 A, 4 B) in EELS,
byte-identical. All 14 have the same transaction hash, the same gas for each frame and the same
total gas (`results/nethermind/compare.json`). The B account exercises `FRAMEDATACOPY`,
`CHAINID`, `BLOBHASH` and `SIGPARAM` in loops, so this covers opcodes the A account does not use.

`nethermind_run.py negatives` submits every EELS negative case to Nethermind: the 16 strategy-A
cases below and the 33 strategy-B cases. Each case has its own account in the chainspec, with
the same pre-state as on EELS (nonce 2, or 3 for the advanced-nonce replay, and the wrong root
where the case needs it). The script runs the same transaction on EELS from that pre-state.
**All 49 agree with EELS and with the expected outcome** (`results/nethermind/negatives.json`):
- **18 included** (both A boundaries; the B fee variants with the same signature bytes; every
  re-signed B control; the A signature on the A account). Each has the same transaction hash,
  gas per frame and total gas as on EELS.
- **31 refused by the pool**: 29 with `validation prefix frame reverted`, the nonce replay with
  `nonce too low` and the cross-chain replay with `InvalidTxChainId`.

These refusals are mempool admission. Nethermind does not say why a `VERIFY` frame reverted, so
on Nethermind alone the error does not show which check failed. For strategy B the re-signed
controls show that the change to `D` alone is the cause. For strategy A, the cause comes from
EELS. The same transactions offered directly as blocks, skipping the pool, are below.

### Direct block validation (Nethermind Engine API vs EELS; Phase 5)

`nethermind_engine.py` drives a post-merge Nethermind node (`master-71667a0`) through the Engine
API. EELS (`eips/bogota/eip-8141` @ `52ca492`, fork Bogota) executes every block from the same
genesis and supplies all of its header commitments: state root, receipts, bloom, gas used,
block-level access list (EIP-7928) and requests. The script assembles the payload, computes the
block hash and imports it with `engine_newPayloadV5`. The mempool is never involved, so each
answer is a block-validity (consensus) verdict:

- **VALID:** Nethermind computed the same state root, receipts, access list and requests as EELS.
- **INVALID naming the transaction EELS rejected:** EELS and Nethermind both reject it. A transaction EELS
  rejects is still put in the block, whose header commits to the block without it. Agreement
  needs Nethermind to name that transaction (hash and index), and the same payload without it to be
  VALID (the control), so that the header is sound apart from the transaction.
- **Any other INVALID:** the clients disagree, or the harness is wrong. This never happened.
  `selftest` checks that header faults and wrong names are not counted as agreement.

Nethermind does not check the header's slot number (EIP-7843); agreement on it rests on EELS.

The two genesis states agree: an empty block 1 has the same state root and access list on both
clients, and each scenario checks this first. Each scenario runs on a fresh node, because a
node that has seen a block answers "known to be a part of an invalid chain" from its cache,
which the script treats as a failure. Results are in `results/nethermind-engine/`.

| Scenario | Blocks | Result |
|---|---|---|
| `selftest`: the classifier itself; a rejected transaction with one header field made invalid (base fee, timestamp, gas limit, extra data), and synthetic answers naming the wrong transaction | 9 checks | Each is a disagreement; the unchanged block and a two-transaction block agree |
| `negatives`: every EELS negative case (16 A, 33 B), each the only transaction of a block on genesis | 50 | All agree: 18 valid, 31 invalid. Each block verdict matches the Phase 1 mempool verdict for the same transaction |
| `rotation`: every rotation case, one block per transaction; the account's storage (slots 0–5, retired-tree records) and nonce at the end | 43 cases | All agree, including the final authority state |
| `mempool-refused`: sponsors that read state (`SLOAD` of their own storage, `SELFBALANCE`, `NUMBER`, `TIMESTAMP`) and 4 sponsored transactions through 2 paymasters in one block | 9 | All **valid** on EELS and Nethermind. Nethermind's pool refuses them in Phase 1's controlled runs (validation-prefix rules, one pending transaction per paymaster with code): **mempool policy, not consensus** |
| `verify-effects`: `VERIFY` code with `SSTORE`, `TSTORE`, `LOG0`, a `CALL` with value, `CREATE`, `CREATE2` or `SELFDESTRUCT` before `APPROVE`; controls: `APPROVE` only, a `CALL` without value, and a `CALL` or `DELEGATECALL` into a storage writer | 12 | The 7 side effects make the transaction invalid on EELS and Nethermind; the controls are valid, and nothing is written (the inner call into the writer fails under the static context). The pool also refuses a value-free `CALL` to another account, which is consensus-valid |
| `same-block`: a rotation and operations in one block: the retired tree right after its rotation, two rotations with equal or increasing recovery leaves, a rotation back to a retired tree | 9 steps | All agree: the retired tree is refused in the rotation's own block, the second rotation on the same recovery leaf is refused, and a rotation back to a retired tree is included with its rotate frame failing (the account keeps T1) |
| `reorg`: a rotation (T0 → T1) orphaned by a 2-block reorg; nonce restoration; orphaned signatures on other branches; finality | 23 steps | All agree. At every head (checked to be `latest`) the account's operational key, `n0`, recovery floor and nonce are the same on EELS and Nethermind. The orphaned rotation's bytes are invalid where nonce 2 is used and **valid again** on a branch where it is open, and the T1 signature with them. Nethermind puts the orphaned rotation back in its own pool within about a second (not the T1 transaction, invalid there). A head that conflicts with the finalized block is refused (`-38002`), but a consensus client that moves finality backwards is followed |
| `exhaustion`: T0's last window (nonce 7), the window past the tree (nonce 8), a recovery rotation; the recovery tree's last leaf with the floor at 31 | 10 steps | All agree: no T0 signature is admissible at nonce 8, the rotation moves the account on; after the recovery tree's last leaf, no further rotation is possible |
| `replacement`: fee variants of one nonce (each its own leaf) | 5 steps | Consensus: a block with two variants is invalid, either alone is valid. Mempool: v2 (priority and max fee doubled) replaces v1, a +1 wei bump is refused, and Nethermind's own builder includes v2 only |
| `rust-signer`: `pqaa` stores (T0, T1, T1b, recovery R; new for each run directory) sign every transaction, through a rotation, a reorg that orphans it, retransmission, a reorg that moves the rotation to nonce 3, and fee variants | 21 steps | All agree. Asked again after the reorg, the recovery store returns the same leaf and bytes, and they are valid again. After the rotation moves to nonce 3, T1's `key.json` `n0` (3) no longer matches the account's (4), so its signature is rejected: **liveness**, fixed by rotating to a key made with `n0` = 4 (T1b). No store uses a leaf twice |

What the scenarios show beyond the mempool runs:

- **Orphaned signatures stay valid** wherever their nonce is open (`reorg`, `rust-signer`), and
  Nethermind re-offers an orphaned rotation that is still valid from its own pool.
- **Finality is the consensus client's** (`reorg`): the execution client refuses a head that
  conflicts with the finalized block it is told, but accepts a finalized block that moves
  backwards. AP5 after finality rests on A-FFG.

Not covered: a second frame-transaction client. As of 2026-12-05, Besu PR #11305 (frame
transactions behind a Bogota milestone, block validation only) and #11737 (frame receipts) were
closed without merging, Erigon issue #24108 was closed, geth has a third-party proof of concept
(`sm-stack/eip8141-poc`), and no reth branch was found.

### Strategy B: fee-agnostic digest (EELS)

`yul/PqaaFrameAccountB.yul` verifies the signature over a digest `D` that leaves out the fees,
and requires `max_fee` ≤ a cap committed as its VERIFY frame's data. One leaf then serves every
fee variant. The specification, the field-by-field rationale and the evidence are in
[`STRATEGY_B.md`](STRATEGY_B.md). In brief:
- `eels_strategy_b.py` runs 33 cases (`results/eels-strategy-b-negative.csv`). The same
  signature is included at three fee settings. Ten changes made after signing are each
  rejected, and each one's re-signed control is included. The cap, the leaf range, domain
  separation in both directions and cross-account replay are also covered.
- VERIFY costs about **1,300 gas more** than strategy A for two frames, plus **340 gas per
  extra frame** and about **0.36 gas per data byte** (`results/eels-strategy-b.csv`,
  `results/eels-strategy-b-scaling.csv`).
- `pqaa frame-sign --strategy b` (Rust) signs transactions that EELS includes. Four fee
  variants used one leaf (below).

### Rotation (EELS and Nethermind)

`yul/PqaaFrameAccountR.yul` adds a recovery LMS tree that can install a new operational tree.
The specification, the reason for each rule and the evidence are in
[`ROTATION.md`](ROTATION.md). In brief:
- **Rules.** A VERIFY frame whose data is a signed recovery tag verifies against the recovery
  tree, at any leaf at or above the account's recovery floor. It must be frame 0, and the last
  frame a SENDER frame calling the account's `rotate(key, root)`, with at most a sponsor's VERIFY
  frame in between (so a drained account can still recover). `rotate` checks frame 0,
  refuses a retired, current or recovery tree, installs the new tree from the
  next nonce, and raises the floor past the recovery leaf used.
- **EELS.** `eels_rotation.py` runs 45 cases, several transactions each in one block
  (`results/eels-rotation.csv`). They cover a full lifecycle (operate, rotate, refuse the old
  tree, rotate again), who can rotate, that recovery authorises a rotation and nothing else,
  the recovery floor, an operational key racing four rotations (one recovery leaf since G5
  option 3), the 64-byte recovery frame and the old 32-byte one refused, a drained account recovering
  through a sponsor, what `rotate` accepts, and the operational window after a rotation.
- **Nethermind.** `nethermind_run.py rotation` sends the same 45 cases, 68 transactions. Every
  outcome, frame status, execution and state gas, `Rotated` event, and the account's storage
  and nonce afterwards equal EELS (`results/nethermind/rotation.json`).
- **Strategy B.** `yul/PqaaFrameAccountRB.yul` puts strategy B on the operational path
  (VERIFY data = the fee cap, signature over `D`) and R's recovery path (VERIFY data =
  `RECOVERY_TAG ‖ cap`, signature over `Drec`, G5 option 3). With `D` v2 it takes EOA,
  `SigSponsor` and `P256Sponsor` sponsorship on both paths.
  `eels_rotation_b.py`: 43 cases; Nethermind (`rotation --strategy b`): the same 43, 55
  transactions, identical. +2,230 gas over `PqaaFrameAccountB` per operational VERIFY.
- **Cost.** The operational VERIFY costs **2,240 gas** more than `PqaaFrameAccount` (reading
  `n₀`). A rotation's SENDER frame uses 57,926 execution gas (the slots it reads are already
  warm: the recovery VERIFY read them for `Drec` and the G5-R prechecks), plus 293,760 state gas the first
  time (three new slots) and 97,920 after (`results/eels-rotation-gas.csv`).

### Negative cases (EELS)

`eels_run.py --negative-only` writes `results/eels-negative.csv`. It uses H5/W2 at account
nonce 2, so the admissible leaves are `[8, 12)`.

**Included:** both boundaries, `q = 8` and `q = 11`.

**Rejected by the protocol:**
- the nonce-2 transaction replayed at account nonce 3 (`NONCE_MISMATCH_TOO_LOW`);
- a transaction signed for chain 2 run on chain 1 (`INVALID_CHAINID`).

**Rejected by the account's `VERIFY` frame** (`TYPE_6_INVALID_FRAME_EXECUTION`):
- `q = 7` and `q = 12`;
- a flipped bit in a chain value, the randomiser or the authentication path;
- one trailing byte, and one truncated byte, each with the committed length adjusted to match;
- a wrong root in storage;
- a valid signature from another tree with the same parameters;
- account A's signature bytes replayed by account B, which holds the same key (the sender is
  in the signed hash);
- a `VERIFY` limit of 50,000;
- the account named as payer (`APPROVE_PAYMENT`, frame target ≠ sender) for another sender
  holding the same key (M1). Before the sender check, EELS **included** this transaction.

All of these cases, and the strategy-B cases, also run on Nethermind with the same outcome
(see Cross-client above).

### Rust signer end to end (EELS)

`rust_signer_e2e.py` creates an H5/W2 frame key with `pqaa keygen --frame-k 4`. It signs every
transaction with `pqaa frame-sign --tx`, checks that `pqaa frame-hash` equals the hash EELS
asks the signer for, and has EELS execute the result. The rows in
`results/rust-signer-e2e.json` are:

| Step | Leaf | Outcome |
|---|---|---|
| nonce 0 | 0 | included |
| nonce 1, four fee variants | 4, 5, 6, 7 | each included (each run alone at account nonce 1) |
| nonce 1, fifth variant | none | refused by the signer: window `[4, 8)` used up |
| nonce 1, retry of variant 2 | 6 (`reused`, identical bytes) | included |
| nonce 2 | 8 | included |
| a reorg back to nonce 1: a new variant | none | refused by the signer (`next = 9`) |
| a reorg back to nonce 1: retransmit variant 0 | 4 (`reused`) | included |
| `frame-sync --account-nonce 5 --skip-windows 2` | `next = 20`, 11 burnt | |
| nonce 3 after the sync | none | refused by the signer |
| nonce 5 | 20 | included |
| strategy B key: nonce 1, four fee variants (cap … cap − 3·10¹⁵) | 4, `reused` ×3, identical bytes | each included |
| strategy B: `maxFee` = cap + 1 | none | refused by the signer |
| strategy B: nonce 2 | 8 | included |
| rotation: T0 nonce 1, recovery key `--recovery-floor 0 --retiring-key <T0>` rotation at nonce 2 (`Drec` = `frame/recovery_digest.py`), T1 (`--frame-n0 3`) nonce 3, one block | 4, 0, 0 | each included; the account ends with T1, `n₀ = 3`, recovery floor 1 |
| rotation: the recovery key without `--recovery-floor`, the operational key with it, the recovery key on a payment, on a rotation followed by another frame, on the old 32-byte recovery frame, or with `maxFee` above the cap | none | refused by the signer |
| rotation: a fee variant, the same rotation at nonce 7, then a retry of the first (G5 option 3) | 0, 0, 0 (`reused`, identical bytes) | |
| `frame-sync --recovery-floor 5 --skip-leaves 4` on the recovery key | `next = 5`, 4 burnt | |
| rotation: the account drained (balance 0), a sponsored rotation T1 → T2 at nonce 4 (`--recovery-floor 1`) | 5 | included, frames `[1, 1, 1]`; the account ends with T2, `n₀ = 5`, recovery floor 6 |
| `PqaaFrameAccountRB`: T0 `--strategy b` nonce 1, recovery rotation nonce 2, T1 `--strategy b` nonce 3, one block | 4, 0, 0 | each included; `sigHash` = `D` (operational), `recoveryDigest` = `Drec` (rotation) |
| `PqaaFrameAccountRB`: a fee variant of T0's nonce 1 (half the cap, another priority fee) | 4 (`reused`, identical bytes) | |
| `PqaaFrameAccountRB`: a cap equal to the recovery tag (an ordinary 32-byte cap since G5 option 3) | 8 | signed |
| rotation: an EOA sponsor (no code, secp256k1 entry 1 signed in Python) pays for the rotation T2 → T3 at nonce 5 (`--recovery-floor 6`) and T3's first transaction at nonce 6, one block; `pqaa frame-hash` = EELS for both | 6, 0 | each included; the account ends with T3, `n₀ = 6`, recovery floor 7, three retired trees |

The rust tests check the signature hash against EELS directly (`frame/sighash_vectors.py` writes
`rust/tests/data/frame_sighash.json`; `rust/tests/frame_sighash.rs`).

## Reproduce

```sh
python3 frame/build.py                       # solc 0.8.30 --strict-assembly; writes frame/out, contracts/test/vectors/lms-mem-harness.hex
(cd contracts && forge test --match-contract LmsMemDifferential)

git clone -b eips/bogota/eip-8141 https://github.com/ethereum/execution-specs eels   # @ 52ca492
(cd eels && uvx uv@latest sync)              # EELS needs uv >= 0.13.4
eels/.venv/bin/python frame/eels_run.py      # writes frame/results/eels-*.csv
eels/.venv/bin/python frame/eels_proof.py --n24 --results DIR   # SHA-256/192 LMS, test-only (results/eels-proof-n24-4ac9c0fd/)
<eels PR #4175>/.venv/bin/python frame/eels_leansphincs.py --results DIR   # one leanSPHINCS transaction at EIP-8141 2a8d5a46 (results/eels-leansphincs-4175/)
eels/.venv/bin/python frame/eels_run.py --negative-only   # admissibility and replay cases only
eels/.venv/bin/python frame/sighash_vectors.py   # EELS signature-hash vectors for rust/tests
(cd rust && cargo build --release)
eels/.venv/bin/python frame/eels_strategy_b.py   # writes frame/results/eels-strategy-b*.csv
eels/.venv/bin/python frame/strategy_b_vectors.py   # strategy B digest vectors for rust/tests
eels/.venv/bin/python frame/eels_rotation.py   # writes frame/results/eels-rotation*.csv
eels/.venv/bin/python frame/nethermind_engine.py chainspec --run-dir RUN   # needs rust/target/release/pqaa; prints the docker command
# for each scenario (selftest negatives rotation mempool-refused verify-effects same-block reorg exhaustion replacement rust-signer),
# start a FRESH node with the printed command, then:
eels/.venv/bin/python frame/nethermind_engine.py SCENARIO --run-dir RUN   # writes frame/results/nethermind-engine/SCENARIO.json
# rust-signer needs unused pqaa stores: for a second run, delete RUN/rust and run chainspec again
eels/.venv/bin/python frame/eels_phase5_review.py   # 18 adversarial cases of the Phase 5 review (docs/phase5-review-findings.md)
eels/.venv/bin/python frame/eels_phase8_s1.py   # S1 on all four accounts and S1b on B and RB (both fixed)
eels/.venv/bin/python frame/eels_phase8_g5.py   # G5 (fixed, option 3: Drec): 32 lost races cost one recovery leaf; negative cases with controls
eels/.venv/bin/python frame/eels_phase8_g5_replay.py   # G5-R reproduction (fixed): a failing rotation refused at every nonce
eels/.venv/bin/python frame/eels_phase8_g5r.py   # G5-R fix: each recovery-VERIFY precheck at its boundary, R and RB, with controls
eels/.venv/bin/python frame/recovery_digest_vectors.py   # Drec vectors for rust/tests (frame/recovery_digest.py)
eels/.venv/bin/python frame/nethermind_g5.py chainspec --spaceneth SPACENETH --out DIR   # then cases, and race on a node without mining; writes only to DIR
eels/.venv/bin/python frame/eels_window.py     # AP3: the Yul range check against W; writes frame/results/eels-window.csv (committed at EELS 52ca492: run it in a disposable worktree)
eels/.venv/bin/python frame/eels_rotation_b.py   # PqaaFrameAccountRB; writes frame/results/eels-rotation-b*.csv
eels/.venv/bin/python frame/rust_signer_e2e.py   # writes frame/results/rust-signer-e2e.json
eels/.venv/bin/python frame/eels_measure.py --results DIR   # eight rotations in a row: gas and storage (docs/phase6-measurements.md §3.4)

git clone -b forks/bogota https://github.com/ethereum/execution-specs eels-bogota   # @ cd005b050 (EIP-8141 d44d2fd4)
(cd eels-bogota && uvx uv@latest sync)
eels-bogota/.venv/bin/python frame/eels_proof.py --results DIR   # LMS under proof frames; writes DIR/eels-proof-*.csv
eels-bogota/.venv/bin/python frame/strategy_b_proof.py   # v3 digest self-test (strategy B on proof frames)
eels-bogota/.venv/bin/python frame/eels_proof_b.py --results DIR   # strategy B on proof frames: cases (DIR/eels-proof-b-cases.csv)
eels-bogota/.venv/bin/python frame/eels_proof_b.py --measure --results DIR   # prefixes, B vs A (DIR/eels-proof-b-prefix.csv)
eels-bogota/.venv/bin/python frame/geth_proof_b.py genesis --dev-genesis DEV --run-dir DIR   # then init and start geth as printed
eels-bogota/.venv/bin/python frame/geth_proof_b.py run --run-dir DIR   # DIR/geth-proof-b.json
git clone -b bogota-devnet-3 https://github.com/NethermindEth/nethermind nm-devnet3   # @ 3491aba
(cd nm-devnet3 && docker build --build-arg COMMIT_HASH=3491aba -t pqaa-nethermind:devnet3-3491aba .)
eels-bogota/.venv/bin/python frame/nethermind_proof.py chainspec --spaceneth nm-devnet3/src/Nethermind/Chains/spaceneth.json --run-dir DIR
# run the printed docker command (a fresh node: every case uses its account's nonce), then:
eels-bogota/.venv/bin/python frame/nethermind_proof.py run --run-dir DIR   # writes DIR/nethermind-proof.json

git clone -b feat/frames-40-byte-sig-hash https://github.com/spencer-tb/execution-specs eels-4209   # @ 23830a199 (EELS PR #4209, EIPs #12931)
(cd eels-4209 && uvx uv@latest sync)
eels-4209/.venv/bin/python frame/eels_claim_key.py --results DIR   # claim designs A and D (results/eels-claim-key-4209/)
python3 -I frame/claim_key_summary.py DIR

git clone https://github.com/NethermindEth/nethermind   # @ 71667a0, for Chains/spaceneth.json
eels/.venv/bin/python frame/nethermind_run.py chainspec --spaceneth nethermind/src/Nethermind/Chains/spaceneth.json
# run the printed docker command (on macOS, mount a copy of the chainspec from outside ~/Documents)
eels/.venv/bin/python frame/nethermind_run.py send
eels/.venv/bin/python frame/nethermind_run.py compare
eels/.venv/bin/python frame/nethermind_run.py negatives   # every EELS negative case, one account each
eels/.venv/bin/python frame/nethermind_run.py rotation    # every rotation case, one account each
eels/.venv/bin/python frame/nethermind_run.py rotation --strategy b   # PqaaFrameAccountRB, same comparison
eels/.venv/bin/python frame/nethermind_run.py sponsor-state   # contract sponsors that read state: refused by the pool
eels/.venv/bin/python frame/nethermind_run.py sponsor-sig     # a contract sponsor that checks a signature: works
# on a fresh node started with --Mining.Enabled false (same chainspec):
eels/.venv/bin/python frame/nethermind_run.py sponsor-cap # one pending tx per contract paymaster; EOA sponsor not capped
```

## Caveats

- The account is a minimal validation path written for measurement, not a deployable wallet.
  Its overhead (two cold `SLOAD`s, the `SIGDATACOPY`, the `TXPARAM`, `FRAMEPARAM` and `SIGPARAM`
  checks, and `APPROVE`) is included in every number above.
- Gas is from EELS (the executable specification) and one client, Nethermind, at the commits above. EIP-8141 is a Draft,
  and gas constants may change.
- The Nethermind chain enables Nethermind's `Eip8141Prototype` set (Amsterdam + EIP-8141), not
  `FramesDevnet1` (which adds EIP-8250 keyed nonces, EIP-8272 and EIP-7906). The transactions
  carry no nonce keys.
- **EIP-8141 revisions after `dc5d5fa6`** (update, 2026-12-08). EELS `52ca492` and Nethermind
  `master-71667a0` implement EIP-8141 at `dc5d5fa6`, and every result here is at that revision.
  EIP-8141 master is now `d44d2fd4`:
  - `7188434f` replaces the signature list with proof frames and removes `SIGDATACOPY` and
    `SIGPARAM`. The accounts here use both, so they do not run on it as written.
  - `6eb8de50` removes `PROOF_COMMIT_FLAG`.
  - `d44d2fd4` reserves an empty `nonce_keys` list for EIP-8250.

  As of 2026-12-09 master is `8f987970`. `1f9cc159` specifies leanSPHINCS by its leanVM crate;
  #12867 (verifier-defined claims) was merged and reverted. Neither affects anything here.
  As of 2026-12-13 master is `2a8d5a46`: `4ac9c0fd` changes the floor (re-run above) and `2a8d5a46`
  changes leanSPHINCS (21,200 gas, 5,682-byte proof). One leanSPHINCS transaction is measured for
  comparison (`results/eels-leansphincs-4175/`: 385,056 gas, set by the floor).
  As of 2026-12-19 master is `d2bd6d42`. Its claim format and signature hash differ, so
  `PqaaProofAccount` and `LmsProofVerifier` do not run on it as written; the claim accounts above do
  (`results/eels-claim-z-4209-12958-12966/`).
  As of 2026-12-21 master is `9d3f9505`. leanSPHINCS moves to lean-sphincs `27c690a` (#12932):
  40-byte key and message, 6,772-byte signature, 23,500 gas. The 5,646-byte and 21,200-gas figures
  in this file and in `results/` belong to the revisions they name. Under `PQAA_RULES=1d62dd5e` the
  #12845 devnet builder, `lean_account_run.py`, `lean_signer_e2e.py` and `nethermind_proof_floor.py` sign with
  the new parameters (`leansphincs_27c690a.py`). The last has no client to run on: its plan is in
  `results/nethermind-proof-floor-1d62dd5e/` [ARITH]. `nethermind_recovery_floor.py` also signs 27c690a and has no
  client to run on: its plan passes #12845's reference, with LMS checked by RFC 8554
  (`results/nethermind-recovery-floor-1d62dd5e/`) [ARITH]. `eels_leansphincs.py` stays on the old revisions and refuses
  `1d62dd5e`. `sponsor_sender.py` signs 27c690a with its own
  fixture, `RecoveryFixtureSWide`, and has no client to run on: its plan passes #12845's reference, and the fixture
  runs on EELS (`results/sponsor-sender/`). `phase9_floor_12919.py` adds master `9d3f9505`'s leanSPHINCS floor
  [ARITH]: 344,616 gas for the transfer, against 289,800 at `cb3cde07`.
  Later on 2026-12-21 EIP-8141 is at `19ca3abf`: #13001 lifts #12946's `SELFDESTRUCT` ban. No harness
  here relied on the ban. `verify-effects`'s `SELFDESTRUCT` case runs in `VERIFY`, a static context,
  where it halts with or without the ban (not re-run). No account here is created in its own frame
  transaction or can execute `SELFDESTRUCT`, so the replay the ban closed does not reach them
  (`docs/threat-model.md` T16).

  EELS `forks/bogota` implements proof frames. Only the LMS gas measurement has been run on it
  ([LMS under proof frames](#lms-under-proof-frames-eels-forksbogota-eip-8141-d44d2fd4)). Under EIP-8250
  keyed nonces (Nethermind's `FramesDevnet1`), the range check and strategy B's `D` would need
  the account to refuse non-empty `nonce_keys`, and none of these accounts does. None can yet:
  the count of nonce keys is `TXPARAM(0x0D)`, which only EIP-8250 defines. On EIP-8141 alone
  that `param` is undefined and halts, which would invalidate every transaction. Until EIP-8250
  is active the protocol requires `nonce_keys` to be empty, so no check is needed
  (`docs/stateful-signer-security.md` §2.1, `docs/threat-model.md` T16).
- Grinding (`grind = 256`) is not allowed by PQAA spec §3.3 today. It would need a spec change and
  a security review.
