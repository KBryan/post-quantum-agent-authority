# Strategy B: a fee-agnostic digest for PQAA frame transactions (v1)

Under strategy A, the LMS signature covers EIP-8141's canonical signature hash. That hash
commits to `max_fee` and `max_priority_fee_per_gas`, so every fee bump is a new message and costs
a new one-time leaf: at most `K` variants per nonce.

Under strategy B, the account verifies the signature over a digest `D` that leaves the fees out.
It enforces a fee cap the signer committed to instead. One leaf then serves every fee variant
of a nonce. The account is `yul/PqaaFrameAccountB.yul`, and the docs call this strategy B
(`docs/stateful-signer-security.md` §7, `tla/FrameSigner.tla` `FS_Safe_B`).

This is a research artifact: not audited, and not part of any standard.

## The digest

`D` is `keccak256` over a sequence of 32-byte big-endian words:

| # | Word | Source on chain |
|---|---|---|
| 1 | `TAG = keccak256("PQAA frame transaction, fee-agnostic digest, v1")` | constant |
| 2 | chain id | `CHAINID` |
| 3 | sender (left-padded) | `TXPARAM(0x02)` |
| 4 | nonce | `TXPARAM(0x01)` |
| 5 | `F`, the number of frames | `TXPARAM(0x09)` |
| | for each frame: `mode`, `flags`, resolved target, execution gas limit, state gas limit, `value`, `keccak256(data)` | `FRAMEPARAM` 0x02, 0x03, 0x00, 0x01, 0x09, 0x08; `FRAMEDATACOPY` |
| | `S`, the number of signature entries | `TXPARAM(0x0B)` |
| | for each entry: `scheme`, `msg` (0 if empty), signature length | `SIGPARAM` 0x01, 0x02, 0x03 |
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
- The raw signature bytes of every entry. Only their length is in `D`, which fixes what the
  payer is charged for them. The canonical hash leaves out the bytes of empty-`msg` entries in
  the same way. Entry 0 is the account's own signature and cannot commit to itself.

**Resolved values.** `D` holds the resolved target: an empty target is the sender. On chain the
empty form and the explicit form are the same frame, and no opcode can tell them apart. The
same holds for an empty `msg` and an all-zero `msg`: `SIGPARAM` returns 0 for both. Every
on-chain reader therefore sees those pairs as equal, and so does `D`. The canonical hash does
not.

**Version 1 refuses protocol-validated entries** (`scheme ≠ 0`). Their resolved signer is known
only after they are signed, and a digest a wallet cannot compute before signing is useless.
Supporting them would mean committing to the entry's `signer` field, which `SIGPARAM` does not
expose.

## Why each field is there

| Field | Leaving it out lets a relayer… |
|---|---|
| chain id, sender, nonce | replay a signature on another chain, another account holding the same key, or another nonce. The range check alone does not stop that |
| frames: target, value, data | redirect, inflate or rewrite what the transaction does |
| frames: gas limits | starve the `SENDER` frames: the transaction is included, execution fails, the nonce is consumed and fees are charged |
| frames: mode, flags, count, order | change who pays, add or drop frames, or move approvals (`FS_Bug_B_NoFrames`) |
| signature entries: count, scheme, msg, length | add entries that change the payer's cost or the verification work |
| blob hashes | attach blobs that the payer pays for |
| cap (VERIFY data), and the cap check | charge any fee (`FS_Bug_B_NoCap`) |

## Evidence

| Claim | Evidence |
|---|---|
| The Yul encoder computes the same `D` as `strategy_b.py` | [TEST] EELS: every included strategy-B transaction (45 measured, 14 in the case table) verifies a signature over the reference `D` |
| The Rust encoder (`FrameTx::fee_agnostic_digest`) computes the same `D` as `strategy_b.py` | [TEST] 14 vectors from `strategy_b_vectors.py` (`rust/tests/frame_strategy_b.rs`) |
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

VERIFY gas, EELS, from `results/eels-strategy-b.csv` and `results/eels-strategy-b-scaling.csv`:
- **About +1,300 gas over strategy A** for a two-frame transaction: 1,301–1,307 across H5/H10 ×
  W1/W2/W4. This comes from a joint fit with a shared per-hash slope (266.6–267.1 gas per hash,
  maximum residual 29).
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
- Protocol-validated signature entries are not supported (see above). A sponsored transaction
  can therefore use only a sponsor without a signature entry: not an EOA sponsor and not
  `SigSponsor` (`ROTATION.md`, "Strategy B"). `D` would need to commit to each such entry's
  resolved signer, which for secp256k1 and P256 is known before signing: the entry's `signer`
  field, or the sender if it is empty.
- The rotation-capable variant is `PqaaFrameAccountRB` (`ROTATION.md`, "Strategy B"). It shares
  this digest through `yul/fee_agnostic_digest.yul`.
- Mempool replacement of a strategy-B transaction is not tested on Nethermind: the dev chain
  seals each transaction immediately.
