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
3. Requires signature entry 0 to be `ARBITRARY` over the canonical signature hash.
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

### Cross-client (Nethermind vs EELS)

`nethermind_run.py send` submitted 19 transactions:

- **10 accepted and included**: W1, W2 and W4, with §3.3 and ground `C`, in blocks 1–10.
- **Strategy B: 4 accepted and included, 2 refused**. On the H5/W2 and H10/W4 B accounts,
  `max_fee` = cap and `max_fee` = cap / 2 were included. `max_fee` = cap + 1 was refused by the
  pool, because the account's cap check reverted its VERIFY frame (`STRATEGY_B.md`).
- **H5/W8 refused by the pool**: with a VERIFY limit of 1.6M it would execute, but the pool
  refused it with `frame transaction validation prefix exceeds the node verification budget`.
  Nethermind's `MAX_VERIFY_GAS` is 300,000, following EIPs PR #12644, which is still open.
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
EELS. Inclusion of an invalid transaction by a builder that skips the pool is not tested.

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
- **EELS.** `eels_rotation.py` runs 43 cases, several transactions each in one block
  (`results/eels-rotation.csv`). They cover a full lifecycle (operate, rotate, refuse the old
  tree, rotate again), who can rotate, that recovery authorises a rotation and nothing else,
  the recovery floor, an operational key racing four rotations, a drained account recovering
  through a sponsor, what `rotate` accepts, and the operational window after a rotation.
- **Nethermind.** `nethermind_run.py rotation` sends the same 43 cases, 66 transactions. Every
  outcome, frame status, execution and state gas, `Rotated` event, and the account's storage
  and nonce afterwards equal EELS (`results/nethermind/rotation.json`).
- **Strategy B.** `yul/PqaaFrameAccountRB.yul` puts strategy B on the operational path
  (VERIFY data = the fee cap, signature over `D`) and keeps the recovery path on the canonical
  hash. With `D` v2 it takes EOA, `SigSponsor` and `P256Sponsor` sponsorship on both paths.
  `eels_rotation_b.py`: 42 cases; Nethermind (`rotation --strategy b`): the same 42, 54
  transactions, identical. +2,309 gas over `PqaaFrameAccountB` per operational VERIFY.
- **Cost.** The operational VERIFY costs **2,214 gas** more than `PqaaFrameAccount` (reading
  `n₀`). A rotation's SENDER frame uses 63,776 execution gas, plus 293,760 state gas the first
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
| `frame-sync --account-nonce 5` | `next = 20`, 11 burnt | |
| nonce 3 after the sync | none | refused by the signer |
| nonce 5 | 20 | included |
| strategy B key: nonce 1, four fee variants (cap … cap − 3·10¹⁵) | 4, `reused` ×3, identical bytes | each included |
| strategy B: `maxFee` = cap + 1 | none | refused by the signer |
| strategy B: nonce 2 | 8 | included |
| rotation: T0 nonce 1, recovery key `--recovery-floor 0` rotation at nonce 2, T1 (`--frame-n0 3`) nonce 3, one block | 4, 0, 0 | each included; the account ends with T1, `n₀ = 3`, recovery floor 1 |
| rotation: the recovery key without `--recovery-floor`, the operational key with it, the recovery key on a payment or on a rotation followed by another frame | none | refused by the signer |
| rotation: a fee variant, then a retry of the first | 1, then 0 (`reused`) | |
| `frame-sync --recovery-floor 5` on the recovery key | `next = 5`, 3 burnt | |
| rotation: the account drained (balance 0), a sponsored rotation T1 → T2 at nonce 4 (`--recovery-floor 1`) | 5 | included, frames `[1, 1, 1]`; the account ends with T2, `n₀ = 5`, recovery floor 6 |
| `PqaaFrameAccountRB`: T0 `--strategy b` nonce 1, recovery rotation nonce 2, T1 `--strategy b` nonce 3, one block | 4, 0, 0 | each included; `sigHash` = `D` (operational) or the canonical hash (rotation) |
| `PqaaFrameAccountRB`: a fee variant of T0's nonce 1 (half the cap, another priority fee) | 4 (`reused`, identical bytes) | |
| `PqaaFrameAccountRB`: a cap equal to the recovery tag | none | refused by the signer |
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
eels/.venv/bin/python frame/eels_run.py --negative-only   # admissibility and replay cases only
eels/.venv/bin/python frame/sighash_vectors.py   # EELS signature-hash vectors for rust/tests
(cd rust && cargo build --release)
eels/.venv/bin/python frame/eels_strategy_b.py   # writes frame/results/eels-strategy-b*.csv
eels/.venv/bin/python frame/strategy_b_vectors.py   # strategy B digest vectors for rust/tests
eels/.venv/bin/python frame/eels_rotation.py   # writes frame/results/eels-rotation*.csv
eels/.venv/bin/python frame/eels_rotation_b.py   # PqaaFrameAccountRB; writes frame/results/eels-rotation-b*.csv
eels/.venv/bin/python frame/rust_signer_e2e.py   # writes frame/results/rust-signer-e2e.json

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
- Gas for both clients is from one implementation each, at the commits above. EIP-8141 is a Draft,
  and gas constants may change.
- The Nethermind chain enables Nethermind's `Eip8141Prototype` set (Amsterdam + EIP-8141), not
  `FramesDevnet1` (which adds EIP-8250 keyed nonces, EIP-8272 and EIP-7906). The transactions
  carry no nonce keys.
- Grinding (`grind = 256`) is not allowed by PQAA spec §3.3 today. It would need a spec change and
  a security review.
