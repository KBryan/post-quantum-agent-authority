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
`contracts/src`: it has no execution path, grants or key rotation, and it is not audited. In a
`VERIFY` frame it does the following:

1. Requires `CALLER` to be the frame entry point and the frame mode to be `VERIFY`.
2. Requires signature entry 0 to be `ARBITRARY` over the canonical signature hash.
3. Copies the signature into memory with `SIGDATACOPY`.
4. Loads the LMS public key from storage (two cold `SLOAD`s).
5. Verifies the signature over `TXPARAM(0x08)`.
6. Binds the leaf to the nonce, rejecting any `q` outside `[K·nonce, K·nonce + K)` with `K = 4`.
7. Calls `APPROVE` with the frame's allowed scope.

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
| H5/W1 | 8,688 | 99,350 (96,839–101,096) | 93,819 (92,819–94,703) | 575,082 | calldata floor |
| H10/W1 | 8,848 | 101,857 (97,305–105,819) | 96,316 (94,620–97,038) | 585,322 | calldata floor |
| H5/W2 | 4,464 | 91,304 (86,863–97,231) | 81,235 (79,624–82,858) | 304,746 | calldata floor |
| H10/W2 | 4,624 | 92,862 (86,745–96,372) | 83,751 (81,939–85,173) | 314,986 | calldata floor |
| H5/W4 | 2,352 | 159,144 (147,678–175,728) | 131,109 (127,683–131,703) | 187k–235k | execution |
| H10/W4 | 2,512 | 160,028 (150,006–174,066) | 134,496 (122,001–138,006) | 184k–236k | execution |
| H5/W8 | 1,296 | over the 290k limit (rejected) | over the 290k limit (rejected) | n/a | n/a |

VERIFY gas is linear in the number of chain hashes. A fit per row gives **≈ 267 gas per hash**
(266.7–267.2, maximum residual 27 gas), plus a fixed part. The fixed part covers the account's own
work and the per-chain bookkeeping: 37.2k at H5/W2, 39.5k at H10/W2, 23.5k at H5/W4 and 25.9k at
H10/W4.

What a transaction pays is `max(intrinsic + frame gas, calldata floor)` (EIP-7976). The floor
charges 64 gas per signature byte, because canonical-hash signature bytes are priced as non-zero.
At W1 and W2 the floor binds, so verification cost does not change the price. **At Amsterdam
pricing, H10/W4 (184k–236k) costs less per transaction than H10/W2 (315k).**

### Cross-client (Nethermind vs EELS)

`nethermind_run.py send` submitted 12 transactions:

- **10 accepted and included**: W1, W2 and W4, with §3.3 and ground `C`, in blocks 1–10.
- **H5/W8 refused by the pool**: with a VERIFY limit of 1.6M it would execute, but the pool
  refused it with `frame transaction validation prefix exceeds the node verification budget`.
  Nethermind's `MAX_VERIFY_GAS` is 300,000, following EIPs PR #12644, which is still open.
- **Out-of-range `q` refused by the pool**: `frame transaction validation-prefix simulation failed,
  validation prefix frame reverted`.

`nethermind_run.py compare` re-executes the 10 included transactions in EELS, byte-identical.
All 10 have the same transaction hash, the same gas for each frame and the same total gas
(`results/nethermind/compare.json`).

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
- a `VERIFY` limit of 50,000.

These cases have not been run on Nethermind.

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
eels/.venv/bin/python frame/rust_signer_e2e.py   # writes frame/results/rust-signer-e2e.json

git clone https://github.com/NethermindEth/nethermind   # @ 71667a0, for Chains/spaceneth.json
eels/.venv/bin/python frame/nethermind_run.py chainspec --spaceneth nethermind/src/Nethermind/Chains/spaceneth.json
# run the printed docker command (on macOS, mount a copy of the chainspec from outside ~/Documents)
eels/.venv/bin/python frame/nethermind_run.py send
eels/.venv/bin/python frame/nethermind_run.py compare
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
