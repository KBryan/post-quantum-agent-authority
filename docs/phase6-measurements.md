# Phase 6 measurements: cost, gas, storage, capacity and recovery overhead

Phase 6 of the research mandate (§11), for the approved A → C → D scope. Raw output, commands, hardware and
tool versions are in [`results/2026-12-05-3b34ada/`](../results/2026-12-05-3b34ada/README.md).

Every figure here was measured at head H `3b34ada`, except where a row is marked otherwise. Phase 6 changes no
signer, contract or model code. It adds two measurement harnesses: `rust/examples/measure.rs` and
`frame/eels_measure.py`.

**Labels.** Labels follow §13:
- **TEST:** executed measurement;
- **INSP:** arithmetic on a measured or inspected quantity.

**Hardware.** The machine is an Apple M5 Pro (15 cores, 24 GB, internal SSD, APFS). Every replica is on that
one volume. Rust's `File::sync_all` on macOS issues `F_FULLFSYNC`, so a durable write costs far more here than
on the Linux sandbox behind `rust/README.md`'s "Performance" table. Compare latencies with each other, not
with that table. No network-attached witness was measured.

## 1. Signer cost per signature

### 1.1 What Phase 4 added (TEST)

`examples/bench.rs` ran unchanged at `189c733`, which is before Phase 4 (its `rust/` equals `bde372e`), and at
H. Each run did 200 iterations, in two interleaved rounds. Each figure is the mean of the two rounds' means.
Raw logs: `rust/bench-*.log`.

| Parameters | `sign` before Phase 4 | `sign` at H | Added | reserve + bind + sign, before → H |
|---|---|---|---|---|
| H10/W1 | 0.56 ms | 0.75 ms | +0.18 ms | 32.3 → 32.4 ms |
| H10/W2 | 0.55 ms | 0.73 ms | +0.17 ms | 32.3 → 33.0 ms |
| H10/W4 | 0.67 ms | 0.94 ms | +0.28 ms | 32.8 → 32.9 ms |
| H10/W8 | 2.66 ms | 4.44 ms | +1.79 ms | 34.7 → 36.4 ms |
| H15/W4 | 0.67 ms | 1.04 ms | +0.37 ms | 32.8 → 33.2 ms |
| H20/W4 | 0.70 ms | 1.03 ms | +0.32 ms | 32.6 → 33.0 ms |

`sign` (lock, reload, check, generate, self-verify) costs more at H because of `leaf_matches`. That check
recomputes the leaf's LM-OTS public key from SEED before signing, so it about doubles the chain hashing. The
added time grows with `W`: +1.8 ms at W8. The end-to-end request is dominated by the two durable transitions,
`reserve` and `bind`, each written to two replicas. There, the difference is within the run-to-run spread,
except at W8 (+1.7 ms, 5%).

Keygen and open did not change: H20/W4 keygen takes 11.0 s on 15 threads at both commits, and open takes 0.24 s.

### 1.2 One CLI process per signature (TEST)

`pqaa frame-sign`, measured as the wall time of the whole process, over 20 calls (`rust/cli.csv`):

| Parameters | Before Phase 4 (two rounds) | H (two rounds) |
|---|---|---|
| H10/W4 | 20.5, 18.1 ms | 21.2, 19.2 ms |
| H15/W4 | 25.3, 26.0 ms | 26.8, 26.3 ms |
| H20/W4 | 269.7, 271.2 ms | 272.7, 271.9 ms |

No difference beyond noise. At H20, each process spends about 0.24 s loading and checking the 64 MiB tree
cache. The `key.json` context check, a single known-answer computation, is not visible.

### 1.3 Replica count (TEST)

In-process `frame_sign` at H10/W4, 100 signatures each (`rust/replicas-H10W4.log`):

| Witnesses | Replicas | Mean | p99 |
|---|---|---|---|
| 0 (`--insecure-no-witness`) | 1 | 8.7 ms | 13.2 ms |
| 1 | 2 | 17.4 ms | 26.8 ms |
| 2 | 3 | 23.2 ms | 30.3 ms |
| 3 | 4 | 33.4 ms | 40.2 ms |

Each signature costs about 8 ms per replica here. The replicas are written one after another (temp file,
fsync, rename, directory fsync). The witness that Phase 0b made mandatory therefore doubles the latency of a
signature on this machine.

## 2. Cost against key history (TEST; derived figures INSP)

The state file keeps every binding (`leaf ‖ digest`, 36 bytes) for the life of the key. Every transition
reads, decodes, merges and rewrites the whole file on every replica. A `frame_sign` does two such passes: the
bind and the check inside `sign`, which reads but does not write. The harness gives a test key a synthetic
history: leaves `0..n` bound, `next = n`. That is the state the key reaches after `n` signatures, and the
store's own decoder accepts it on open. Then it measures 20 signatures (`rust/history-*.log`):

| H20/W4, one witness | State file (each replica) | Open | `frame_sign` mean | p99 |
|---|---|---|---|---|
| n = 0 | 233 B | 244 ms | 16.2 ms | 17.3 ms |
| n = 1,000 | 36 KB | 247 ms | 17.1 ms | 19.8 ms |
| n = 10,000 | 360 KB | 245 ms | 24.5 ms | 26.0 ms |
| n = 100,000 | 3.6 MB | 280 ms | 91.9 ms | 93.7 ms |
| n = 1,048,000 (99.9% used) | 37.7 MB | 685 ms | **892 ms** | 995 ms |

Through the CLI, a call takes 388 ms at n = 100,000 and **1.62 s** at n = 1,048,000, against 272 ms at
n = 0 (`rust/cli.csv`).

- **Per-signature cost grows linearly with history:** about 0.84 µs per bound leaf here, on top of the fixed
  16 ms (INSP: a fit through the rows above).
- **Total write volume grows quadratically over the key's life:** about 36·N²/2 bytes per replica (INSP).
  - H10: 19 MB.
  - H15: 19 GB.
  - H20: about 20 TB per replica, and about 130 h of cumulative signing time on this machine.
  - H25 was not measured. By the same formula it would write about 20 PB per replica, which rules out H25
    with this state format.
- **This is a cost finding, not a safety finding.** Every result above was correct, but the cost limits the
  usable height. Pruning bindings that can no longer be requested would bound the file: windows below the
  account's nonce, or leaves below the recovery floor. That changes the AP1/AP2 argument, which relies on
  immutable bindings, and needs its own specify/model/implement cycle.

## 3. Recovery overhead

### 3.1 Off-chain: a rolled-back replica (TEST)

The primary is put back one signature behind its witness, as if restored from a backup. Opening the store and
signing once then repairs it from the witness. Five runs each at H20/W4 (`rust/rollback-H20W4.log`):

| Bound leaves | Open, replicas in step | Open, primary behind | First `frame_sign`, each case |
|---|---|---|---|
| 1,000 | 246 ms | 259 ms | 15–23 ms |
| 100,000 | 276 ms | 297 ms | 91–94 ms |
| 1,048,000 | 634 ms | 737 ms | 867–915 ms |

The repair costs one extra full write of the primary, 13–103 ms, and raises a `RollbackDetected` warning.
Nothing else changes.

### 3.2 Off-chain: leaves a crash consumes (TEST)

`pqaa frame-sign` (crash-points build) was SIGKILLed at each of its 8 file operations and at `generating`,
`generated` and `released`. Each kill used a fresh H5/W2 store with one witness: a frame key with K = 4 at
nonce 0, or a recovery key at floor 0. After the kill, the request was either sent again or abandoned for a
different digest (`rust/crash-cost.csv`):

| Killed | Retry (same digest) | Abandon (other digest) |
|---|---|---|
| Before op 3, the primary's rename | leaf 0, 1 leaf consumed | leaf 0, 1 leaf consumed |
| After op 3, through `released` | leaf 0 again, the same signature, 1 leaf | leaf 1, **2 leaves consumed** |

Frame and recovery keys behave the same. A crash costs at most one leaf, and only if the request is
abandoned. With K = 4, a nonce survives three abandoned crashes. With K = 1, one abandoned crash after the
bind makes that nonce unsignable for any other digest.

### 3.3 Off-chain: out-of-order nonces (TEST)

There are 16 requests for nonces 0..15, signed in a uniformly random order, 200 trials, H10. A request is
refused once a later nonce has signed (`rust/order-*.log`):

| K | Requests | Signed (mean) | Refused | Leaves used | Burnt |
|---|---|---|---|---|---|
| 1 | 16 | 3.35 | 12.65 | 16 | 12.65 |
| 4 | 16 | 3.35 | 12.65 | 61 | 57.65 |
| 1 | 4 | 2.22 | 1.78 | 4 | 1.78 |

The number signed matches the number of left-to-right maxima of a random order, H_n: 3.38 for n = 16 and
2.08 for n = 4 (INSP). Concurrency therefore costs liveness, with roughly 80% of 16 concurrent requests
refused, and it burns K leaves per skipped nonce. Signers for one account must serialise by nonce. This
measures the liveness limit the Phase 5 process test already reported.

### 3.4 On chain: rotation gas and storage (TEST, EELS)

`frame/eels_measure.py` runs one `PqaaFrameAccountR` through eight rotations in a row, each followed by an
operational transaction. Per-transaction values are in `eels/eels-rotation-sequence.csv`:

| | H5/W2 (4,464-byte signature) | H10/W4 (2,512 bytes) |
|---|---|---|
| Operational transaction, receipt gas | 304,746 (calldata floor) | 194,430–230,475 (execution) |
| First rotation, receipt gas | 598,906 | 588,670 |
| Each later rotation, receipt gas | 403,066 | 372,850–396,850 |
| `rotate` frame: execution, state gas | 63,776; 293,760 the first time, then 97,920 | the same |
| Account storage after 8 rotations | 14 non-zero slots: 6 fixed and 8 retired-tree records | the same |

- **Per-rotation cost is constant after the first:** about 0.4 Mgas.
- **Storage grows by one slot per rotation and is never freed.** The recovery tree bounds that growth: at
  most 2^h_R rotations, so 32 at H5 and 1,024 at H10.
- **Operational gas does not depend on how many rotations came before.**

The reference CSVs were rerun at H with `eels_run.py` and `eels_rotation.py`. `eels-frames.csv`,
`eels-negative.csv`, `eels-rotation.csv`, `eels-rotation-gas.csv` and `eels-txs/` are byte-identical to
`frame/results/` (`eels/steps.log`). The gas in `frame/README.md` therefore stands at H.

## 4. Storage

| Item | Size | Evidence |
|---|---|---|
| `key.json` | 740 B | TEST (`rust/key-files.txt`) |
| `seed.bin` | 64 B | TEST |
| Tree cache, primary only | H10: 64 KiB; H15: 2 MiB; H20: 64 MiB (about 32·2^(h+1) B) | TEST |
| State file, each replica | about 220 B fresh (the replica paths are stored in it), + 36 B per bound leaf; H20 full: 37.7 MB | TEST; size per leaf by INSP of `State::encode` |
| Signature | H5/W2: 4,464 B; H10/W4: 2,512 B; +32 B per tree level | TEST (`frame/results/eels-frames.csv`) |
| `PqaaFrameAccount` storage | 2 slots | INSP (`eels_run.account_storage`) |
| `PqaaFrameAccountR` storage | 6 slots, + 1 per rotation | TEST (§3.4) |

## 5. Capacity (INSP unless marked)

| Key | Capacity | With K = 4 (the accounts' value) |
|---|---|---|
| H10 | 1,024 leaves | 256 nonces |
| H15 | 32,768 | 8,192 nonces |
| H20 | 1,048,576 | 262,144 nonces |
| Recovery key, H5 / H10 | 32 / 1,024 leaves | at most 32 / 1,024 rotations, fewer after lost races (`frame/ROTATION.md`) |

- **Generic (ERC-1271) keys:** `reservedTail` (default 1) holds back the last leaf for rotation.
- **Frame and recovery keys:** they have no tail.

Measured losses reduce these numbers:
- one leaf per abandoned crash after the bind (§3.2);
- K leaves per nonce skipped by out-of-order signing (§3.3);
- on rollback, a burn of every leaf the replicas disagree on (Phase 4 merge rule, not measured here).

The practical limit at H20 is cost, not leaves: about 0.9 s per signature at the end of the key's life (§2).

## 6. Not measured

- **Nethermind gas for the rotation sequence (§3.4): NOT RUN.** Cross-client agreement on rotation gas was
  established for the 43 rotation cases (`frame/results/nethermind/rotation.json`). The sequence here was
  measured on EELS only.
- **H15, H20 and H25 frame transactions on EELS: NOT RUN.** The EELS configurations cover H5 and H10 only.
  Larger trees add 32 bytes of signature per level, and the calldata floor rises with them.
- **H25 keygen and signing: NOT RUN.** Section 2 extrapolates only the state file.
- **A witness on another device or over the network, and Linux fsync: NOT MEASURED.** Every replica here is on
  one local APFS volume.
- **Foundry `GasBench` (ERC-1271 path): NOT RUN.** It is outside A → C → D, and its matrix test runs out of gas
  (backlog, `docs/research-baseline.md` §10).
- **Cost of the Phase 4 merge-rule burn after a rollback: NOT MEASURED.**
