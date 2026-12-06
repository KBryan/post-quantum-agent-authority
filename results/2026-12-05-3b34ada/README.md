# Phase 6 raw results: head H `3b34ada`

Raw output of Phase 6, "Measure" (`docs/PQAA-Research-Mandate-v2.5-Final.md` §11). The summary
and interpretation are in [`docs/phase6-measurements.md`](../../docs/phase6-measurements.md).

- **Code under test**
  - Head H: `3b34ada0ace98b920cd038dfdfaa6f2b8d48886f` (merge of #28). No signer, contract or model code changes in Phase 6.
  - Before Phase 4: `189c733531b007eb11c61702ec4f966e11a1da0f` (merge of #26). Its `rust/` equals `bde372e`'s.
- **Measurement harness:** `rust/examples/measure.rs` and `frame/eels_measure.py`, added by the Phase 6 PR.
- **Date:** 2026-12-05.
- **Hardware:** Apple M5 Pro, 15 cores, 24 GB, macOS 26.6.2, internal SSD (APFS). Every replica sits on that one volume.
- **Tools:**
  - rustc and cargo 1.98.0;
  - Python 3.12.14 in the EELS venv;
  - EELS `ethereum/execution-specs` `eips/bogota/eip-8141` @ `52ca4927fa58c3158e68faa62cec26ae7e4c3d96`, the Phase 1 checkout.
- **Budgets (§2.5):** Rust 60 min, EELS 60 min. Each script ran under its own timeout (below). None reached it, and together the Rust runs took about 8 min:
  - `rust/steps.log`: 364 s (timeout 60 min);
  - `rust/crash-cost.log`: 6 s (timeout 20 min);
  - `rust/cli.log`: 125 s (timeout 30 min);
  - `eels/steps.log`: 17 s (timeout 60 min).

Every run used a scratch directory. No file under `tla/results/`, `frame/results/` or `bench/`
was written: the EELS reruns wrote to `eels/rerun/` and were compared with the reference files.
The scratch directory's absolute path is replaced by `<scratch>` in every file here.

| Path | Contents | Command |
|---|---|---|
| `rust/env.txt`, `rust/steps.log` | Hardware and commits; per-step exit code and wall time | `commands/p6-rust.sh <scratch>` |
| `rust/bench-<H><W>-<commit>-r<round>.log` | `examples/bench.rs` (keygen, open, reserve, bind, sign, verify; 200 iterations) at each commit, two interleaved rounds | `commands/p6-rust.sh` |
| `rust/history-*.log` | `frame_sign` latency and state file size against the number of bound leaves | `commands/p6-rust.sh` (`measure history`) |
| `rust/replicas-H10W4.log` | `frame_sign` latency with 0–3 witnesses | `commands/p6-rust.sh` (`measure replicas`) |
| `rust/rollback-H20W4.log` | Open and first-signature time with the primary one signature behind the witness | `commands/p6-rust.sh` (`measure rollback`) |
| `rust/order-*.log` | Requests signed and leaves burnt when nonces arrive in random order | `commands/p6-rust.sh` (`measure order`) |
| `rust/crash-cost.csv`, `.log` | Leaves consumed when `pqaa frame-sign` is SIGKILLed at each pause point, then retried or abandoned | `commands/p6-crash.py` (crash-points build) |
| `rust/cli.csv`, `.log` | Wall time of one `pqaa frame-sign` process | `commands/p6-cli.py` |
| `rust/key-files.txt` | On-disk size of each key file at H10, H15 and H20 | first line of the file |
| `eels/rerun/` | `eels_run.py` and `eels_rotation.py` at H; `steps.log` records whether each file is identical to its reference | `commands/p6-eels.sh <scratch>` |
| `eels/eels-rotation-sequence.csv` | Eight consecutive rotations of one account, with gas per transaction and storage slots afterwards | `commands/p6-eels.sh` (`frame/eels_measure.py`) |
