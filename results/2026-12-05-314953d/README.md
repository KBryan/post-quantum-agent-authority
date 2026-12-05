# Phase 1 raw results — baseline B `314953d`

Raw output of the Phase 1 inventory (`docs/PQAA-Research-Mandate-v2.5-Final.md` §11), summarised and
classified in [`docs/research-baseline.md`](../../docs/research-baseline.md).

- Baseline B: `314953d291437a274cfb4a404e12003c654550a0` (merge of #21).
- Phase 0b merge: `bde372e6ce9ba316a8aa1c55c0d0e66d01905da6` (#22). Only the Rust suite and `KS_SINGLE` were run there (§11).
- Date: 2026-12-05.
- Hardware: Apple M5 Pro, 15 cores, 24 GB, macOS 26.6.2 (Darwin 25.6.0, aarch64).
- Tools:
  - OpenJDK 17.0.21.1 (Homebrew);
  - `tla2tools.jar` 2026.12.03.193208 (TLA+ v1.8.0 release jar, as `tla/README.md` states), sha256 `05d7411488abe0abaa2a9f6c8cbb2a1cfa5003e25775b3b8e4c80999bb32f63e`;
  - rustc and cargo 1.98.0;
  - forge 1.8.5;
  - EELS `ethereum/execution-specs` `eips/bogota/eip-8141` @ `52ca4927fa58c3158e68faa62cec26ae7e4c3d96`;
  - Nethermind `nethermindeth/nethermind:master-71667a0`;
  - Docker 29.8.2;
  - Python 3.12.14 (EELS venv).

Every run took place in a disposable worktree (`git worktree add --detach`) at the commit under test. No file under `tla/results/`, `frame/results/` or `bench/` in the main working tree was written.

The scratch directory's absolute path is replaced by `<scratch>` in every file here. Nothing else in the raw output was edited.

| Directory | Contents | Command |
|---|---|---|
| `tlc/` | One `.out` per configuration (86) | `commands/p1-tlc-run.py` → `commands/tlc-budget.sh`, which wraps `tla/run.sh <Module> <Config>` with the §2.5 wall-clock budget. Four at a time, ordered as §2.5 requires (`commands/p1-tlc-plan.py` → `commands/p1-tlc-plan.json`) |
| `tlc/runner.log`, `tlc/classification.json` | Per-run wall time and budget hits; the classification against the recorded result | `commands/p1-tlc-classify.py` |
| `tlc-bde372e/` | `KS_SINGLE` at `bde372e` | `tla/run.sh KeyStore KS_SINGLE` |
| `rust/` | `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release` at B and at `bde372e` | first line of each log |
| `foundry/` | `forge fmt --check && forge test` (fails at fmt); `forge test` alone (diagnostic); FFI end-to-end | first line of each log |
| `scripts/` | `scripts/tests/erc8107-replay.test.sh` | first line of the log |
| `eels/` | The `frame/README.md` EELS steps | `commands/p1-eels.sh` |
| `nethermind/` | The `frame/README.md` Nethermind steps on a local node at `127.0.0.1:8546` (`--rpc`), plus one rerun of `sponsor-cap` | `commands/p1-nm.sh`; the rerun command is at the top of `nethermind/sponsor-cap-rerun.log` |
| `specs/` | Specification review notes and the SHA-256 of every retrieved source | — |

The retrieved specification texts (RFCs, NIST PDFs, EIP/ERC markdown) are not committed. `specs/retrieved-sources.sha256` pins each copy reviewed. The upstream revision of each source is given in the notes.
