# Post-Quantum Agent Authority (PQAA)

Research prototype: explicit, bounded, revocable, single-use **post-quantum authority** for
autonomous agents on Ethereum, built on top of ERC-8001 (coordination) and ERC-8107 (trust)
without modifying either.

| Path | Contents |
|---|---|
| `docs/protocol-spec.md` | Normative protocol (start here) |
| `docs/` | Standards analysis, threat model, scheme evaluation, assurance ledger, ERC recommendation |
| `contracts/` | Foundry project: RFC 8554 LMS verifier, `PQAuthorityAccount`, ERC-8001 integration, gas benchmarks |
| `rust/` | `pqaa-signer`: LMS keygen/sign, crash-safe rollback-detecting key store, CLI |
| `tla/` | TLA+ models and TLC results |
| `frame/` | EIP-8141 frame accounts (Yul), EELS and Nethermind harnesses, and their results |
| `results/` | Raw output of the research phases, each with the commands that produced it |

## Build and test

```
git submodule update --init                  # forge-std, openzeppelin-contracts

cd contracts && forge fmt --check && forge test
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release
# Real-process kill test at every persistence boundary. The test-only feature builds a pqaa
# that pauses on request, so it goes to its own target directory, never target/release:
cd rust && cargo test --release --features crash-points --target-dir target/crash-points --test kill_boundaries

# End to end (Rust CLI signs, the account accepts); needs the release build of the CLI first:
cd rust && cargo build --release
cd contracts && PQAA_FFI=true forge test --profile ffi --match-test Ffi
```

A plain `forge test` skips two tests: the end-to-end test above (unless `PQAA_FFI=true`)
and the mainnet-fork test in `contracts/test/Erc8107Fork.t.sol` (unless `MAINNET_RPC_URL` is set). TLA+ models need Java 17 and `tla2tools.jar`; see
[`tla/README.md`](tla/README.md). After changing EIP-712 types or the LMS code, regenerate
the shared vectors: `cd rust && ./target/release/pqaa vectors --out ../contracts/test/vectors/rust-lms.json`
(`committed_vectors_are_up_to_date` fails until you do).

## Reproduce

Each harness documents its own commands. Where a command writes into a reference directory
(`tla/results/`, `frame/results/`, `bench/`), run it in a disposable worktree
(`git worktree add --detach <dir> <commit>`) and compare its output with the committed files; do
not overwrite them.

| What | Where | Budget (mandate §2.5) |
|---|---|---|
| TLC model checking (`tla/run.sh <Module> <Config>`, JDK 17, TLA+ v1.8.0 jar) | [`tla/README.md`](tla/README.md); results in `tla/results/SUMMARY.md` | 10–90 min per configuration |
| Rust signer: tests, crash injection, real-process kill test, sabotage checks | above, and [`rust/README.md`](rust/README.md) | 60 min |
| EELS (`eips/bogota/eip-8141` @ `52ca492`) and Nethermind (`master-71667a0`), including direct block validation through the Engine API | [`frame/README.md`](frame/README.md) "Reproduce" | 60 min EELS, 90 min Nethermind |
| Gas benchmarks (ERC-1271 path) | [`bench/README.md`](bench/README.md) | 30 min (Foundry); the matrix test currently runs out of gas (`docs/research-baseline.md` §10) |
| Phase measurements (signer cost, history, crash cost, rotation gas) | `results/2026-12-05-3b34ada/commands/`, summarised in [`docs/phase6-measurements.md`](docs/phase6-measurements.md) | 60 min Rust, 60 min EELS |

The raw output of each phase records its commit, hardware and tool versions:
`results/2026-12-05-314953d/` (Phase 1 inventory at baseline B) and
`results/2026-12-05-3b34ada/` (Phase 6). The evidence for each property is in
[`docs/assurance-ledger.md`](docs/assurance-ledger.md).

## Conventions
- Evidence classes (research mandate §13): **[SPEC]** normative specification, cited by revision;
  **[PAPER]** written mathematical argument, not machine-checked; **[MC]** model-checked (TLC,
  bounded); **[TEST]** executed tests, fuzzing and measurements; **[INSP]** inspection;
  **[ASSUMED]** unverified; **[PROOF]** machine-checked proof (no claim here is [PROOF]; see the
  ledger for what it would require).
- Do not invent cryptography: LMS is RFC 8554 / NIST SP 800-208 and is checked against the RFC test vectors.
