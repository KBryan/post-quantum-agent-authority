# Post-Quantum Agent Authority (PQAA)

Research prototype: explicit, bounded, revocable, single-use **post-quantum authority** for
autonomous agents on Ethereum, built on top of ERC-8001 (coordination) and ERC-8107 (trust)
without modifying either.

| Path | Contents |
|---|---|
| `docs/feedback-brief.md` | **Start here**: a fifteen-minute brief, written for the EIP-8141 authors (see below) |
| `docs/protocol-spec.md` | Normative protocol of the v0.1 ERC-1271 account |
| `docs/` | Standards analysis, threat model, scheme evaluation, assurance ledger, ERC recommendation |
| `contracts/` | Foundry project: RFC 8554 LMS verifier, `PQAuthorityAccount`, ERC-8001 integration, gas benchmarks |
| `rust/` | `pqaa-signer`: LMS keygen/sign, crash-safe rollback-detecting key store, CLI |
| `tla/` | TLA+ models and TLC results |
| `frame/` | EIP-8141 frame accounts (Yul), EELS and Nethermind harnesses, and their results |
| `results/` | Raw output of the research phases, each with the commands that produced it |

## For reviewers

Start with [`docs/feedback-brief.md`](docs/feedback-brief.md). It covers what this is, which
EIP-8141 revision it tested, how it relates to leanSPHINCS, the central claim, how much to
trust each result, the known gaps, and the questions we would like answered. It points to everything else. The documents it relies on most:

| Document | What it holds |
|---|---|
| [`docs/assurance-ledger.md`](docs/assurance-ledger.md) | Every claim and all of its evidence, by class, with open findings |
| [`docs/stateful-signer-security.md`](docs/stateful-signer-security.md) | Stateful post-quantum signers in EIP-8141 frame transactions |
| [`docs/authority-properties.md`](docs/authority-properties.md) | The authority properties AP1–AP8: statements, controls, arguments |
| [`docs/threat-model.md`](docs/threat-model.md) | Assumptions and the attacker |
| [`docs/protocol-spec.md`](docs/protocol-spec.md) | The v0.1 ERC-1271 account |

Background for the v0.1 design: `docs/standards-analysis.md`, `docs/pq-scheme-evaluation.md`,
`docs/erc-recommendation.md`, `docs/quantum-dependencies.md`, `docs/proofs.md`. `docs/paper.md`
is a v0.1 draft that predates the current evidence labels: read its "[PROOF]" as [PAPER] and its
"[ASSUMPTION]" as [ASSUMED].

**Process records** (not needed for review): the research mandate
(`docs/PQAA-Research-Mandate-v2.5-Final.md`), `docs/research-baseline.md`,
`docs/phase5-review-findings.md` and `docs/phase6-measurements.md` (summarised in the ledger),
`results/` (raw output of each phase), and `AGENTS.md`, `CLAUDE.md` and `.claude/` (rules for
contributors and coding agents).

## Testnet deployment

The v0.1 ERC-1271 account is deployed on **Sepolia** (chain 11155111). Testnet only; not audited.

| Contract | Address |
|---|---|
| `PQAuthorityAccount` | [`0xD84Ed9ffE4116808706075fd7b781471EB2176A9`](https://sepolia.etherscan.io/address/0xD84Ed9ffE4116808706075fd7b781471EB2176A9) |

Its master key is an H10/W4 LMS key. The source is verified on Etherscan and Sourcify. One
LMS-signed `execute` and a rejected replay have run against it. The record is in
[`results/2026-12-29-sepolia-de21100/`](results/2026-12-29-sepolia-de21100/README.md). It replaces the account of 2026-12-06,
`0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF`, whose gas check is too low for calls with value under Amsterdam
([`docs/ethereum-foundations.md`](docs/ethereum-foundations.md) §4). The
steps are in [`scripts/sepolia/README.md`](scripts/sepolia/README.md). The account also owned the
[agent spending card demo](results/2026-12-30-sepolia-agent-card-a2ac10a/README.md) of 2026-12-30. The EIP-8141 frame
accounts in `frame/` are not deployed: they need a chain that runs EIP-8141.

## Build and test

```
git submodule update --init                  # forge-std, openzeppelin-contracts

cd contracts && forge fmt --check && forge test --no-match-contract GasBench
# The gas benchmark (bench/README.md) signs 640 times and needs a raised per-test gas limit:
cd contracts && forge test --match-contract GasBench --gas-limit 9223372036854775807
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release
# Real-process kill test at every persistence boundary. The test-only feature builds a pqaa
# that pauses on request, so it goes to its own target directory, never target/release:
cd rust && cargo test --release --features crash-points --target-dir target/crash-points --test kill_boundaries

# End to end (Rust CLI signs, the account accepts); needs the release build of the CLI first:
cd rust && cargo build --release
cd contracts && PQAA_FFI=true forge test --profile ffi --match-test Ffi
```

[CI](.github/workflows/ci.yml) runs all of the above on every push to `main` and every pull request
(Rust 1.98.0, Foundry v1.8.5, Linux), with the gas benchmark of `bench/README.md` as its own step.
The contract tests and the benchmark run under both Osaka and Amsterdam rules (`forge test --evm-version amsterdam
--gas-limit 9223372036854775807`). It also runs
`cargo test --locked` in `rust/chaum-privacy-research` and `pytest scripts/research`.
It does not run the TLA+, EELS or Nethermind checks: those have their own budgets (below).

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
| Gas benchmarks (ERC-1271 path) | [`bench/README.md`](bench/README.md) | 30 min (Foundry); the matrix test needs the raised `--gas-limit` given there, and fails without it |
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

## License

MIT; see [LICENSE](LICENSE). The vendored ERC-8001 and ERC-8107 sources under
`contracts/external/`, `contracts/errata/erc8001/` and `contracts/extensions/erc8001-relayed/` keep their upstream
CC0-1.0 licence, as their SPDX headers state. Git submodules under `contracts/lib/` keep their own licences.
