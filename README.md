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

## Conventions
- Evidence classes used everywhere: **[PAPER]** mathematical argument, **[MC]** model-checked
  (TLC, bounded), **[TEST]** executed tests/fuzzing, **[ASSUMED]** unverified.
- Do not invent cryptography: LMS is RFC 8554 / NIST SP 800-208 and is checked against the RFC test vectors.
