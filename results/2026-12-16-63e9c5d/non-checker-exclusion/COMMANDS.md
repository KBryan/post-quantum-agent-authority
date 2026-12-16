# Non-checker exclusion study: Rust results at `63e9c5d`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Toolchain: `rustc 1.98.0 (88d9e12ae 2026-08-18)`.

| File | Command (from the repository root) |
|---|---|
| `rust-test.txt` | `cd rust/chaum-privacy-research && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` |
| `rust-mutants.txt` | For each mutant: one `perl -0pi -e` substitution in `src/window.rs` or `src/roster.rs`, then `cargo build --tests` and `cargo test --test exclusion`, then `git checkout` of the file |

The mutants are listed in `docs/research/non-checker-exclusion-study.md` §3.2.
