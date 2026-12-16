# Window deadline study: Rust results at `af8c6cd`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Toolchain: `rustc 1.98.0 (88d9e12ae 2026-08-18)`.

| File | Command (from the repository root) |
|---|---|
| `rust-test.txt` | `cd rust/chaum-privacy-research && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` |
| `rust-mutants.txt` | For each mutant: one `perl -0pi -e` substitution in `src/window.rs`, then `cargo build --tests` and `cargo test --test window <name>`, then `git checkout -- src/window.rs` |

The mutants are listed in `docs/research/window-deadline-study.md` §3.2.
