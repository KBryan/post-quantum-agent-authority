# Check window study: raw results at `e702724`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Toolchain: `rustc 1.98.0 (88d9e12ae 2026-08-18)`.

| File | Command (from the repository root) |
|---|---|
| `rust-test.txt` | `cd rust/chaum-privacy-research && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` |
| `rust-mutants.txt` | For each mutant: one `perl -0pi -e` substitution in `src/window.rs`, then `cargo build --tests` and `cargo test --test window <name>`, then `git checkout -- src/window.rs` |

The mutants are listed in `docs/research/check-window-study.md` §3.3.
At this commit W1 survives. The test that kills it was added in 47fc558, the final run.
