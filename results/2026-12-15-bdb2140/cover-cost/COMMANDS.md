# Cover cost study: raw results at `bdb2140`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Toolchain: `rustc 1.98.0 (88d9e12ae 2026-08-18)` and Python 3.9.6.

| File | Command (from the repository root) | Outcome |
|---|---|---|
| `rust-test.txt` | `cd rust/chaum-privacy-research && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` | Clean; 37 tests pass (14 cascade, 4 cover, 4 reply, 15 roster) |
| `rust-mutants.txt` | For each mutant: one `perl -0pi -e` substitution in `src/roster.rs`, then `cargo build --tests` and `cargo test --test <bin> <name>`, then `git checkout -- src/roster.rs` | C1, C2 and C4 killed; C3 survives (equivalent); C5 survives (unreachable without the issuer key) |
| `cover-cost-timing.txt` | `cargo build --release --example cover_cost`, then `./target/release/examples/cover_cost <N>` 3 times each for `N = 100` and `N = 1000` | See study §3.1, CH4 |
| `ch1.json`, `ch1.txt` | `python3 -I scripts/research/intersection.py <this directory> ch1` | See study §3.1, CH1 |
