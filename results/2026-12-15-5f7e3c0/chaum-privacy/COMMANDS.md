# Chaumian privacy track: raw results at `5f7e3c0`

Research track base `R0 = ac3a0f4`. Head exercised: `H = M = 5f7e3c0` (branch `research/chaum-privacy`).

Machine: 15 cores, 24 GiB, macOS 26.6.2.

- Rust: `rustc 1.98.0 (88d9e12ae 2026-08-18)`.
- TLC: `2026.12.06.191047 (rev: 5073dc5)` on OpenJDK 17.0.21.1.

| File | Command (from the repository root) | Budget | Outcome |
|---|---|---|---|
| `rust-test.txt` | `cd rust/chaum-privacy-research && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` | 15 + 60 min | fmt clean, clippy clean, 33 tests pass (14 cascade, 4 reply, 15 roster) |
| `rust-mutants.txt` | For each mutant: one `perl -0pi -e` substitution in `src/`, then `cargo build --tests` and `cargo test --test <bin> <name>`, then `git checkout -- <file>`. Run from a clean tree at `0f6ee83`; `src/` is unchanged from there to `5f7e3c0` | — | 12 of 12 compile and are killed by the named test |
| `tlc/*.out` | `cd tla/privacy && JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh <Module> <Config>` | 10 min per expected violation, 30 min per positive run | As recorded in `tla/privacy/README.md`; every run within budget |

Mutants (`rust-mutants.txt` row: name, compiles, verdict):

| Mutant | Change | Killing test |
|---|---|---|
| M1 | No forward replay cache | `cascade::replayed_item_is_refused` |
| M2 | No lexicographic sort | `cascade::output_order_is_independent_of_arrival` |
| M3 | Drop evidence skips the accepted list | `cascade::forged_drop_evidence_is_refused` |
| M4 | No return-address cache | `reply::return_address_is_single_use` |
| M5 | Issuer ignores revocation | `roster::revocation_takes_effect_at_next_epoch` |
| M6 | Issuer skips the count check | `roster::added_letter_is_detected_by_count` |
| M7 | Verifier reinstalls stale rosters | `roster::old_roster_cannot_be_reinstalled` |
| M8 | Verifier skips roster membership | `roster::unregistered_pseudonym_is_refused` |
| M9 | Verifier keeps no consumed set | `roster::action_replay_is_refused` |
| M10 | Verifier skips `q == nonce` | `roster::leaf_reuse_for_another_nonce_is_refused` (added after planning showed M10 would survive) |
| M11 | Verifier skips the signature | `roster::mix_cannot_alter_signed_action` |
| M12 | Verifier skips the issuer signature | `roster::roster_signed_by_another_issuer_is_refused` |

The production crate (`rust/`), contracts, `tla/*.tla`, `tla/*.cfg` and `tla/results/` are
unchanged from `R0` (`git diff --stat ac3a0f4` over those paths is empty).
