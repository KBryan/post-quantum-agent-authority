# Mix removal study: results at `6d37733`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Rust 1.98.0; Python 3.9.6, standard library only.

| File | Command (from the repository root) |
|---|---|
| `rust-tests.txt` | `cd rust/chaum-privacy-research && cargo test` (per-binary `test result` lines summed: 60 passed, 0 failed), then `cargo test --test removal` (MH1–MH5) |
| `mh.json`, `mh.txt` | `python3 -I scripts/research/removal.py results/2026-12-16-6d37733/mix-removal results/2026-12-16-7c22ccf/sybil-swap-denial/sh.json` (about 1.4 seconds). The per-attempt probabilities are read from the swap study's recorded output |
| (Python unit tests, 85 passing: 80 earlier and 5 in `test_removal.py`) | `python3 -I -m unittest discover -s scripts/research` |

Mutants of `src/registry.rs`, each applied alone with `sed` and reverted by copying the original back
(`diff` confirmed the restore), with `cargo test --test removal`:

| Mutant | Change | Failing tests |
|---|---|---|
| X1 | Skip the proof (`if false && !proves_drop(...)`) | `sender_cannot_frame_an_honest_mix`, `upstream_collusion_cannot_frame_and_blames_itself` |
| X2 | Verify against the mix's current key, not the key for the lists' epoch | `rotation_does_not_escape_removal` |
| X3 | Never replace (`match None::<MixPublic>` in place of the standby queue) | `proven_mix_is_replaced_and_the_rerun_installs`, `rotation_does_not_escape_removal`, `upstream_collusion_cannot_frame_and_blames_itself` |
