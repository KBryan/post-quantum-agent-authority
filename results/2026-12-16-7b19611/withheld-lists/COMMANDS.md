# Withheld lists study: results at `7b19611`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Rust 1.98.0; Python 3.9.6, standard library only.

| File | Command (from the repository root) |
|---|---|
| `rust-tests.txt` | `cd rust/chaum-privacy-research && cargo test` (per-binary `test result` lines summed: 64 passed, 0 failed), then `cargo test --test withheld` (WH1–WH4) |
| `wh5.json`, `wh5.txt` | `python3 -I scripts/research/capture.py results/2026-12-16-7b19611/withheld-lists` (about 2 seconds) |
| (Python unit tests, 90 passing: 85 earlier and 5 in `test_capture.py`) | `python3 -I -m unittest discover -s scripts/research` |

Mutants of `src/registry.rs`, each applied alone with `sed` and reverted by copying the original back
(`diff` confirmed the restore), with `cargo test --test withheld`:

| Mutant | Change | Result |
|---|---|---|
| X1 | Drop the length check (check 1) | Killed by `honest_refusals_cannot_be_turned_into_accusations` |
| X2 | Drop the recorded-lists check (check 4) | Killed by the same test |
| X3 | Drop the same-batch accepted check (check 3) | **Survived at first**: the test published each batch's lists before accusing, so check 4 covered check 3. An assertion was added to the duplicate case, accusing before the batch's lists are recorded; X3 was then killed. The added assertion is in commit `7b19611` |
| X4 | The board skips the item-hash check | Killed by `deadline_blames_the_first_silent_hop` |

X1–X4 and the added assertion were run before the commit; the recorded tests above include it.
