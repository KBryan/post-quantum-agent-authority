# Exclusion alternatives study: results at `8c7d329`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only; the main run uses a
`multiprocessing` pool and took about 2 minutes. Rust 1.98.0.

| File | Command (from the repository root) |
|---|---|
| `ah.json`, `ah.txt` | `python3 -I scripts/research/alternatives.py results/2026-12-16-8c7d329/exclusion-alternatives` |
| `rust-tests.txt` | `cd rust/chaum-privacy-research && cargo test`, with the per-binary `test result` lines summed (55 passed, 0 failed). AH1 is `tests/exclusion.rs` `hybrid_keeps_an_absentee_within_the_bound`. A mutant that installs under fail open whatever the bound (`unchecked <= max_unchecked || true` in `window.rs`) makes it fail; the mutant was reverted |
| `diagnostic-ties.txt` | `python3 -I results/2026-12-16-8c7d329/exclusion-alternatives/diagnostic-ties.py > results/2026-12-16-8c7d329/exclusion-alternatives/diagnostic-ties.txt`. Run after the main run, with the same seeds, to explain AH4 (study §3.2); it does not replace the recorded results |
| (Python unit tests, 73 passing: 66 earlier and 7 in `test_alternatives.py`) | `python3 -I -m unittest discover -s scripts/research` |

Before the main run, one pilot trial of 2,000 epochs (Lomax, seed 1) was run to time the script.
It showed single-target denial under P1 taking 80 epochs, against AH4's prediction of at most 30.
The hypotheses were already committed (`66ba0b8`) and were not changed.
