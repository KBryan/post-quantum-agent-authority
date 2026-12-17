# Sybil swap with denial study: results at `7c22ccf`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only; the two cases run in
a two-process `multiprocessing` pool, about 1.4 minutes.

| File | Command (from the repository root) |
|---|---|
| `sh.json`, `sh.txt` | `python3 -I scripts/research/swap.py results/2026-12-16-7c22ccf/sybil-swap-denial` |
| `diagnostic-symmetry.txt` | `python3 -I results/2026-12-16-7c22ccf/sybil-swap-denial/diagnostic-symmetry.py results/2026-12-16-7c22ccf/sybil-swap-denial/sh.json > results/2026-12-16-7c22ccf/sybil-swap-denial/diagnostic-symmetry.txt`. Run after the main run to examine SH6 (study §3.2); it reads `sh.json` and simulates nothing, and does not replace the recorded results |
| (unit tests, 80 passing: 73 earlier and 7 in `test_swap.py`) | `python3 -I -m unittest discover -s scripts/research` |

Every stream is seeded from a fixed string (`<seed>/outages`, `<seed>/cover`, and one per
configuration, `<seed>/<policy>/<m>/<kind>`).
