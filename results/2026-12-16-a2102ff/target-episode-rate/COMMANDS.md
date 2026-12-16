# Target episode rate study: Python results at `a2102ff`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about
1.8 minutes.

| File | Command (from the repository root) |
|---|---|
| `eh.json`, `eh.txt` | `python3 -I scripts/research/targeted.py results/2026-12-16-a2102ff/target-episode-rate` |
| (unit tests, 67 passing: 64 earlier and 3 in `test_targeted.py`) | `python3 -I -m unittest discover -s scripts/research` |

Every stream is seeded from a fixed string (`<seed>/rivals`, `<seed>/target`, `<seed>/cover`).
