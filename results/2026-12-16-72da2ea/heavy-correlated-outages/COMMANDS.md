# Heavy-tailed correlated outages study: Python results at `72da2ea`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about
4.5 minutes.

| File | Command (from the repository root) |
|---|---|
| `hh.json`, `hh.txt` | `python3 -I scripts/research/heavy.py results/2026-12-16-72da2ea/heavy-correlated-outages` |
| (unit tests, 49 passing: 42 earlier and 7 in `test_heavy.py`) | `python3 -I -m unittest discover -s scripts/research` |

Seeds are fixed in `scripts/research/heavy.py`, so the run is reproducible.
