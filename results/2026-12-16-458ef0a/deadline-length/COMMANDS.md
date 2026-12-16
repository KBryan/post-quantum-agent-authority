# Deadline length study: Python results at `458ef0a`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about 27 s.

| File | Command (from the repository root) |
|---|---|
| `lh.json`, `lh.txt` | `python3 -I scripts/research/deadline.py results/2026-12-16-458ef0a/deadline-length` |
| (unit tests, 35 passing: 25 earlier and 10 in `test_deadline.py`) | `python3 -I -m unittest discover -s scripts/research` |

Seeds are fixed in `scripts/research/deadline.py`, so the run is reproducible.
