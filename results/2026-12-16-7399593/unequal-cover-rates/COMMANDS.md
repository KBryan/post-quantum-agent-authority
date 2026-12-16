# Unequal cover rates study: Python results at `7399593`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about 29 s.

| File | Command (from the repository root) |
|---|---|
| `uh.json`, `uh.txt` | `python3 -I scripts/research/unequal.py results/2026-12-16-7399593/unequal-cover-rates` |
| (unit tests, 25 passing: 18 earlier and 7 in `test_unequal.py`) | `python3 -I -m unittest discover -s scripts/research` |

Seeds are fixed in `scripts/research/unequal.py` (`uh2` to `uh6`), so the run is reproducible. In
UH5, K, U and E score the same histories (the same seeds).
