# Non-checker exclusion study: Python results at `3fe392a`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about 11 s.

| File | Command (from the repository root) |
|---|---|
| `xh.json`, `xh.txt` | `python3 -I scripts/research/intersection.py results/2026-12-16-3fe392a/non-checker-exclusion xh` |
| (unit tests, 18 passing) | `python3 -I -m unittest discover -s scripts/research` |

Seeds are fixed in `scripts/research/intersection.py` (`xh6` to `xh9`), so the run is reproducible.
