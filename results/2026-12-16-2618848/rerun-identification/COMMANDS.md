# Re-run identification study: Python results at `2618848`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about
3.4 minutes.

| File | Command (from the repository root) |
|---|---|
| `rh.json`, `rh.txt` | `python3 -I scripts/research/rerun.py results/2026-12-16-2618848/rerun-identification` |
| (unit tests, 54 passing: 49 earlier and 5 in `test_rerun.py`) | `python3 -I -m unittest discover -s scripts/research` |

Every stream is seeded from a fixed string (`<seed>/own/<c>`, `<seed>/provider/<g>`,
`<seed>/cover`), so the run is reproducible and the two variants of a trial share every draw.
