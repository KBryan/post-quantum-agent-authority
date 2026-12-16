# N = 1,000 identification study: Python results at `df52022`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about
3.5 minutes.

| File | Command (from the repository root) |
|---|---|
| `nh.json`, `nh.txt` | `python3 -I scripts/research/n1000.py results/2026-12-16-df52022/n1000-identification` |
| `diagnostic-repeats.txt` | `python3 -I results/2026-12-16-df52022/n1000-identification/diagnostic-repeats.py > results/2026-12-16-df52022/n1000-identification/diagnostic-repeats.txt`. Run after the main run, to explain NH3 (study §3.2); it does not replace the recorded results |
| (unit tests, 61 passing: 54 earlier and 7 in `test_n1000.py`) | `python3 -I -m unittest discover -s scripts/research` |

Every stream is seeded from a fixed string, so the runs are reproducible.
