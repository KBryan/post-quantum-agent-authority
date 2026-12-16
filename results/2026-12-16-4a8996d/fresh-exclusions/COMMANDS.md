# Fresh exclusions study: Python results at `4a8996d`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about
1.6 minutes.

| File | Command (from the repository root) |
|---|---|
| `fh.json`, `fh.txt` | `python3 -I scripts/research/fresh.py results/2026-12-16-4a8996d/fresh-exclusions` |
| `diagnostic-first-episode.txt` | `python3 -I results/2026-12-16-4a8996d/fresh-exclusions/diagnostic-first-episode.py > results/2026-12-16-4a8996d/fresh-exclusions/diagnostic-first-episode.txt`. Run after the main run, with the same seeds, to explain FH3 and FH4 (study §3.2); it does not replace the recorded results. Its identification medians are over identified trials only, so at `p = 0.99` it gives 4,280 where the main run, counting the 2 capped trials as infinite, gives 4,405 |
| (unit tests, 64 passing: 61 earlier and 3 in `test_fresh.py`) | `python3 -I -m unittest discover -s scripts/research` |
