# Correlated outages study: Python results at `d57c840`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about 24 s.

| File | Command (from the repository root) |
|---|---|
| `oh.json`, `oh.txt` | `python3 -I scripts/research/outages.py results/2026-12-16-d57c840/correlated-outages` |
| `diagnostics.txt` | Run after the main run, to diagnose OH1 and OH2 (study §3.4): `miss_rate` with seeds 1–5 at 200,000 samples for `ρ = 0`, and with one principal per provider (`groups=1, per_group=1`) at 400,000 samples and seeds 11 and 12 for `ρ` = 0.5 and 0.9. The exact command is a `python3 -I -c` call of `outages.miss_rate`, as in the file's two header lines |
| (unit tests, 42 passing: 35 earlier and 7 in `test_outages.py`) | `python3 -I -m unittest discover -s scripts/research` |

Seeds are fixed in `scripts/research/outages.py`, so the main run is reproducible. The
diagnostics do not replace the recorded results.
