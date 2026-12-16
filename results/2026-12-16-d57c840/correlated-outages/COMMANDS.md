# Correlated outages study: Python results at `d57c840`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only. Run time about 24 s.

| File | Command (from the repository root) |
|---|---|
| `oh.json`, `oh.txt` | `python3 -I scripts/research/outages.py results/2026-12-16-d57c840/correlated-outages` |
| `diagnostics.txt` | Run after the main run, to diagnose OH1 and OH2 (study §3.4); the command is below |
| (unit tests, 42 passing: 35 earlier and 7 in `test_outages.py`) | `python3 -I -m unittest discover -s scripts/research` |

Seeds are fixed in `scripts/research/outages.py`, so the main run is reproducible. The
diagnostics do not replace the recorded results.

The diagnostics command, from the repository root:

```sh
python3 -I -c "
import sys; sys.path.insert(0,'scripts/research')
import outages as ou
print('OH1 diagnostic: rho=0, 200,000 samples, seeds 1-5 (relative error, inside 99%)')
for seed in (1,2,3,4,5):
    rows = ou.miss_rate(0.0, (0.0,1.0,2.0,4.0), 200_000, seed)
    print(seed, [(r['D'], round(r['rel_err'],3), r['inside']) for r in rows])
print('OH2 diagnostic: one principal per provider (independent samples), 400,000 samples')
for rho in (0.5, 0.9):
    for seed in (11, 12):
        rows = ou.miss_rate(rho, (1.0,2.0,4.0), 400_000, seed, groups=1, per_group=1)
        print(rho, seed, [(r['D'], round(r['observed'],5), round(r['rel_err'],3), r['inside']) for r in rows])
" > results/2026-12-16-d57c840/correlated-outages/diagnostics.txt
```
