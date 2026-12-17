# Silent mix policy study: results at `9dbdbfa`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only (`multiprocessing`
for the independent configurations; each configuration has its own string-seeded stream, so the
result does not depend on scheduling).

| File | Command (from the repository root) |
|---|---|
| `silence.json`, `silence.txt` | `python3 -I scripts/research/silence.py results/2026-12-17-9dbdbfa/silent-mix-policy` (about 13 seconds wall time) |
| (Python unit tests, 104 passing: 90 earlier and 14 in `test_silence.py`) | `python3 -I -m unittest discover -s scripts/research` |

`silence.json` holds the analytic predictions (`predictions`) and one entry per configuration
(`results`). Keys starting `PH1/` to `PH6/` are the hypothesis runs; keys starting `table/` are the
52-epoch comparison of every policy against every adversary (A0 with `q = 0.02`; A1 with a
concurrent budget `D = 3` under Suspend). For the long runs (`PH1/…`, `PH6/T-remove/A0/long`)
`leaked_epoch_share` is not meaningful: those trials stop at the first leak.

No Rust or TLA+ file changed, so no Rust tests were re-run for this study.
