# Suspension under correlated outages: results at `65263de`

Machine: 15 cores, 24 GiB, macOS 26.6.2. Python 3.9.6, standard library only (`multiprocessing`
for the four independent jobs; each has its own string-seeded stream, so the result does not
depend on scheduling).

| File | Command (from the repository root) |
|---|---|
| `providers.json`, `providers.txt` | `python3 -I scripts/research/providers.py results/2026-12-17-65263de/suspension-correlated-outages` (about 6 seconds wall time) |
| (Python unit tests, 112 passing: 104 earlier and 8 in `test_providers.py`) | `python3 -I -m unittest discover -s scripts/research` |

`providers.json` holds, under `results`:

- `orders/equal` and `orders/concentrated`: 200,000 random orders each. `mean_passive_leak_plain`
  is the exact per-order passive leak averaged over the orders, for each `π` and `ρ`.
  `capturer_leak_share` is the share of orders with `K ≤ D_p`, for plain selection, diverse with
  `k_a = 1` and diverse with `k_a = 3`. `K_distribution` gives the counts (`inf`: no fully corrupt
  cascade is possible).
- `sim/...`: the epoch simulations (20,000 deployments × 52 epochs) for CH1 (plain) and CH5
  (diverse).

No Rust or TLA+ file changed, so no Rust tests were re-run for this study.
