# Heavy-tailed correlated outages

This follows from two limits:

- `deadline-length-study.md` found that heavy-tailed offline periods decide the deadline, but
  modelled principals as independent;
- `correlated-outages-study.md` modelled providers, but with exponential outages only, and drew
  its identification model's exclusions at fixed rates rather than from the outage process.

This study combines heavy tails with provider correlation, and drives exclusions from the outages
themselves.

| Item | Value |
|---|---|
| Base | `main` at `74b3be7` |
| Branch | `research/heavy-correlated-outages` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

### 1.1 Model

The model is that of `correlated-outages-study.md` §1.1: a principal is online exactly when its own
on/off process and its provider's are both online. The total offline share is 0.1, and `ρ` of it
comes from the provider. Online periods are exponential. Offline periods differ by case:

| Case | Provider outages | Individual outages |
|---|---|---|
| **provider-heavy** | Lomax, `α = 1.5`, mean 1 (`λ = 0.5`) | Exponential, mean 1 |
| **both-heavy** | Lomax | Lomax |

Both start in the stationary state, with an offline period's remaining length drawn from its
equilibrium distribution (`deadline-length-study.md` §1.1, verified there by LH2).

For identification, epochs start every `T = 100` time units, and each window has deadline
`D = 10`. A principal is excluded in an epoch when it misses the first run's deadline; exclusions
from later runs within the epoch are ignored. There are `N = 40` principals in 4 provider groups
of 10, under dummy cover at rate 0.5, with a perfect behaviour signal and the existing
`exclusion_likelihoods`.

### 1.2 Expectations, before the runs

- **Liveness.** `correlated-outages-study.md` found that the cascade follows the number of miss
  events per run, about `E(D) = N · a_i(D) + G · a_s(D)`. Under a heavy tail, `a(D)` falls only as
  `(1 + 2D)^−0.5`. If only the providers are heavy-tailed, the slow-falling term is multiplied by
  `G` rather than `N`, so the deadline that keeps `E` small should be far shorter than the
  independent heavy-tailed one. For `α = 1.5` the deadline scales as the square of the multiplier:
  `(N/G)² = 10⁴` times shorter at `N = 1,000`, `G = 10`.
- **Persistence.** A heavy-tailed outage that has already outlasted the deadline is likely to last
  much longer, so a group excluded in one epoch is likely to be excluded in the next. For Lomax,
  `P(R > 110 | R > 10) = (221/21)^−0.5 ≈ 0.31`.
- **Identification.** If individual outages are exponential and `D = 10`, individuals are almost
  never excluded alone (`a_i ≈ 5 × 10⁻⁷` per epoch). The 10 members of a group then have identical
  exclusion histories, so the posterior within a group stays uniform: the group can be found, the
  individual cannot.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| HH1 | With Lomax offline periods and `ρ = 0`, and one principal per provider (independent samples), the simulated `a(D)` matches `0.1 · (1 + 2D)^−0.5` at `D` = 0, 1, 10 and 100 | `heavy.py hh1` (100,000 samples) | Any point outside its 99% interval |
| HH2 | **Correlation rescues liveness under heavy tails when the providers carry the tail.** `N = 1,000`, `G = 10`, 200 epochs per point: (a) provider-heavy, `ρ = 0.9`, `D = 100`: mean runs ≤ 1.2; (b) both-heavy, `ρ = 0.9`, `D = 1,000`: mean runs < 1.5, against about 2.5 for both-heavy `ρ = 0` (`deadline-length-study.md`: 2.53) | `heavy.py hh2` | (a) or (b) fails |
| HH3 | **Group exclusions persist across epochs under the heavy tail.** One provider, `π_s = 0.09`, `T = 100`, `D = 10`: given the group is excluded in one epoch, it is excluded in the next with probability 0.25 to 0.40 for Lomax, and at most 0.01 for exponential | `heavy.py hh3` (200,000 epochs each) | Either is outside its range |
| HH4 | **The group is found, the individual is not.** Provider-heavy, `ρ = 0.9`, 200 runs of up to 4,000 epochs: `T`'s group reaches posterior mass 0.95 in at least 95% of runs; `T` itself reaches 0.95 in at most 5%. Both-heavy, `ρ = 0.9`: the median epochs to identify `T` exceeds 1,000 (runs that reach the cap count as infinite) | `heavy.py hh4` | Any bound is missed |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `72da2ea` | `scripts/research/heavy.py` and `test_heavy.py` (7 tests; 49 in the directory, all passing) | `results/2026-12-16-72da2ea/heavy-correlated-outages/` (`hh.json`, `hh.txt`, `COMMANDS.md`; about 4.5 minutes) |

### 3.1 Marginal miss rate, Lomax, `ρ = 0` (100,000 independent samples)

| `D` | `0.1 · (1 + 2D)^−0.5` | Observed | 99% interval |
|---|---|---|---|
| 0 | 0.1000 | 0.0984 | 0.0976–0.1024 |
| 1 | 0.0577 | 0.0569 | 0.0558–0.0596 |
| 10 | 0.0218 | 0.0217 | 0.0206–0.0230 |
| 100 | 0.0071 | 0.0069 | 0.0064–0.0077 |

### 3.2 Epochs under P1 (`N = 1,000`, `G = 10`, 200 epochs per point)

`E` is the expected miss events per run, `N · a_i(D) + G · a_s(D)` (§1.2).

| Case | `ρ` | `D` | `E` | Mean runs | Capped | Mean latency (uncapped) | Mean share excluded | Largest | Epochs excluding ≥ 10% |
|---|---|---|---|---|---|---|---|---|---|
| provider-heavy | 0.5 | 10 | 0.11 | 1.15 | 0 | 6.4 | 0.011 | 0.20 | 20 |
| | 0.5 | 100 | 0.035 | 1.03 | 0 | 8.4 | 0.004 | 0.20 | 6 |
| | 0.5 | 1,000 | 0.011 | 1.02 | 0 | 43.7 | 0.002 | 0.10 | 4 |
| provider-heavy | 0.9 | 10 | 0.20 | 1.28 | 0 | 6.4 | 0.025 | 0.30 | 42 |
| | 0.9 | 100 | 0.063 | **1.08** | 0 | 15.5 | 0.008 | 0.10 | 16 |
| | 0.9 | 1,000 | 0.020 | 1.02 | 0 | 42.2 | 0.003 | 0.20 | 4 |
| both-heavy | 0 | 10 | 21.8 | 46.7 | 159 | 336.3 | 0.268 | 0.32 | 195 |
| | 0 | 100 | 7.1 | 9.5 | 0 | 929.1 | 0.026 | 0.09 | 0 |
| | 0 | 1,000 | 2.2 | **2.63** | 0 | 2,165.7 | 0.003 | 0.02 | 0 |
| both-heavy | 0.9 | 10 | 2.6 | 3.16 | 0 | 26.5 | 0.037 | 0.30 | 57 |
| | 0.9 | 100 | 0.84 | 1.74 | 0 | 105.3 | 0.008 | 0.10 | 15 |
| | 0.9 | 1,000 | 0.27 | **1.21** | 0 | 382.0 | 0.003 | 0.10 | 5 |

### 3.3 Persistence of group exclusions (one provider, `π_s = 0.09`, `T = 100`, `D = 10`, 200,000 epochs)

| Provider outages | Exclusion rate (formula) | Excluded epochs | `P(next excluded \| excluded)` |
|---|---|---|---|
| Lomax | 0.0183 (0.0196) | 3,651 | **0.271** |
| Exponential | 0.00001 (0.000004) | 2 | 0.0 |

### 3.4 Identification from outage-driven exclusions (`N = 40`, 4 groups, `ρ`, `T = 100`, `D = 10`, 200 runs, cap 4,000 epochs)

| Case | `ρ` | Mean share excluded per epoch | `T` identified | Median epochs, `T` | Group found | Median epochs, group |
|---|---|---|---|---|---|---|
| provider-heavy | 0.9 | 0.020 | **0** of 200 | never | 200 | 190.5 |
| both-heavy | 0.9 | 0.022 | 186 | 2,308.5 | 200 | 179.5 |
| both-heavy | 0 | 0.021 | 200 | 361.5 | 200 | 335 |

### 3.5 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| HH1 | All four points inside (§3.1) | **Holds** |
| HH2 | (a) provider-heavy, `ρ = 0.9`, `D = 100`: 1.08 mean runs. (b) both-heavy, `ρ = 0.9`, `D = 1,000`: 1.21, against 2.63 at `ρ = 0` | **Holds** |
| HH3 | Lomax: 0.271, inside 0.25–0.40. Exponential: 0.0 | **Holds, but the exponential part is weak evidence:** it rests on 2 excluded epochs in 200,000, because an exponential outage outlasting `D = 10` is that rare (formula rate `4 × 10⁻⁶`). The exponential process is memoryless, so its conditional probability equals the unconditional rate, which is analysis, not this measurement |
| HH4 | Provider-heavy: group found in all 200 runs, `T` in none. Both-heavy: median 2,308.5 epochs for `T` (186 of 200 within the cap) | **Holds** |

## 4. What this means

1. **Where the tail sits matters as much as whether there is one.** With the heavy tail in shared
   provider outages and individual outages light-tailed, a deadline of 100 mean offline periods
   gives 1.08 runs per epoch at `N = 1,000`, with a mean latency of about 15. With independent
   heavy-tailed outages, a deadline of 1,000 still gives 2.6 runs and a latency of about 2,200
   (`deadline-length-study.md` found the same). The event count `E` predicts the runs well: about
   `1 + E` for `E` up to 1 (§3.2).
2. **The deadline study's dilemma eases.** `deadline-length-study.md` §4 found no good deadline
   under heavy tails: a short one leaks and cascades, a long one hands every corrupt holdout a long
   delay. If the tail is in provider outages, a short deadline already keeps the cascade small, so
   the holdout delay `c · D` stays short too. If individual outages are heavy-tailed as well, the
   relief is partial: 1,000 mean offline periods still give 1.21 runs.
3. **Heavy-tailed group exclusions persist.** A group excluded in one epoch is excluded in the next
   with probability 0.27 (§3.3), against an unconditional rate of 0.018. Its members lose service
   and cover for runs of epochs, not single ones.
4. **Identification depends on individual exclusions, not on how many are excluded.** In the three
   cases of §3.4 about 2% of principals are excluded per epoch, yet the target is identified in
   362 epochs (independent heavy tails), 2,309 (both heavy, mostly shared) or never (heavy shared,
   light individual). When individuals are never excluded alone, members of a group have identical
   histories, and only the group is revealed, in about 180–190 epochs (S27).
5. **The recommendation, as a research finding and not a design decision:** the best case for
   both liveness and privacy is shared heavy-tailed outages with light-tailed individual ones and a
   deadline of a few individual mean offline periods. What is left is the provider-group leak
   (S27). A deployment should measure, separately for individual and shared outages, the share of
   offline time and the tail of the outage lengths. With those measurements, `E(D)` gives the
   deadline.

### Limits

- **Assumed availability:** Lomax with `α = 1.5` stands for "heavy-tailed"; other shapes are not
  run. One level of grouping, equal groups, exponential online periods.
- **Identification counts only first-run exclusions** within an epoch; re-runs would add a few
  more. A perfect behaviour signal, as before.
- **HH3's exponential case** rests on 2 events (§3.5).
- **Instantaneous checks and re-runs**, as before.
- **No change to the threat model:** S27 already covers group exclusion; this study measures it
  under heavy tails.
