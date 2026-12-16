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

To be filled after the runs.

## 4. What this means

To be filled after the runs.
