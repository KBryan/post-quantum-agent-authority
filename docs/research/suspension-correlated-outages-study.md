# Suspension under correlated outages

This follows from `silent-mix-policy-study.md` §4 and its Limits. Under suspension (PA-SUSPEND), a
mix blamed for silence sits out the rest of the epoch, and the cascade is the first 3 mixes in a
fixed priority order that are not suspended. The cascade is fully corrupt in an epoch only if
every honest mix ahead of the third corrupt mix is offline in that epoch. There are `H3` such
mixes, 24.5 on average at `M = 100`, `c = 10`.

That study counted the adversary's power in **mixes**: a capturer that can keep `D` mixes offline
at once leaks in a share `P(H3 ≤ D)` of deployments. Outages were independent, one mix at a time.
Real mixes share hosting providers and networks, and one provider outage, accidental or forced,
takes all of its mixes offline together. This study asks what that does to suspension, and
whether choosing the cascade from distinct providers helps.

| Item | Value |
|---|---|
| Base | `main` at `dde8712` |
| Branch | `research/suspension-correlated-outages` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

### 1.1 Model

`M = 100` mixes, `c = 10` of them corrupt, a cascade of 3, a fixed random priority order, as in
`silent-mix-policy-study.md`.

| Element | Model |
|---|---|
| **Honest hosting** | The 90 honest mixes are spread over `G = 10` providers. **Equal**: 9 each. **Concentrated**: 27, 18, 14, 9, 7, 5, 4, 3, 2 and 1, an illustrative market where three providers host 65% |
| **Corrupt hosting** | The adversary hosts its 10 mixes on its own infrastructure: `k_a` provider identities of its own (1 or 3), mixes assigned in turn. It never takes its own providers down, and they suffer no outages |
| **Outages (A0)** | In each epoch, independently: each honest provider is down with probability `s`, and each honest mix is down on its own with probability `i`. A mix is offline if either is down. The per-mix offline share `π` is held fixed, with `s = πρ` and `(1 − i)(1 − s) = 1 − π`. `ρ` is 0, 0.5 or 0.9; `π` is 0.02 (as in `silent-mix-policy-study.md` PH6) or 0.1 |
| **Capturer (A1-P)** | Can keep up to `D_p` honest **providers** down at once, with all their mixes. It chooses them knowing the order |
| **Selection** | **Plain**: the first 3 mixes in the order that are not suspended. **Diverse**: the same walk, but a mix is skipped if its provider already has a mix in the cascade |

Offline lasts the whole epoch. Under suspension that is close to the one-run outages of the earlier
study: a mix that fails at its turn is suspended for the rest of the epoch either way. Each offline
mix met in the walk costs one failed run; an epoch stalls if 50 runs fail.

### 1.2 What can be computed per order

For a given order and hosting, both measures are exact:

- **Passive leak (plain).** Let `S` be the honest mixes ahead of the third corrupt mix, and `n_p`
  how many of them provider `p` hosts. The epoch leaks iff all of `S` is offline:
  `Π_p [s + (1 − s) · i^{n_p}]` over the providers with `n_p > 0`. An order with `H3 = 0` leaks
  with probability 1.
- **Providers the capturer needs (`K`).** Plain: the number of distinct providers hosting `S`.
  Diverse: let `t` be the position at which the **third distinct** adversary provider first
  appears; `K` is the number of honest providers with a mix before `t`, because
  taking a provider down removes all its mixes from the walk and nothing else changes the order of
  the adversary's picks. With `k_a < 3`, no diverse cascade is fully corrupt, so `K` is infinite.

The capturer leaks in a deployment iff `K ≤ D_p`. Averaging over random orders gives the leak
shares. An epoch simulation (§1.4) checks the passive formula and measures liveness.

### 1.3 Expectations, before the runs

- **Passive outages should barely matter.** A leak needs every mix in `S` offline. `S` is usually
  large, and a small `S` is rare (`P(H3 ≤ 1)` = 0.28%). Correlation makes two mixes in one
  provider fail together, but at `π = 0.1` with `ρ = 0.9`, a provider is down in only 9% of
  epochs.
- **Provider denial should matter, and concentration should decide how much.** `K ≤ H3`, so
  provider denial is never weaker than mix denial. With equal providers, the 24.5 honest mixes
  ahead usually span most providers. With concentrated hosting, they are mostly in the top two or
  three.
- **Diverse selection should help a lot if the adversary has one provider identity**, since a
  cascade can then hold only one corrupt mix, and less if it has three. It pushes the third
  distinct adversary provider later in the order than the third corrupt mix, so more honest
  providers appear before it.

### 1.4 Design

| Component | Design |
|---|---|
| Python: `scripts/research/providers.py` | Hosting, orders, the exact per-order passive leak and `K` (§1.2), averaged over 200,000 random orders per configuration; and an epoch simulation of suspension with plain or diverse selection under A0. String-seeded `random.Random`, one stream per configuration |
| Python: `scripts/research/test_providers.py` | Unit tests of hosting, both selections, `K` against a brute-force search over provider subsets, and the passive formula against enumeration on small cases |
| Rust, TLA+ | Not changed, as in `silent-mix-policy-study.md` |

## 2. Hypotheses, recorded before the code and the runs

The baseline is `P(H3 = 0)` = 0.074%: orders whose first three mixes are corrupt leak in every
epoch whatever the outages. Mix-level leak shares from `silent-mix-policy-study.md`:
`P(H3 ≤ 1)` = 0.28%, `P(H3 ≤ 2)` = 0.66%, `P(H3 ≤ 3)` = 1.26%, `P(H3 ≤ 5)` = 3.14%.

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| CH1 | **The exact passive formula matches the epoch simulation.** Concentrated hosting, `π = 0.1`, `ρ = 0.9`, plain selection: the simulated leaked-epoch share (20,000 deployments × 52 epochs) is within 3 standard errors of the mean of the exact formula over the same deployments' orders | `providers.py` | Outside 3 standard errors |
| CH2 | **Passive correlated outages barely raise the leak.** Plain selection, every combination of equal or concentrated hosting, `π` of 0.02 or 0.1, and `ρ` of 0, 0.5 or 0.9: the mean leak share is below twice the baseline, 0.148% | `providers.py` | Any configuration reaches 0.148% |
| CH3 | **Concentration makes provider denial dangerous.** Plain selection, `k_a = 1`, `D_p = 3`: with concentrated hosting, at least 5% of deployments leak (four times the mix-level 1.26%). With equal hosting, fewer than 5% do | `providers.py` | Either bound is missed |
| CH4 | **Diverse selection helps.** With `k_a = 1`, no deployment leaks at any `D_p` (including the initial draw). With `k_a = 3`, the share that leaks at each `D_p` in 1, 2, 3 and 5 is at most half that of plain selection, for both hostings | `providers.py` | Any leak with `k_a = 1`, or any share above half |
| CH5 | **Diverse selection keeps liveness.** Epoch simulation, concentrated hosting, `π = 0.1`, `ρ = 0.9`, `k_a = 3`, diverse selection: no epoch stalls, and the mean failed runs per epoch is below 1 | `providers.py` | Any stall, or a mean of 1 or more |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `65263de` | `scripts/research/providers.py` and `test_providers.py` (8 tests; 112 in the directory, all passing) | `results/2026-12-17-65263de/suspension-correlated-outages/` (`providers.json`, `providers.txt`, `COMMANDS.md`) |

### 3.1 Passive outages, plain selection (exact, 200,000 orders per hosting)

Mean share of epochs that leak. The orders with `H3 = 0` contribute 0.071% (equal) and 0.067%
(concentrated) on their own.

| Hosting | `π` | `ρ = 0` | `ρ = 0.5` | `ρ = 0.9` |
|---|---|---|---|---|
| Equal | 0.02 | 0.0747% | 0.0752% | 0.0756% |
| Equal | 0.1 | 0.0953% | 0.0984% | 0.1012% |
| Concentrated | 0.02 | 0.0713% | 0.0724% | 0.0733% |
| Concentrated | 0.1 | 0.0943% | 0.1015% | 0.1086% |

### 3.2 A capturer that takes down whole providers (exact, 200,000 orders per hosting)

Share of deployments in which a capturer with a budget of `D_p` providers holds a fully corrupt
cascade. The mix-level row is `P(H3 ≤ D)` with `D = D_p` mixes, from `silent-mix-policy-study.md`.

| Selection | Hosting | `k_a` | `D_p = 0` | 1 | 2 | 3 | 5 |
|---|---|---|---|---|---|---|---|
| (mix-level, `D` mixes) | — | — | 0.074% | 0.28% | 0.66% | 1.26% | 3.14% |
| Plain | Equal | any | 0.071% | 0.32% | 0.85% | 1.90% | 6.54% |
| Plain | Concentrated | any | 0.067% | 0.40% | 1.22% | **3.16%** | **15.1%** |
| Diverse | either | 1 | 0 | 0 | 0 | 0 | 0 |
| Diverse | Equal | 3 | 0.022% | 0.10% | 0.29% | 0.65% | 2.46% |
| Diverse | Concentrated | 3 | 0.018% | 0.12% | 0.40% | 1.13% | 6.48% |

### 3.3 Epoch simulation (20,000 deployments × 52 epochs; concentrated, `π = 0.1`, `ρ = 0.9`)

| Selection | `k_a` | Leaked epochs (simulated) | Exact, same orders | Stalled epochs | Failed runs per epoch: mean, max |
|---|---|---|---|---|---|
| Plain | 1 | 0.129% (SE 0.021%) | 0.127% | 0 | 0.35, 20 |
| Diverse | 3 | 0.048% (SE 0.013%) | — | 0 | 0.42, 25 |

### 3.4 Hypotheses

| ID | Measured | Verdict |
|---|---|---|
| CH1 | 0.129% simulated against 0.127% exact: 0.1 standard errors | **Holds** |
| CH2 | The highest is 0.109% (concentrated, `π = 0.1`, `ρ = 0.9`), below 0.148% | **Holds** |
| CH3 | Concentrated, `D_p = 3`: 3.16%, below the predicted 5%. Equal: 1.90%, below 5% | **Falsified as stated.** Concentration does raise the leak (1.7 times at `D_p = 3`, 2.3 times at `D_p = 5`), but less than predicted at `D_p = 3`. Even concentrated, the top three providers host 65% of honest mixes, so all of the 24.5 honest mixes ahead are rarely in three providers. The effect grows with the budget: 15.1% at `D_p = 5`, against 6.5% for equal hosting and 3.1% for five mixes |
| CH4 | `k_a = 1`: no deployment leaks at any budget. `k_a = 3`: diverse/plain ratios of 0.32–0.38 (equal) and 0.31–0.43 (concentrated) at `D_p` of 1, 2, 3 and 5 | **Holds** |
| CH5 | No stall; 0.42 failed runs per epoch | **Holds** |

## 4. What this means

1. **Passive correlated outages are not a threat to suspension.** Even with 10% of each mix's
   epochs offline, 90% of it shared with its provider, and concentrated hosting, the leak rose
   from 0.071% (the initial draws) to at most 0.109% of epochs. A leak needs every honest mix
   ahead of the third corrupt one offline together, and a small set of such mixes is rare.
2. **Provider-level denial is stronger than mix-level denial, but only by a modest factor.** One
   provider outage removes all its mixes at once, so a budget of `D_p` providers is never weaker
   than `D_p` mixes. At three providers, it leaked in 1.9% (equal) or 3.2% (concentrated) of
   deployments, against 1.26% for three mixes; at five, 6.5% or 15.1%, against 3.1%. The
   prediction that concentrated hosting would reach 5% at three providers was wrong; it does so
   between three and five.
3. **Concentration is what makes provider denial matter.** The gap between equal and concentrated
   hosting grows with the budget. A deployment whose honest mixes sit on a few large providers is
   exposed to an adversary that can take those providers down.
4. **Choosing the cascade from distinct providers helps, under one condition.** If the adversary
   has only one provider identity, a diverse cascade holds at most one corrupt mix, and nothing
   leaked at any budget, including the initial draws. With three provider identities, diverse
   selection cut the leak to between a third and under half of plain selection, at no cost in
   stalls (0.42 failed runs per epoch). So the rule moves the problem to how hard it is to obtain
   provider identities: diversity is worth exactly as much as provider identity is costly to
   fake.
5. **Suggestion for PA-SUSPEND, as a research finding and not a design decision:** if suspension
   is adopted, select the cascade from distinct providers, and record each mix's provider in a
   way that can be checked (for example, its network's autonomous system). Measuring how honest
   mixes are spread over providers says how much a provider-level adversary gains.

The provider-level capturer is recorded as S33 in the threat model, and diverse selection as a
separate research proposal, PA-DIVERSE. PA-SUSPEND's row is not changed.

### Limits

- **Provider identity is assumed verifiable and costly.** The adversary is given 1 or 3
  identities. If it can claim as many as it likes, diverse selection gives nothing. How to bind a
  mix to a provider is not studied.
- **The adversary's own providers never fail**, and it never hosts on honest providers. Hosting
  corrupt mixes on an honest provider would expose them to that provider's outages, and to the
  diverse rule's limit of one per provider; that is not modelled.
- **One grouping level, two illustrative hostings.** Regions, networks and software monocultures
  are other correlations.
- **Outages last whole epochs and are independent between epochs.** Persistence would not change
  the mean leak share but would cluster leaks in time.
- **The capturer is counted in providers, not in cost.** Taking down a large provider is harder
  than a small one; the model treats them alike.
- **CH3 failed as stated.** Its verdict is recorded as run; no diagnostic was needed, as the exact
  computation over 200,000 orders leaves no doubt about the value.
