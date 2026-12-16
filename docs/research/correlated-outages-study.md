# Correlated outages and the check window

This follows from `deadline-length-study.md` §4, Limits: "Real outages are correlated (a network
or provider failure takes many principals offline at once), which would make the cascade worse."
That sentence was a guess. This study tests it, and asks what correlated outages do to the
exclusion leaks (S25, S26).

| Item | Value |
|---|---|
| Base | `main` at `c77c6ea` |
| Branch | `research/correlated-outages` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned |

## 1. The question

In `deadline-length-study.md` every principal goes offline independently. Real principals share
providers, networks and regions, and an outage of one takes all its principals offline together.
This changes the **pattern** of misses even when each principal's own miss rate stays the same.
Misses come in blocks, so they come in fewer events, each larger.

### 1.1 Model

Each of `N` principals belongs to one of `G` equal provider groups. A principal is online exactly
when both its own on/off process and its provider's are online. Both processes have exponential
online and offline periods, with mean offline period 1, the time unit. The total offline share is
held at `π_off = 0.1`, and `ρ` sets how much of it comes from the provider:

- provider offline share `π_s = 0.1 ρ`;
- individual offline share `π_i = 1 − 0.9 / (1 − π_s)`, so that `(1 − π_i)(1 − π_s) = 0.9`.

`ρ = 0` is the independent model of `deadline-length-study.md`. Here `ρ` takes 0, 0.5 and 0.9,
with `N = 1,000` and `G = 10` (100 principals per provider). The epoch rules are those of
`deadline-length-study.md` §1.2: P1, a 50-run cap, and instantaneous checks and re-runs.

For the intersection question (Q3 below), exclusion is modelled directly, as in
`non-checker-exclusion-study.md`:

- `N = 40` in 4 groups of 10, under dummy cover at rate 0.5, with a perfect behaviour signal;
- each epoch, each group is excluded with probability `a_g = 0.1 ρ`;
- each principal is also excluded alone with probability `a_i`;
- `a_g` and `a_i` are set so that a principal's total exclusion rate is 0.1.

Exclusion is independent of which principal is the B-principal, so the existing likelihood
`exclusion_likelihoods` applies unchanged.

### 1.2 Questions

| | Question |
|---|---|
| Q1 | Does correlation change a principal's own miss rate `a(D)`? |
| Q2 | Does it make the P1 cascade worse, as the earlier study guessed, or better? And what does it do to the spread of exclusions between epochs? |
| Q3 | Does it make identification by exclusion faster or slower, and what does it reveal instead? |

### 1.3 Expectations, before the runs

- **Q2:** the cascade is driven by the number of miss **events** per run. Under correlation that
  is about `N · a_i + G · a_s`, which is smaller than `N · a`, so the cascade should be **less**
  likely. But one provider event excludes 100 principals at once, so the share excluded in an
  epoch should have a much heavier upper tail.
- **Q3:** a group exclusion tells the adversary only which group the B-principal is in. Within the
  group, only individual exclusions help, and they are rarer. Identification of the individual
  should be slower, and identification of its group faster.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| OH1 | With `ρ = 0`, the model reproduces the independent one: `a(D)` from the simulation matches `π_off · e^−D` at `D` = 0, 1, 2 and 4 (99% interval) | `outages.py oh1` | Any point outside |
| OH2 | With `ρ` = 0.5 and 0.9, the marginal `a(D)` stays within 25% of `0.1 · e^−D` at `D` = 1, 2 and 4: correlation changes who misses together, not how often each misses | `outages.py oh2` | Any point off by more than 25%, beyond its 99% interval |
| OH3 | **The cascade is less likely under correlation.** At `N = 1,000`, `D = 2`, where the independent model hit the cap in 99 of 100 epochs: at `ρ = 0.9`, fewer than half the epochs hit the cap, and the mean runs per epoch is at most 5. At `D` = 2, 4 and 8, mean runs at `ρ = 0.9` is at most that at `ρ = 0` | `outages.py oh3` (200 epochs per point) | Either part fails. This would confirm the earlier guess |
| OH4 | **Exclusions are lumpier.** At `D = 4`, 1,000 epochs: at `ρ = 0.9`, at least 0.5% of epochs exclude 10% or more of honest principals; at `ρ = 0`, none do | `outages.py oh4` | Either bound is missed |
| OH5 | **Identification by exclusion is slower, and the target's group is found first.** `N = 40`, total exclusion rate 0.1: the median epochs to identify the target at `ρ = 0.9` is at least twice that at `ρ = 0` (`non-checker-exclusion-study.md` XH7: 69.5). At `ρ = 0.9`, the target's group reaches posterior mass 0.95 in at most half the epochs needed for the target itself | `outages.py oh5` (200 runs per point) | Either part fails |

## 3. Results

To be filled after the runs.

## 4. What this means

To be filled after the runs.
