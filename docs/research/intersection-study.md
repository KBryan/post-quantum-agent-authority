# Probabilistic intersection analysis

This follows from `privacy-epochs-study.md` §1 and §4, and `chaum-pqaa-research-brief.md` §8 item
5. Behavioural linkage and long-term intersection across epochs need probabilistic analysis; TLC
cannot do it.

| Item | Value |
|---|---|
| Base | `main` at `5601844` |
| Branch | `research/intersection` |
| Tools | Python 3.9 standard library only. No probabilistic model checker is installed (`prism` and `storm` are absent), and no dependency is added |
| Status | Research only |

## 1. The question

Pseudonyms are fresh every epoch, and the bounded models show one epoch's registrations are
unlinkable (`PE_Safe_*`, given the single-batch rule). Across many epochs, two things remain
public:

- **participation**: who registered in each epoch. The issuer bills applicants, and a network
  observer sees submissions to the first mix;
- **behaviour**: what the epoch's pseudonyms do on chain.

If one principal behaves recognisably whenever it participates (for example, it always coordinates
with the same counterparty), the adversary can intersect the participation sets of the epochs in
which that behaviour appears.

**How many epochs until the adversary is confident who it is, and what stops it?**

## 2. Model

| Element | Definition |
|---|---|
| Principals | `N`, one of them the target `T` |
| Participation | In each epoch, each principal registers independently with probability `p`; the target with probability `p_T` (default `p`). The adversary observes the set `A_e` of registrants exactly |
| Unlinkability within an epoch | Ideal: the epoch's pseudonyms are a uniformly random assignment to `A_e`. This is what `PE_Safe_*` checks symbolically |
| Behaviour | In an epoch where `T` participates, its pseudonym shows behaviour `B` with probability `q`. Every other participant's pseudonym shows it with probability `r`, independently |
| Observation | `A_e`, and `m_e`, the number of the epoch's pseudonyms showing `B` |
| Adversary | Knows `N`, `p`, `q` and `r`, and starts from a uniform prior over who shows `B` recurrently. It computes the exact posterior over candidates `c` |

**Likelihood of epoch `e` under the hypothesis that `c` is the recurrent principal:**

| Case | Distribution of `m_e` |
|---|---|
| `c ∉ A_e` | `Binomial(|A_e|, r)` |
| `c ∈ A_e` | `Bernoulli(q) + Binomial(|A_e| − 1, r)` |

The posterior is the prior times the product of these likelihoods over epochs.

**Metrics:**

- the posterior on the true target;
- the effective anonymity set `2^H` of the posterior;
- the number of epochs until the posterior on `T` reaches 0.95 ("identified"), reported as a
  median over runs.

## 3. Hypotheses, recorded before any run

| ID | Hypothesis | Falsified if |
|---|---|---|
| IH1 | **Validation.** With `q = 1` and `r = 0` (perfect intersection), conditioned on `k` epochs in which `T` participated, the posterior is uniform over the surviving candidates. The expected number of other survivors is `(N − 1)·p^k` | The simulated mean is outside the 99% Monte Carlo interval of the closed form |
| IH2 | With `N = 100`, `p = 0.5`, `q = 1` and `r = 0`, the median number of `T`-participating epochs to identification is about `ln((N − 1)/ln 2) / ln(1/p)` ≈ 7.2: 7 or 8 epochs | The median is outside 6–9 |
| IH3 | **Uniform participation defeats intersection.** With `p = p_T = 1`, every principal is in every `A_e`, every likelihood is equal, and the posterior stays uniform (`1/N`) for any `q` and `r` | Any deviation from uniform beyond floating-point error |
| IH4 | **No behavioural signal, no linkage.** With `q = r`, the posterior stays uniform for any `p`, because `Bernoulli(r) + Binomial(n − 1, r) = Binomial(n, r)`. Participation patterns alone do not link fresh pseudonyms | Any deviation beyond floating-point error |
| IH5 | **Noise slows but does not stop.** With `q > r > 0` and `p < 1`, the attack still succeeds: for `N = 100`, `p = 0.5`, `q = 0.5` and `r = 0.05`, the median is finite and several times IH2's | No identification within 400 epochs in most runs, or a median below IH2's |
| IH6 | **The defence costs registration.** IH3's defence means every principal registers every epoch. Under architecture B that costs the issuer about 4.40 Mgas per principal per epoch (`arch-b-gas-study.md` §4.2), whether or not the principal acts | (Derived arithmetic, not an experiment) |

## 4. Results

Run at `741ee84` with `python3 -I scripts/research/intersection.py <outdir>` (Python 3.9.6, 64 s).
Raw output is in `results/2026-12-15-741ee84/intersection/`:

| File | Content |
|---|---|
| `summary.txt` | IH1–IH5 |
| `ih1.csv` | The validation table |
| `sweep.csv` | The parameter sweep |
| `unittest.txt` | 8 unit tests, all passing |

Seeds are fixed, so a rerun reproduces every number. "Identified" means the posterior on `T` reached
0.95. Runs that reach the 400-epoch cap count as infinite in medians.

### 4.1 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| IH1 | Mean surviving others after `k` epochs, for `k = 1…10`: 49.46, 24.80, 12.39, 6.23, 3.12, 1.54, 0.77, 0.41, 0.20, 0.10. Closed form: 49.50, 24.75, 12.38, 6.19, 3.09, 1.55, 0.77, 0.39, 0.19, 0.10. All 10 are inside the 99% interval (2,000 runs) | **Holds**: the simulator is validated |
| IH2 | With `p_T = 1`: median 8 epochs (formula 7.2). With `p_T = p = 0.5`, the plan's default: median 8 epochs elapsed, but only **4** in which `T` participated | **Holds with `p_T = 1`. Falsified as worded with `p_T = p`.** The formula ignored a second route: when `q = 1` and nobody shows `B`, everyone present that epoch is eliminated, so epochs without `T` also identify it. Elapsed time is the same |
| IH3 | Largest deviation from `1/N`: 0.0 (50 runs × 50 epochs) | **Holds, exactly** |
| IH4 | Largest deviation: 2.2 × 10⁻¹⁶ | **Holds, to floating-point accuracy** |
| IH5 | `N = 100`, `p = 0.5`, `q = 0.5`, `r = 0.05`: identified in 60 of 300 runs within 400 epochs, so the median is beyond 400 | **Falsified, in the protective direction.** Noise slows the attack far more than predicted. The posterior still drifts towards `T` (KL divergence > 0), but beyond 400 epochs in most runs |
| IH6 | Derived: `N × 4.40` Mgas per epoch. For `N = 100`, 440 Mgas per epoch, about 7.3 blocks at 60M gas | Arithmetic only |

### 4.2 Sweep: median epochs to identification (`p_T = p`)

| N | p | Perfect signal (`q = 1`, `r = 0`) | Noisy signal (`q = 0.5`, `r = 0.05`) |
|---|---|---|---|
| 10 | 0.25 | 5 | 46 |
| 10 | 0.5 | 4 | 44 |
| 10 | 0.75 | 5 | 76 |
| 10 | 0.9 | 9 | 182.5 (287 of 300 identified) |
| 10 | 0.99 | 64 | > 400 (2 of 300) |
| 100 | 0.25 | 10 | 362 (178 of 300) |
| 100 | 0.5 | 8 | > 400 (64 of 300) |
| 100 | 0.75 | 10 | > 400 (2 of 300) |
| 100 | 0.9 | 18 | > 400 (0 of 300) |
| 100 | 0.99 | 105 (296 of 300) | > 400 (0 of 300) |
| 1000 | 0.25 | 14 | > 400 (0 of 100) |
| 1000 | 0.5 | 11 | > 400 (0 of 100) |
| 1000 | 0.75 | 14 | > 400 (0 of 100) |
| 1000 | 0.9 | 24.5 | > 400 (0 of 100) |
| 1000 | 0.99 | 182 (96 of 100) | > 400 (0 of 100) |

`sweep.csv` also gives the medians counted in epochs in which `T` participated.

## 5. What this means

1. **A recognisable recurring behaviour identifies its principal quickly, and a larger population
   barely helps.** With a perfect signal and half the population participating, identification
   takes about 8 epochs at `N = 100` and 11 at `N = 1000`: it grows with `ln N`.
   - Fresh pseudonyms every epoch do not protect a principal whose behaviour gives it away.
   - The symbolic results (`PE_Safe_*`) hold per epoch, and this is not a contradiction: they
     assume no behaviour distinguishes the challenge pair.
2. **Full participation is the defence that works, and it must be full.**
   - With every principal registered every epoch, the adversary learns nothing (IH3, exact).
   - Partial participation only delays: at `p = 0.99`, identification still takes 64–182 epochs.
   - Under architecture B, full participation means cover registration for every principal every
     epoch, at about 4.40 Mgas each (IH6), whether or not it acts. It is Chaum's dummy traffic,
     applied to the roster.
3. **Behavioural noise helps a lot**, but the adversary chooses its features. The single binary
   behaviour here, with independent noise `r`, is optimistic for the defender. Real behaviour has
   many features, and combining them lowers the effective `r`. Treat the noisy column as an upper
   bound on protection, not an estimate.
4. **Participation without behaviour leaks nothing about pseudonyms** (IH4). This is a precise
   statement of why fresh pseudonyms work when behaviour is generic.

### Limits

- **The model:**
  - a single behaviour, independent across epochs and principals;
  - parameters known to the adversary;
  - one recurrent principal;
  - no timing within an epoch.
- **The method:** Monte Carlo with exact posteriors, no proof. The medians have sampling error
  (300 runs per cell, 100 at `N = 1000`).
- **Units:** epochs are abstract. Real time depends on the epoch length, which is a design choice
  not made here.

## 6. Effect on the brief

The brief's go/no-go is unchanged. There are two new conditions on architecture B's privacy claim:

- **CP1 across epochs holds only against an adversary who sees no recurring distinguishing
  behaviour, or when participation is full.** Full participation is cover registration, with its
  cost in IH6.
- **Agents with recognisable recurring behaviour should not expect unlinkability across epochs**
  from fresh pseudonyms alone.
