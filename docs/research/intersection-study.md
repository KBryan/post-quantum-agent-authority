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

Filled in after the runs.
