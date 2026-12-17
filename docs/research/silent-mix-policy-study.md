# What to do with a mix that is blamed for silence

This follows from `withheld-lists-study.md` §4 and S31. On a public board (PA-BOARD), a deadline
blames exactly the first silent hop. But there are two simple rules for acting on that blame, and
neither works:

- **T-stall**, keeping the mix: one corrupt mix that stays silent stalls registration indefinitely.
- **T-remove**, removing it: an adversary that can knock honest mixes offline removes them one at a
  time until its own mixes fill the cascade. This took a mean of 24.5 forced removals with 10
  corrupt mixes in a pool of 100.

That study listed four options for the owner and evaluated none of them. This study evaluates
them, adds one more, and compares them all under the same adversaries.

| Item | Value |
|---|---|
| Base | `main` at `a9f6170` |
| Branch | `research/silent-mix-policy` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned (§1.4) |

## 1. The question

### 1.1 Policies

A blame is the board's statement that hop `j` missed its deadline in one run (§1.3 of the
withheld lists study). Every policy below acts only on blames. Removal on **proof** (PA-REMOVE and
the refusal proof) is unchanged and is not part of the comparison.

| Policy | Rule on a blame |
|---|---|
| **T-stall** | Nothing. The run is retried with the same cascade |
| **T-remove** | Remove the mix permanently. The next mix in a random standby order replaces it. With no standby left, halt |
| **Cap(k)** | As T-remove, but at most `k` removals per epoch. Once the cap is reached, blames that epoch are ignored, as under T-stall |
| **Repeat(r)** | Count the mix's blames, never resetting. Remove it permanently on its `r`-th blame, as T-remove |
| **Vetted(V)** | As T-remove, but replacements come only from a vetted set of `V` mixes, assumed honest. The initial cascade is drawn from the whole pool. With no vetted mix left, halt |
| **Suspend** (new) | Every mix has a fixed place in a public random **priority order**. The cascade is the first 3 mixes in that order that are not suspended. A blamed mix is **suspended** for the rest of the epoch, and returns at the next epoch if it can post on the board |
| **Suspend-redrawn** | As Suspend, but the priority order is drawn afresh each epoch |

A person who decides (the fourth option in the withheld lists study) is not modelled. Its result
depends on how the person tells denial from malice, which this model cannot represent.

### 1.2 Why Suspend might help

Removal is permanent, but denial of service is not. Under T-remove, Cap and Repeat, an adversary
that denies one mix at a time can accumulate removals, so capture needs only **sequential**
denial. Under Suspend, an honest mix returns as soon as the adversary stops denying it, and it
takes back its place in the order. So the cascade is fully corrupt only while every honest mix
ahead of the third corrupt mix in the order is offline **at the same time**.

Let `H3` be the number of honest mixes ahead of the third corrupt mix in a random order. With `M`
mixes, `c` of them corrupt,

`P(H3 = h) = C(h + 2, 2) · C(M − h − 3, c − 3) / C(M, c)`

(negative hypergeometric). Its mean is `3(M + 1)/(c + 1) − 3`: 24.5 at `M = 100`, `c = 10`, the
same as the mean number of forced removals under T-remove. So the expected **number** of denials
is the same, but under Suspend the adversary has to keep all of them up at once.

Suspend has costs of its own:

- **A corrupt mix never loses its place to silence.** It can return each epoch and go silent
  again, costing one failed run each time.
- **The order is a target.** If the adversary can influence it, it can put its mixes first. The
  model assumes it cannot (a public random beacon).
- **Redrawing the order each epoch** gives the adversary a fresh chance every epoch. That should
  raise the chance of a leak at some point, without changing the mean leaked share.

### 1.3 Adversaries and measures

Pool `M = 100`, `c = 10` corrupt, cascade of 3, as in the withheld lists study. An **epoch** has
up to 50 runs and ends at the first run in which every hop posts in time (the roster is
installed). An epoch whose 50 runs all fail is **stalled**. A cascade of only corrupt mixes that
installs a roster **leaks** that epoch: it links every letter.

| Adversary | Behaviour |
|---|---|
| **A0: outages, no attacker** | Each honest active mix is offline in each run with probability `q`, independently. Corrupt mixes stay online and wait |
| **A1: capturer** | Denies service to honest mixes, aiming at a fully corrupt cascade. Under T-remove, Cap, Repeat and Vetted it denies one honest mix in the cascade in each run in which a blame can lead to a removal, and never otherwise. Under Suspend, it can keep at most `D` mixes offline at once. If `H3 ≤ D` it keeps the `H3` honest mixes ahead offline in every run, and otherwise does nothing |
| **A2: staller** | Corrupt mixes go silent in every run in which they are active. Under Suspend, a corrupt mix returns at every epoch and goes silent again |

Measures, over a horizon of 52 epochs unless stated: the share of epochs that leak, the share
that stall, and, where it applies, the epoch of capture.

### 1.4 Design

| Component | Design |
|---|---|
| Python: `scripts/research/silence.py` | The policies of §1.1 against the adversaries of §1.3. Each trial draws its own random order (the standby order, or the priority order) from a string-seeded `random.Random`, one stream per policy and adversary. 10,000 trials for the 52-epoch tables; 1,000 trials over up to 10,000 epochs for capture times. The analytic `H3` distribution is computed in the same module |
| Python: `scripts/research/test_silence.py` | Unit tests of each policy rule and of the `H3` distribution |
| Rust, TLA+ | Not changed. The question is a policy's effect over many epochs, not the soundness of a check. `Board::blame` already gives the blame that every policy consumes |

## 2. Hypotheses, recorded before the code and the runs

Predicted values come from the `H3` distribution at `M = 100`, `c = 10`, computed before any
simulation: `P(H3 = 0)` = 0.074%, `P(H3 ≤ 1)` = 0.28%, `P(H3 ≤ 3)` = 1.26%, `P(H3 ≤ 10)` =
12.0%, `P(H3 ≤ 25)` = 57.0%. With `R` the forced removals of T-remove (distributed as `H3`),
`E[max(1, ⌈R/k⌉)]` is 24.5 for `k = 1` and 8.5 for `k = 3`.

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| PH1 | **A cap only delays capture.** Under A1, over up to 10,000 epochs, Cap(1) and Cap(3) capture in every trial. The mean epoch of capture is within 10% of `E[max(1, ⌈R/k⌉)]` | `silence.py` | Any trial is not captured, or either mean is outside 10% |
| PH2 | **Repeated blames only multiply the cost.** Under A1, Repeat(3) captures in every trial within 52 epochs. The mean number of denied runs is within 10% of `3 × 24.5` = 73.6 | `silence.py` | Any trial is not captured, or the mean is outside 10% |
| PH3 | **Vetting turns capture into a halt.** Under A1, Vetted(20) leaks only in trials whose initial cascade is fully corrupt (at most 20 of 10,000, against an expected 7.4). Every other trial halts within its first epoch | `silence.py` | A trial with an honest mix in its initial cascade leaks, or a trial with one does not halt in epoch 1 |
| PH4 | **Suspend needs concurrent denial.** Under A1 with a concurrent budget `D` of 1, 3, 10 and 25, the share of Suspend trials that leak is within 3 binomial standard errors of `P(H3 ≤ D)`. Every trial that leaks does so in all 52 epochs | `silence.py` | Any share is outside 3 standard errors, or a leaking trial has an epoch that does not leak |
| PH5 | **Redrawing the order spreads the leak.** Under A1 with `D = 3`, Suspend-redrawn's mean share of leaked epochs is within 3 standard errors of Suspend's. But the share of trials with at least one leaked epoch in 52 is within 2 percentage points of `1 − (1 − P(H3 ≤ 3))^52` = 48.2%, against Suspend's 1.26% | `silence.py` | Either differs |
| PH6 | **Honest outages alone capture under T-remove.** Under A0 with `q = 0.02` and no attacker, T-remove captures in every trial within 10,000 epochs, with a mean epoch of capture between 300 and 1,000. Under Suspend over 52 epochs, the share of leaked epochs is at most 0.2%, against a 0.074% baseline from initial draws | `silence.py` | Any T-remove trial is not captured, the mean is outside the range, or Suspend leaks more than 0.2% |
| PH7 | **Liveness against the staller.** Under A2 over 52 epochs: T-stall stalls every epoch of the trials whose initial cascade holds a corrupt mix, a share within 1 percentage point of 27.3%. T-remove, Vetted(20) and Suspend stall no epoch, because 50 runs exceed the 10 corrupt mixes. Cap(1) stalls at least one epoch in some trials | `silence.py` | Any differs |

## 3. Results

To be filled in after the runs.

## 4. What this means

To be filled in after the runs.
