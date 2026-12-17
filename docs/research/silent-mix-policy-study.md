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

| Commit | Holds | Raw output |
|---|---|---|
| `9dbdbfa` | `scripts/research/silence.py` and `test_silence.py` (14 tests; 104 in the directory, all passing) | `results/2026-12-17-9dbdbfa/silent-mix-policy/` (`silence.json`, `silence.txt`, `COMMANDS.md`) |

### 3.1 Every policy against every adversary

`M = 100`, `c = 10`, 52 epochs, 10,000 trials per cell. A0 has `q = 0.02`; A1 under Suspend has a
concurrent budget `D = 3`. Each cell gives the share of epochs that **leak** / the share that
**stall**.

| Policy | A0: outages | A1: capturer | A2: staller |
|---|---|---|---|
| T-stall | 0.08% / 0 | 0.08% / 0 | 0 / **27.4%** |
| T-remove | 0.27% / 0 | **99.9%** / 0.07% | 0 / 0 |
| Cap(1) | 0.25% / 0 | **54.8%** / 0 | 0 / 0.11% |
| Repeat(3) | 0.06% / 0 | **98.1%** / 1.9% | 0 / 0 |
| Vetted(20) | 0.04% / 0 | 0.06% / **99.9%** (halted) | 0 / 0 |
| Suspend | 0.06% / 0 | 1.32% / 0 | 0 / 0 |
| Suspend-redrawn | 0.08% / 0 | 1.30% / 0 | 0 / 0 |

Under A1, 1.3% is the leak at `D = 3`; §3.2 gives Suspend at other budgets. Suspend's cost
against the staller is latency, not stalls: a mean of 0.33 failed runs per epoch.

### 3.2 Hypotheses

| ID | Measured | Predicted | Verdict |
|---|---|---|---|
| PH1 | Cap(1): 1,000 of 1,000 captured, mean epoch 24.39. Cap(3): 1,000 of 1,000, mean epoch 8.63 | 24.55 and 8.52 | **Holds** (within 0.7% and 1.4%) |
| PH2 | Repeat(3): 10,000 of 10,000 captured within 52 epochs (mean epoch 1.98); mean denied runs 73.98 | 73.6 | **Holds** (within 0.5%). As a side effect, the denials used up all 50 runs of epoch 1 in 71% of trials, which then stalled |
| PH3 | Vetted(20): 11 trials leaked, in every epoch from epoch 1; the other 9,989 halted in epoch 1, after a mean of 21.0 denied runs | At most 20 (7.4 expected) | **Holds**. Replacements are honest, so a leak needs a fully corrupt initial cascade |
| PH4 | Suspend, share of trials that leak: `D = 1` 0.32%, `D = 3` 0.97%, `D = 10` 11.98%, `D = 25` 56.95%. Every trial that leaked did so in all 52 epochs | 0.28%, 1.26%, 12.04%, 57.00% | **Holds**: 0.8, 2.6, 0.2 and 0.1 standard errors |
| PH5 | `D = 3`. Mean leaked-epoch share: redrawn 1.258%, fixed 0.97%. Trials with at least one leak: redrawn 47.85%, fixed 0.97% | Equal means; 48.15% | **Holds**, narrowly on the means: 2.9 combined standard errors. The comparison table's independent run gives 1.30% and 1.32% |
| PH6 | T-remove under A0: 1,000 of 1,000 captured, mean epoch 783 (median 701). Suspend under A0: 0.113% of epochs leaked | 300–1,000; at most 0.2% | **Holds** |
| PH7 | T-stall stalled 27.39% of epochs, all in the trials whose initial cascade held a corrupt mix. T-remove, Vetted(20) and Suspend stalled none. Cap(1) stalled at least one epoch in 510 trials | 27.35% | **Holds** |

No hypothesis was falsified.

## 4. What this means

1. **Every rule that removes a mix for silence is eventually captured.** T-remove, Cap and Repeat
   differ only in speed. A cap of `k` removals per epoch stretches capture from one epoch to about
   `24.5/k` epochs. Repeat(3) triples the denials but still captures in about 2 epochs. Neither
   changes the outcome: removal is permanent, so sequential denial accumulates.
2. **T-remove is captured even with no attacker.** Honest outages alone remove honest mixes, and
   corrupt mixes only have to wait. At `q = 0.02` per mix per run, the cascade became fully corrupt
   after a mean of 783 epochs, in every trial. The time scales as `1/q`. So T-remove is unsafe as a
   long-run rule, whatever one assumes about denial.
3. **Vetting replacements turns capture into a halt.** Vetted(20) leaked only from initial draws.
   But an adversary that forces 21 removals halts registration in epoch 1, which is as bad for
   liveness as T-stall's indefinite stall. It also assumes the vetted set is honest, which is the
   unsolved mix-admission problem (`mix-removal-study.md` §4).
4. **Suspension is the only rule tried that keeps both properties in this model.** Against the
   staller it never stalled an epoch (0.33 failed runs per epoch). Against the capturer, the leak
   equals `P(H3 ≤ D)`, where `D` is how many mixes the adversary can keep offline **at the same
   time**, for as long as it wants the leak:
   - 0.3% of deployments at `D = 1`;
   - 1.3% at `D = 3`;
   - 12% at `D = 10`;
   - 57% at `D = 25`.

   T-remove gives 100% at `D = 1`. Under A0, Suspend's leak stayed close to the initial-draw
   baseline of 0.074% (0.06% of epochs in the table, 0.11% in PH6), against 0.27% for T-remove
   over the same 52 epochs.
5. **The priority order should be fixed, not redrawn.** Redrawing it each epoch leaves the mean
   leak unchanged but gives the adversary a fresh draw every epoch: 48% of deployments leak at some
   point within 52 epochs at `D = 3`, against 1% with a fixed order. The price of a fixed order is
   that a deployment whose order happens to be bad stays bad, and the defender cannot tell, because
   it does not know which mixes are corrupt.
6. **What suspension does not solve.** A deployment with a small `H3` is exposed to a modest
   concurrent denial. A corrupt mix is never removed for silence, so it keeps costing one failed
   run per epoch. Removal on **proof** (PA-REMOVE and the refusal proof) still applies to it.

A suspension rule is proposed below as PA-SUSPEND, as a research proposal only. Adopting it, or
any rule for silence, is the owner's decision.

### Limits

- **One pool size.** `M = 100`, `c = 10`, a cascade of 3, 50 runs per epoch. Results scale through
  `H3`, whose distribution is exact, but the liveness results depend on runs per epoch exceeding
  the corrupt mixes that can go silent in turn.
- **The adversaries are separate.** A capturer that is also a staller is not modelled. Under
  Suspend, its corrupt mixes would gain nothing by going silent, since a fully corrupt cascade is
  what it wants; but combinations were not tested.
- **The cost of denial is a budget, not a price.** `D` counts concurrent denials, without their
  duration or detectability. A long concurrent denial of many mixes may be visible in other ways,
  which the model ignores.
- **The order must not be influenced by the adversary.** The model draws it uniformly. Grinding a
  beacon, or adding mixes until one lands early, is not modelled. Admission of mixes remains open.
- **Outages are independent and last one run.** Correlated or long outages (as in
  `correlated-outages-study.md`) would raise Suspend's leak under A0, because several honest mixes
  ahead could be offline together.
- **A person who decides** is not modelled.
- **No Rust or TLA+.** Suspend is a policy over `Board::blame`, not a new check. It is not
  implemented in the prototype.
