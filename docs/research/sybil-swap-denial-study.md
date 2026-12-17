# A corrupt last mix that swaps letters and denies service

This follows from `exclusion-alternatives-study.md` §4 and its Limits. That study found that H-b
(fail open up to `b` unchecked applicants, exclude above it) stops the exclusion leak. Its cost is
about `N·a(D)` unchecked letters per installed roster, and each one is a slot where a swap would go
unnoticed. The Sybil side was "argued, not simulated", and §1.1 of that study claimed that "to make
one swap go unnoticed with probability one half, half of the senders of that kind must be held
offline". This study measures it.

| Item | Value |
|---|---|
| Base | `main` at `ee8f4a4` |
| Branch | `research/sybil-swap-denial` |
| Status | Research only. Changes are confined to `scripts/research/` and `docs/research/`. No Rust or TLA+ change is planned: the prototype already tests that a receipt discards the roster under fail open (`window::late_checks_refused_and_early_receipt_still_discards`), and that an absent sender's swapped dummy installs (`window::fail_open_admits_a_sybil_through_an_absent_dummy`) |

## 1. The question

### 1.1 The attack

The adversary controls the **last mix** and can **deny service** to `m` principals of its choice
in each check window, keeping them offline. Each epoch:

1. Every principal applies, as a real sender with probability 0.5 and otherwise as cover.
2. The last mix sees the final items in plaintext. It knows which are dummies and which are keys,
   but not whose they are. It replaces one item with its own key.
3. The adversary denies `m` principals, chosen uniformly at random each epoch. It cannot aim at
   the swapped item's sender, because it does not know who that is.
4. Honest principals miss the window according to `n1000.Outages`.
5. If the swapped item's sender checks, its receipt discards the roster and proves which hop
   swapped (CP6). Otherwise, the roster installs with the Sybil if at most `b` applicants are
   unchecked. If more are unchecked, the run expires and nothing installs.

The adversary sees nothing before committing the swap: the mix's output is published before the
window opens. It only attacks in the first run of an epoch.

### 1.2 Outcomes and what follows from them

| Outcome | Probability per attempt |
|---|---|
| **Success:** the Sybil installs | `p_s` |
| **Detected:** a receipt names the hop | `p_d` |
| **Expired:** too many unchecked, no receipt | `1 − p_s − p_d` |

What a detection costs the mix is not specified anywhere in the design: CP6 makes the receipt a
transferable proof, but no policy acts on it. So both readings are reported:

- **K1, detection ends the attack** (the mix is removed): expected Sybils before detection is
  `p_s / p_d`.
- **K2, detection costs nothing** (the epoch re-runs): expected discarded rosters per Sybil is
  `p_d / p_s`. This is a liveness cost borne by everyone.

### 1.3 Predictions

A swap succeeds only if the swapped item's sender is absent, and the roster installs only if at
most `b` are absent. With `C` cover senders and `A_c` of them absent (honest or denied), a swapped
dummy succeeds with probability `A_c / C`, and `A_c ≤ b` whenever the roster installs. So:

- **Fail open (FO, no bound):** `p_s ≈ (m + N·a)/N`, ignoring overlap. Denial raises `p_s` as far
  as the adversary can afford. Holding half of the senders offline gives about one half.
- **H-b:** `p_s` cannot exceed about `b/N`, because more absences prevent installation. **The bound
  caps the Sybil attack as well as the leak.** The §1.1 argument of
  `exclusion-alternatives-study.md` assumed no bound, and so overstated what denial buys under H-b.
- **P1 (H-0):** `p_s = 0`: every absence expires the roster.

### 1.4 Model

Python, `scripts/research/swap.py`:

- `N = 1,000`, using `n1000.Outages` in two cases: Lomax offline periods with `D = 100`
  (`N·a(D)` = 7.05) and exponential with `D = 4` (`N·a(D)` = 1.83).
- Policies P1, H-5, H-10, H-20 and FO.
- Denial budgets `m` of 0, 2, 5, 10, 15 and 20, kept to `m ≤ b` under H-b, plus 100, 250 and 500
  under FO.
- The swap targets a dummy, which is chosen uniformly among the cover senders. A second set swaps
  a real key, at `m = 0` and at `m = b`, to check symmetry.
- 200,000 epochs per case, with all configurations paired on the same outages and cover draws.

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| SH1 | **No denial.** Under FO with `m = 0`, `p_s` is within 15% of `a(D)`: 0.00705 Lomax, 0.00183 exponential | `swap.py` | Outside |
| SH2 | **Denial under FO.** `p_s` is within 15% of `(m + N·a − m·a)/N` at every `m`, and between 0.45 and 0.6 at `m = 500` | `swap.py` | Any is outside |
| SH3 | **The bound caps the attack.** Under every H-b and every `m ≤ b`, `p_s ≤ 1.2·b/N`: 0.006, 0.012 and 0.024 for `b` = 5, 10 and 20 | `swap.py` | Any exceeds it |
| SH4 | **Deterrence.** Under H-20, at the adversary's best `m`, K1 gives fewer than 0.03 expected Sybils before detection, and K2 more than 30 discarded rosters per Sybil, in both cases | `swap.py` | Either fails |
| SH5 | **P1.** `p_s` is exactly 0 at every `m` | `swap.py` | Any success |
| SH6 | **Symmetry.** Swapping a real key succeeds with `p_s` within 15% of swapping a dummy, in each configuration where both run. Each such success silently removes an absent honest sender's pseudonym | `swap.py` | Outside |

## 3. Results

To be filled after the runs.

## 4. What this means

To be filled after the runs.
