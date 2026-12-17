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

| Commit | Holds | Raw output |
|---|---|---|
| `7c22ccf` | `scripts/research/swap.py` and `test_swap.py` (7 tests; 80 in the directory, all passing) | `results/2026-12-16-7c22ccf/sybil-swap-denial/` (`sh.json`, `sh.txt`, `diagnostic-symmetry.*`, `COMMANDS.md`; about 1.4 minutes) |

`N = 1,000`, 200,000 paired epochs per case, one dummy swap per epoch. Measured honest absences
per window: 7.10 (Lomax) and 1.83 (exponential).

### 3.1 Success probability `p_s` by denial budget `m`

| Case | Policy | `m` = 0 | 2 | 5 | 10 | 15 | 20 | 100 | 250 | 500 |
|---|---|---|---|---|---|---|---|---|---|---|
| Lomax | P1 | 0 | | 0 | | | | | | |
| | H-5 | 0.00122 | 0.00039 | 0 | | | | | | |
| | H-10 | 0.00615 | 0.00547 | 0.00278 | 0.00001 | | | | | |
| | H-20 | 0.00717 | 0.00853 | 0.01187 | **0.01443** | 0.00568 | 0.00002 | | | |
| | FO | 0.00721 | 0.00941 | 0.01225 | 0.01703 | 0.02227 | 0.02704 | 0.108 | 0.256 | **0.503** |
| Exponential | P1 | 0 | | 0 | | | | | | |
| | H-5 | 0.00167 | **0.00294** | 0.00084 | | | | | | |
| | H-10 | 0.00193 | 0.00377 | **0.00675** | 0.00158 | | | | | |
| | H-20 | 0.00179 | 0.00378 | 0.00688 | 0.01188 | **0.01664** | 0.00338 | | | |
| | FO | 0.00181 | 0.00394 | 0.00638 | 0.01218 | 0.01747 | 0.02188 | 0.103 | 0.251 | **0.500** |

Bold marks the adversary's best budget under each bound, and `m = 500` under FO. Under H-b, raising
`m` helps until honest absences plus `m` approach `b`, and then the run expires instead.

### 3.2 Deterrence at the adversary's best budget

| Case | Policy (best `m`) | `p_s` | K1: Sybils before detection | K2: discarded rosters per Sybil |
|---|---|---|---|---|
| Lomax | H-10 (0) | 0.00615 | 0.0062 | 161 |
| | H-20 (10) | 0.01443 | 0.0147 | 68 |
| | FO (500) | 0.503 | 1.01 | 1.0 |
| Exponential | H-10 (5) | 0.00675 | 0.0068 | 147 |
| | H-20 (15) | 0.01664 | 0.0169 | 59 |
| | FO (500) | 0.500 | 1.00 | 1.0 |

### 3.3 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| SH1 | FO, `m = 0`: 0.00721 against 0.00705 (+2.3%), 0.00181 against 0.00183 (−1.1%) | **Holds** |
| SH2 | FO: every budget within 6.5% of `(m + N·a − m·a)/N` (largest: exponential `m = 5`, 0.00638 against 0.00682). `m = 500`: 0.503 and 0.500 | **Holds** |
| SH3 | Largest H-b values: H-5 0.00294 (limit 0.006), H-10 0.00675 (0.012), H-20 0.01664 (0.024) | **Holds** |
| SH4 | H-20 at the best budget: K1 0.0147 and 0.0169 (under 0.03); K2 68 and 59 (over 30) | **Holds** |
| SH5 | P1: no success in 1.6 million attempts | **Holds** |
| SH6 | 11 of 14 pairs within 15%. Outside: Lomax H-5 `m = 0`, real 194 against dummy 244 successes (ratio 0.795); Lomax H-10 `m = 10`, 6 against 1; Lomax H-20 `m = 20`, 2 against 3 | **Falsified as stated** |

**SH6 diagnostic, run afterwards (`diagnostic-symmetry.txt`).** The criterion did not allow for
sampling error. Of 14 pairs with any success, one differs by more than two standard errors
(z = −2.39); the two other misses rest on 7 and 5 successes. That is in line with chance. The four
Lomax pairs at `m = 0` share the same epochs, so their mostly negative signs are not independent
evidence. Nothing in the mechanism separates the two kinds: absence is independent of kind. This
supports symmetry, but the hypothesis as recorded failed.

## 4. What this means

1. **The bound caps the Sybil attack as well as the leak.** Under H-b, denial helps the adversary
   only until honest absences plus denials approach `b`; beyond that the run expires and nothing
   installs. At `b = 20` the best it achieves is 0.72–0.83 of `b/N`, or 1.4–1.7% per attempt;
   at smaller `b` the fraction is lower (0.24–0.68).
   `exclusion-alternatives-study.md` §1.1 and its Limits assumed no bound when they said half of
   the senders must be held offline. That figure is right for fail open (0.50 at `m = 500`) and
   does not apply under H-b.
2. **Under H-b, every attempt is far more likely to be caught than to succeed.** At `b = 20` and the
   best budget, a mix is caught about 60–70 times for every Sybil installed. If a caught mix is
   removed (K1), the expected number of Sybils it ever installs is under 0.02.
3. **That deterrent needs a policy the design does not have.** CP6 makes a receipt a transferable
   proof, but nothing acts on it. If detection costs the mix nothing (K2), it can keep trying: one
   Sybil for every 60–70 discarded rosters at `b = 20`, or every 150–160 at `b = 10`. Each discard
   forces a re-run for everyone. So **H-b's soundness argument depends on removing a proven mix**.
4. **A smaller `b` buys soundness and costs privacy.** At `b = 10` the best `p_s` halves (0.0062
   and 0.0068), but `exclusion-alternatives-study.md` found that Lomax H-10 still identified 84 of
   100 targets passively. At `b = 20` there were none.
5. **Each successful real-key swap is also a silent loss for an honest principal**: an absent real
   sender loses its pseudonym for the epoch. The rate is about the same as for dummies: SH6
   failed as stated, and the diagnostic puts the gaps down to chance.
6. **Denial also has a privacy cost for the adversary to weigh.** A budget that pushes past `b`
   triggers expiry and exclusion, and so the S28 leak, but gives no Sybil.

### Limits

- **One swap per attempt, in the first run only.** More swaps per attempt lower `p_s` roughly
  geometrically. Re-runs after an expiry were not attacked.
- **Denial is blind.** It is drawn uniformly. An adversary that knew which principals send cover
  more often (S26) could deny those and raise its dummy-swap odds. Under H-b with rare fallbacks,
  S26's observations are rare too.
- **Independent outages, one `N`, two outage cases.** The deterrence figures assume a rule that
  removes a proven mix, which does not exist yet.
