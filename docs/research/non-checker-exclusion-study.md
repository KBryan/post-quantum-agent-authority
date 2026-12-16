# Excluding non-checkers after an expired window

This follows from `window-deadline-study.md` §4, item 1: a fail-closed deadline "needs a policy
outside this model, such as excluding non-checkers from the next epoch's eligibility. That has
privacy effects of its own, which are not studied here."

| Item | Value |
|---|---|
| Base | `main` at `e4d0b7e` |
| Branch | `research/non-checker-exclusion` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/`, `scripts/research/` and `docs/research/`. No TLA+ change is planned (§1.4) |

## 1. The question

Under PA-DEADLINE (fail closed), any applicant that does not check by the deadline expires the
roster, and the epoch's registration is re-run. Without a further rule, the same applicant can
expire every re-run: a denial-of-service lever held by every applicant, honest or corrupt.

The obvious rule is to **exclude** the applicants left unchecked at an expiry. This study asks
what exclusion buys in liveness, and what it costs in privacy.

### 1.1 Policies compared

| Policy | Rule | Expected liveness |
|---|---|---|
| **P0** | Fail closed, no exclusion (the current PA-DEADLINE) | None guaranteed: one non-checker can expire every run |
| **P1** | Exclude the expired run's non-checkers from the **remaining runs of the same epoch**; they are eligible again next epoch | At most `u + 1` runs per epoch, where `u` is the number of distinct non-checkers in it |
| **P2** | As P1, but the exclusion lasts `k` further epochs | As P1, and a corrupt non-checker loses `k` epochs of registration |

Exclusion acts only on `Expired`. A `Discarded` window (a valid receipt) blames a mix, not an
applicant, and excludes nobody. A window that never opens (broken or missing evidence) has no
check phase and excludes nobody.

### 1.2 Privacy effects to test

Under dummy-letter cover every principal applies every epoch, so participation is not observed
(`cover-cost-study.md` CH1). Exclusion reintroduces it.

| Effect | Mechanism |
|---|---|
| **E1: lost cover** | An excluded principal is not in the installed roster's anonymity set, and whoever learns the exclusion learns that. For that epoch it is as if the principal had not applied: the intersection signal of `intersection-study.md` returns |
| **E2: real-or-cover status** | The last mix decodes final items in plaintext. If the other applicants keep their real-or-cover choice in the re-run (real senders still want a pseudonym, cover senders still send a dummy), then the expired run's counts `(entries, dummies)` minus the re-run's reveal whether each excluded principal was a real or a cover sender. With one non-checker the status is exact. The roster's counts are signed and published, so this goes beyond the last mix |
| **E3: key linkage** | If the other real senders reuse their pseudonym keys in the re-run, the expired roster's entries minus the re-run's are exactly the excluded real senders' keys. That links identity to key. The key is dead for this epoch, but a key derived deterministically per epoch would be reused |
| **E4: forced exclusion** | An adversary that can keep a target offline during a check window (network denial of service) forces its exclusion, and so forces E1 for the target. Without exclusion, the same adversary can already keep the target from applying at all; P1 is one forced absence per denial, the same rate. **P2 turns one forced absence into `k + 1`** |

The mixes' replay caches refuse a letter seen earlier in the same epoch, so a re-run already forces
fresh onion layers. It does not force a fresh **message**: a sender can wrap the same key or dummy
nonce again. Freshness of the message is a rule, not something the cascade enforces.

### 1.3 Design

| Component | Design |
|---|---|
| Rust: `CheckWindow` | Gains `non_checkers()`: the applicants still unchecked, once the window has expired with no receipt; otherwise empty |
| Rust: `Issuer` | Gains `rerun(excluded)`: the same epoch, nothing admitted, and the excluded principals refused (new `AdmitReject::Excluded`) until `next_epoch`. This is P1 |
| Rust: tests | A new `tests/exclusion.rs`, so the existing tests stand unchanged |
| Python: `scripts/research/intersection.py` | A cover run in which each principal is excluded at a given rate, for `k` epochs, with exclusions observed. The likelihood generalises `cover_likelihoods` to a known present set |
| P2 | In the Python model only. The prototype has no cross-epoch exclusion |

### 1.4 What is not modelled

- **TLA+:** the P1 bound is a counting argument over a finite set, and the Rust test exercises it.
  The privacy effects are probabilistic and outside what TLC checks here. No TLA+ change is planned.
- **Sender authentication of checks:** `confirm(p)` trusts that the caller is `p`, as before. A
  forged confirmation of an absent victim avoids its exclusion, which is not a privacy attack.
- **Who learns the exclusions:** the issuer and window learn them by construction. The model
  assumes the adversary does too, as `intersection-study.md` assumes it sees the applicant set.

## 2. Hypotheses, recorded before the code and the analysis

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| XH1 | P1 liveness: a set of `c` applicants that never check expires the first run, is excluded, and the re-run installs. An honest absentee is excluded in the same way. Runs per epoch never exceed the number of distinct non-checkers plus one | Rust `excluded_non_checkers_let_the_rerun_install` | The re-run does not install, or an excluded principal is admitted |
| XH2 | Exclusion keeps CP3: the re-run has a fresh window, and a swap in it is still discarded | Rust `rerun_swap_is_still_discarded` | The swap installs |
| XH3 | Exclusion is triggered only by `Expired`. A discarded window and a still-open window give no non-checkers | Rust `only_an_expired_window_names_non_checkers` | `non_checkers()` is not empty in either case |
| XH4 | E2: with one excluded principal and every other applicant keeping its choice, the difference in `(entries, dummies)` between the expired and the re-run rosters is `(1, 0)` if it was real and `(0, 1)` if it was cover | Rust `rerun_counts_reveal_the_excluded_status` | Either case differs |
| XH5 | E3: if other real senders reuse their keys, the expired roster's entries minus the re-run's equal the excluded real sender's key; with fresh keys, no expired entry appears in the re-run | Rust `reused_keys_link_the_excluded_sender` | Either differs |
| XH6 | Python, E1 sanity: with exclusion rate 0, the cover posterior stays exactly uniform (CH1 is recovered) | `intersection.py xh6` | Any deviation from uniform above floating-point error |
| XH7 | Python, E1 passive: with honest exclusion rate `a > 0` and perfect signal (`q = 1`, `r = 0`), `N = 40`, cover rate 0.5, the target becomes identifiable. Prediction: median epochs to posterior 0.95 roughly `ln(20N) / (a/2)`, about 130 at `a = 0.1`, and falling with `a` | `intersection.py xh7` | Never identifiable, or off the prediction by more than a factor of 2 |
| XH8 | Python, E4 and P2: with exclusion lasting `k` epochs, identification is faster than P1 at the same exclusion rate, by roughly a factor of `k + 1` in epochs | `intersection.py xh8` | No speed-up with `k` |
| XH9 | Python, E4 active: forcing the target's exclusion in `j` epochs (others honest, `a = 0`, perfect signal, cover 0.5). If the target is the B-principal, about `log2(20(N-1))`, roughly 10, forced exclusions reach posterior 0.95. If it is not, a single forced epoch with an observed B rules it out | `intersection.py xh9` | Off by more than a factor of 2, or the non-target is not ruled out |
| XH10 | Each new check is needed: mutants X1–X4 are killed | Mutants | A non-equivalent mutant survives |

Mutants planned: X1 `non_checkers()` returns the set even when discarded; X2 `rerun` does not
refuse the excluded; X3 `rerun` keeps the earlier run's admissions; X4 `next_epoch` keeps the
exclusions.

## 3. Results

To be filled after the experiments.

## 4. What this means

To be filled after the experiments.
