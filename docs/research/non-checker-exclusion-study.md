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

| Commit | Holds | Raw output |
|---|---|---|
| `63e9c5d` | Rust: `CheckWindow::non_checkers`, `Issuer::rerun`, `AdmitReject::Excluded`, `tests/exclusion.rs` | `results/2026-12-16-63e9c5d/non-checker-exclusion/`: fmt and clippy (`-D warnings`) clean, 54 tests passing (the earlier 49, plus 5 in `tests/exclusion.rs`), and the mutants |
| `3fe392a` | Python: `exclusion_likelihoods`, `ExclusionRun`, `xh6`–`xh9`, and 6 new unit tests (18 in all) | `results/2026-12-16-3fe392a/non-checker-exclusion/` (`xh.json`, `xh.txt`; about 11 s) |

Each directory has a `COMMANDS.md`. Every Python run uses `N = 40` principals, each real with
probability 0.5 in an epoch where it is present, and the adversary's posterior threshold is 0.95.

### 3.1 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| XH1 | Run 1: cover sender 3 absent and real sender 4 refusing; `non_checkers() = {3, 4}`, `Expired { unchecked: 2 }`. Run 2: both refused with `Excluded`, and now 2 does not check, so it expires again. Run 3 installs and an action verifies. 3 runs for 3 distinct non-checkers. The next epoch admits all 5 | **Holds** |
| XH2 | After an expiry and re-run, the last mix swaps principal 0's letter. The issuer signs the Sybil, the window discards at hop 2, and `non_checkers()` is empty | **Holds** |
| XH3 | Discarded (deadline passed, one absent): empty. One step before the deadline: empty; at the deadline: all three. No deadline, clock at `u64::MAX`: empty | **Holds** |
| XH4 | Counts drop by exactly `(1, 0)` when the excluded principal was real and `(0, 1)` when it was cover, both in the last mix's view and in the signed rosters | **Holds** |
| XH5 | Reused keys: the expired roster's entries minus the re-run's are exactly the excluded sender's key. Fresh keys: no overlap. Re-sending the identical onion: hop 0 rejects it as `Replay` | **Holds** |
| XH6 | Exclusion rate 0, 200 epochs, 50 runs: largest deviation from uniform **0.0** | **Holds** |
| XH7 | Perfect signal, P1: median epochs to identification 338, 136, 69.5 and 39.5 at `a` = 0.02, 0.05, 0.1 and 0.2, all 200 runs identified each time. Predicted 668, 267, 134 and 67: the observed times are **about half** the prediction. With a noisy signal (`q = 0.5`, `r = 0.05`) at `a = 0.1`: median 1,806 epochs, 193 of 200 identified within 4,000 | **Holds within the stated factor of 2, only just at `a = 0.02` (0.51).** The prediction counted only the elimination of excluded rivals. It left out a second channel: each epoch in which the target itself is excluded counts against every present rival, as XH9 measures. Both channels act at rate about `a` |
| XH8 | `a = 0.05`, perfect signal: median 138.5, 81.5, 54 and 39.5 epochs for `k` = 0, 1, 3 and 7, a speed-up of 1.7, 2.6 and 3.5 | **Holds as the falsifier is worded** (there is a speed-up). **The predicted size, `k + 1`, was wrong:** 2, 4 and 8 were predicted. The speed-up follows the long-run excluded fraction, `a(k + 1) / (1 + ak)`, which grows by less than `k + 1` because an excluded principal cannot be excluded again |
| XH9 | Target is the B-principal, forced out every epoch: median **10** forced epochs (min 7, max 12, 500 of 500), against a prediction of 9.6. Target is not the B-principal: ruled out in all 500 runs, every time at the first epoch with an observed B; median 2 forced epochs | **Holds** |
| XH10 | X1–X4 killed | **Holds** (§3.2) |

### 3.2 Mutants

| Mutant | Change | Killed by |
|---|---|---|
| X1 | `non_checkers()` names the unchecked even after a receipt | `only_an_expired_window_names_non_checkers` |
| X2 | `admit` does not refuse the excluded | `excluded_non_checkers_let_the_rerun_install`, and the XH4 and XH5 tests |
| X3 | `rerun` keeps the earlier run's admissions | Every test that re-runs |
| X4 | `next_epoch` keeps the exclusions | `excluded_non_checkers_let_the_rerun_install` |

## 4. What this means

1. **P1 restores liveness, at a bounded cost.** An epoch takes at most one run more than its
   distinct non-checkers. A coalition of `c` corrupt applicants can still force `c` extra runs in
   **every** epoch, because each is admitted again next epoch. P2 would make that costlier for
   them, at the privacy price in item 4.
2. **Exclusion gives back the participation signal that cover removed.** Under dummy cover with
   equal rates, nothing is learnt (XH6, as `cover-cost-study.md` CH1). With observed exclusions,
   a principal whose pseudonym shows a recurring behaviour is identified: at a 10% per-epoch
   exclusion rate, in about 70 epochs with a perfect signal and about 1,800 with a noisy one
   (`N = 40`). Without cover, `intersection-study.md` found about 8 epochs at `N = 100`. Exclusion
   is therefore a slow leak rather than a collapse, and its rate is set by how often honest
   principals miss a check window.
3. **Forced exclusion is a targeted test.** An adversary that can keep a target offline during
   check windows needs about 10 forced epochs to identify it at `N = 40`, and needs one epoch in
   which the behaviour is seen to clear it. **This is not new with exclusion:** under cover, an
   adversary that keeps the target from applying at all obtains the same observation, since the
   issuer's applicant set is the present set. Analysis, not tested: P1 gives the adversary a second
   moment per epoch at which to deny service, not a stronger observation. **P2 amplifies it:** one
   denial yields `k + 1` epochs of observed absence.
4. **P2 is not recommended.** It speeds identification by 1.7 to 3.5 times for `k` from 1 to 7
   (XH8), and it costs an honest principal `k` epochs of service for one missed check.
5. **The re-run reveals the excluded principals' real-or-cover status (E2)**, exactly when one
   principal is excluded, and as a count when several are. Under cover this is a sample of the
   principal's propensity, which `cover-cost-study.md` CH1 found cover does not hide in the first
   place, but it is a sample the adversary would not otherwise get. No mitigation was found within
   R-SEP: padding the re-run with issuer-generated dummies hides nothing, because the entries count
   still drops by one when the excluded principal was real, and padding with an issuer-held key
   would be an issuer Sybil.
6. **Re-runs must use fresh keys and nonces (E3).** The cascade forces fresh onion layers through
   its replay cache, but not a fresh message. A reused key turns the roster difference into an
   identity-to-key link.
7. **The recommendation, as a research finding and not a design decision:** P1 with fresh keys and
   nonces in every run. A deployment should treat an excluded principal as having no cover in that
   epoch, and should expect each exclusion to reveal its real-or-cover status. Neither P1 nor P2
   removes the denial-of-service lever of `c` corrupt applicants; P1 bounds it to `c` extra runs per
   epoch.

### Limits

- **Model, not measurement:** the Python posteriors are exact for the model, by Monte Carlo over
  histories. Equal cover rates, independent honest absences, and an adversary that sees every
  exclusion are assumptions. Unequal rates would combine with CH1's known-propensity leak, which is
  not modelled here.
- **E2 is not in the Python model:** the real-or-cover status revealed by a re-run is ignored by
  `ExclusionRun`, so the posteriors understate what the last mix can learn.
- **No TLA+ change** (§1.4), so the P1 bound is shown by one Rust scenario and a counting argument,
  not by exhaustive search.
- **Out of scope:** sender authentication of checks, and denial of service against the window
  itself.
