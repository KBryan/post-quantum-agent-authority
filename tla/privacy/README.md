# tla/privacy: research models (Chaumian privacy track)

These models belong to the research track in [`docs/research/`](../../docs/research/README.md).
They are separate from the mandate's models in `tla/`, and from `tla/results/`. They change no
existing module or configuration.

**Every result here is bounded [MC] with idealised (symbolic) cryptography. None is an anonymity
proof, a computational result, or a statement about larger systems.**

## Running

```sh
cd tla/privacy
./gen.sh                                           # regenerates every .cfg
JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh PrivateAuthority PA_Safe
JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh PrivacyCascade PCU_Safe_LastCorrupt
```

`run.sh` uses the same TLC options as `tla/run.sh`: 2 workers, `-Xmx3g`, deadlock checking off. It
reads `../tla2tools.jar` (the 5073dc5 source build, sha256 `2889a657…c77c`) and writes
`results/<Config>.out` in this directory (ignored by git). The recorded outputs are in `results/2026-12-15-5f7e3c0/chaum-privacy/tlc/`.

## `PrivateAuthority.tla`: authority safety (one execution)

The adversary controls every mix and relayer. It is modelled as able to deliver **any** message to
the verifier: replays, alterations and forgeries. That is all a mix can do to authority. A message
counts as signed only if the key's owner signed it, once per `(key, nonce)`. AP2 is assumed, and
cryptography is idealised.

| Invariant | Candidate property | Meaning |
|---|---|---|
| `Sound` | CP3 | Every accepted message was signed by its key, whose owner is eligible and whose key is in that epoch's roster |
| `MixCannotAlter` | CP3 | Every accepted message is exactly one that was signed |
| `EligibleOnly` | — | The verifier never accepts an ineligible principal: eligible and ineligible stay distinguishable to it |
| `RevokedExcluded` | CP4 | Nothing is accepted for a revoked principal in an epoch after its revocation epoch |
| `NoReplay` | CP5 | Each `(key, nonce)` is accepted at most once |

Bounds: 3 principals (2 eligible, 1 adversarial), 3 keys, 2 epochs, 1 nonce, 2 bodies.

## `PrivacyCascade.tla`: privacy by bounded self-composition

**The question.** Privacy is a relation between two executions, not an invariant of one. The model
runs two copies of a 2- or 3-mix roster registration in one state:

- in copy A, principal `s1` registers pseudonym 1 and `s2` registers pseudonym 2;
- in copy B the assignment is swapped.

Every action is applied to both copies with the same parameters (a fixed coupling). The invariant
`ObsEqual` says the adversary's observation sequence is equal in both copies.

**What is observed:**

| Event | Observation |
|---|---|
| Submission | Sender, and the item masked by the keys the adversary holds |
| Honest lexicographic mix | The bag of masked outputs |
| Honest FIFO mix, or corrupted mix | The sequence of masked outputs in arrival order |
| Adversary actions | Injections, replays and blocks |
| On-chain action by a pseudonym | The pseudonym, plus the payer under `BugFeeLink` |
| Revocation | The principal, plus its pseudonym under `BugTargetedRevoke` |

The **mask** works as follows:

- an honest mix's layer is an opaque value of known size;
- a corrupted mix's layer is transparent;
- the adversary always recognises its own items.

**What a pass establishes.** Within the bounds, for every execution of copy A the coupled execution
of copy B has identical observations, and vice versa. In the symbolic model, the adversary therefore
cannot tell which principal registered which pseudonym. This is **possibilistic**: it says
"identical views", and nothing about probabilities or advantage.

**What a violation establishes.** Under one fixed coupling, an unequal observation is only a
*candidate* distinguisher: some other copy-B execution might match. Each control's trace was read,
and the argument that it is a real distinguisher is given below.

**Why TLC suffices here, and where it stops.**

- Self-composition with a fixed coupling turns a two-execution (∀∃) hyperproperty into an invariant
  of one product system, which TLC can check.
- It cannot express probabilistic indistinguishability (anonymity-set entropy, statistical
  disclosure over many rounds). It cannot reason about computational adversaries either.
- Those need a game-based proof, a probabilistic model checker or a protocol verifier with
  equivalence checking. None was used here.

### PA-BATCH is an assumption of the safe runs

The safe configurations let a mix fire only when its batch holds zero, or at least two, distinct
honest items. **A real mix cannot check this**, because it cannot tell honest items from the
adversary's. The restriction states the assumption; it does not implement anything.

`PCU_Bug_NMinusOne` drops it. Its shortest counterexample (`Submit(s1)`, `Replay(s1)`, `Fire(1)`)
shows a second finding: **a replayed copy of the target's own item fills the batch threshold**,
even though the mix drops the duplicate. A threshold must count distinct accepted items, not
received items.

## Results (2026-12-15, TLC 2026.12.06.191047 rev 5073dc5, OpenJDK 17.0.21.1, 15 cores / 24 GiB, macOS 26.6.2)

Budgets: 10 minutes for expected violations, 30 minutes for configurations with no earlier record
(mandate §2.5). Every run finished well inside its budget.

| Configuration | Expected | Observed | Distinct states | Depth |
|---|---|---|---|---|
| `PA_Safe` | Holds (TypeOK, Sound, MixCannotAlter, EligibleOnly, RevokedExcluded, NoReplay) | Holds | 5,390,171 | 17 |
| `PA_Can_Accept` | `CanAccept` violated (acceptance reachable) | Violated | 655 | 5 |
| `PA_Can_RevokedWithinEpoch` | `CanRevokedWithinEpoch` violated: the documented one-epoch latency of CP4 is reachable | Violated | 3,870 | 6 |
| `PA_Bug_NoRosterCheck` | `EligibleOnly` violated | Violated | 477 | 4 |
| `PA_Bug_MixAlters` | `MixCannotAlter` violated | Violated | 200 | 4 |
| `PA_Bug_RevokeByPrincipal` | `RevokedExcluded` violated | Violated | 20,237 | 7 |
| `PA_Bug_SelfRotate` | `RevokedExcluded` violated | Violated | 67,762 | 8 |
| `PA_Bug_NoConsumed` | `NoReplay` violated | Violated | 4,774 | 6 |
| `PCU_Safe_NoneCorrupt` | `ObsEqual` holds | Holds | 1,122,286 | 11 |
| `PCU_Safe_FirstCorrupt` | Holds (mix 1 corrupt) | Holds | 1,122,286 | 11 |
| `PCU_Safe_LastCorrupt` | Holds (mix 2 corrupt) | Holds | 1,122,286 | 11 |
| `PCU_Safe3_MiddleHonest` | Holds (3 mixes, 1 and 3 corrupt) | Holds | 2,773,596 | 12 |
| `PCU_Can_Deliver` | `CanDeliver` violated (both pseudonyms reach the roster) | Violated | 717 | 6 |
| `PCU_Bug_AllCorrupt` | `ObsEqual` violated | Violated | 2 | 2 |
| `PCU_Bug_FIFO` | `ObsEqual` violated | Violated | 718 | 5 |
| `PCU_Bug_NMinusOne` | `ObsEqual` violated | Violated | 126 | 4 |
| `PCU_Bug_NoReplayCache` | `ObsEqual` violated | Violated | 397 | 5 |
| `PCU_Bug_TargetedRevoke` | `ObsEqual` violated | Violated | 7 | 3 |
| `PCU_Bug_FeeLink` | `ObsEqual` violated | Violated | 13 | 3 |

For a violation, the state count is the count when TLC stopped at the first violation.

The three two-mix safe configurations explore the same state graph, so their counts are equal.
Corruption changes only what is observed, not which states exist.

### Why each control's counterexample is a real distinguisher [PAPER]

| Control | Trace | Why no other copy-B execution can match |
|---|---|---|
| `AllCorrupt` | `Submit(s1)` | The submission is observed as `plain 1` in A and `plain 2` in B. The observation is a function of the item alone, and no B execution has `s1` submit pseudonym 1 |
| `FIFO` | `Submit(s1)`, `Submit(s2)`, `Fire(1)`, `Fire(2)` | Output order equals submission order, so A shows `1, 2` and B shows `2, 1`. A B execution with the submissions reversed has a different submit sequence, which is also observed |
| `NMinusOne` | `Submit(s1)`, `Replay(s1)`, `Fire(1)` | The only honest item in the batch emerges at the corrupted mix as `plain 1` in A and `plain 2` in B. Every B execution with this observation prefix has `s1` as the only submitter |
| `NoReplayCache` | `Submit(s1)`, `Replay(s1)`, `Submit(s2)`, `Fire(1)` | The corrupted second mix sees pseudonym 1 twice in A and pseudonym 2 twice in B. The replay is observed as a replay of `s1` |
| `TargetedRevoke` | `TargetedRevoke(s1)` | The public invalidation names `s1`'s pseudonym. That is §6.2 of the threat model |
| `FeeLink` | `Act(1)` | The public payer of pseudonym 1's action is its owner |

## `PrivacyFee.tla`: the fee path (`docs/research/fee-path-study.md`)

Same two-copy self-composition, but registration is abstracted as an ideal roster (what
`PCU_Safe_*` checks). It models billing, issuer relaying, per-pseudonym quotas and on-chain actions.

Results at `f1ca66c` (raw output in `results/2026-12-15-f1ca66c/fee-path/tlc/`):

| Configuration | Expected | Observed | Distinct states |
|---|---|---|---|
| `PF_Safe` | Holds | Holds | 43 |
| `PF_Can_ActBoth` and `PF_Can_Refuse` | Canaries violated | Violated | 15 and 13 |
| `PF_Bug_Tiered`, `PF_Bug_PerActionBilling`, `PF_Bug_DirectRelay`, `PF_Bug_OwnerPays` | `ObsEqual` violated | Violated | 13, 9, 9 and 9 |

The bound (2 principals, 2 requests per pseudonym) is tiny. See the study, §4, for what the checks
do and do not show.

## `PrivacyEpochs.tla`: three principals, two epochs (`docs/research/privacy-epochs-study.md`)

This module extends the cascade self-composition. It adds:

- a challenge pair plus a bystander;
- two epochs with fresh pseudonyms;
- key rotation and cache reset at the boundary;
- cross-epoch replays;
- bystander revocation.

`SwapIn` selects within-epoch (`{1, 2}`) or cross-epoch (`{2}`) unlinkability.

**Finding.** It holds only if each mix processes an epoch's registrations as one batch
(`SingleBatch`). Splitting the batch, or resetting caches without a key change, each give real
distinguishers.

The full table is in the study, §3. Raw output is in
`results/2026-12-15-b1fa6b3/privacy-epochs/tlc/`.

## `PrivacyRoster.tla`: roster formation with cover (`docs/research/cover-check-study.md`)

This module models one epoch of registration through the cascade, the path that
`PrivateAuthority.tla`'s `Admit(p, k)` abstracts away:

| Element | Behaviour |
|---|---|
| Applicants | Every principal applies, with a real letter or a dummy |
| Corrupt mix | May replace any final item with an adversary key |
| Issuer | Checks `entries + dummies = accepted`, then signs |
| Senders | Check their own final item during a window, and publish a receipt on a mismatch |
| Verifier | Installs the roster only when the window closes clean |

Receipts are idealised as sound, as the Rust drop-proof tests exercise.

Results at `bad57f2` (raw output in `results/2026-12-15-bad57f2/cover-check/tlc/`):

| Configuration | Expected | Observed | Distinct states | Trace length |
|---|---|---|---|---|
| `PR_Safe` | Holds | Holds | 1,190 (depth 14) | — |
| `PR_Safe_HonestNoChecks` | Holds | Holds | 78 | — |
| `PR_Can_CoverInstall` | Canary violated | Violated | 1,078 | 12 |
| `PR_Can_Discard` | Canary violated | Violated | 1,034 | 12 |
| `PR_Bug_NoCoverCheck` | `RosterSound` violated | Violated | 502 | 9 |
| `PR_Bug_NoRealCheck` | `RosterSound` violated | Violated | 315 | 9 |
| `PR_Bug_InstallEarly` | `SybilNeverActs` violated | Violated | 294 | 9 |
| `PR_Bug_ShortWindow` | `RosterSound` violated | Violated | 320 | 9 |

The bound is 3 principals and 2 adversary keys. In each run every principal chooses real or cover
nondeterministically.

### Deadline (`docs/research/window-deadline-study.md`)

New constants: `Absent`, `Deadline`, `FailOpen`, `MaxUnchecked` and `BugOpenIgnoresReceipt`. At
their defaults the module behaves as before, and the eight configurations above were re-run.

Results at `175ba24` (raw output in `results/2026-12-16-175ba24/window-deadline/tlc/`). In every new
configuration `p3` is absent.

| Configuration | Expected | Observed | Distinct states | Trace length |
|---|---|---|---|---|
| `PR_Safe_DeadlineClosed` | Holds, including `SybilsOnlyUnchecked` | Holds | 755 (depth 12) | — |
| `PR_Can_Expire` | Canary violated | Violated | — | 10 |
| `PR_Open_RosterSound` | `RosterSound` violated (fail open's residual risk) | Violated | — | 11 |
| `PR_Safe_DeadlineOpen` | `SybilsOnlyUnchecked` holds | Holds | 830 (depth 14) | — |
| `PR_Bug_OpenIgnoresReceipt` | `SybilsOnlyUnchecked` violated | Violated | — | 11 |
| `PR_Stall_NoDeadline` | `Stalled` holds: the window never closes | Holds | 651 | — |

Distinct-state counts are given only for complete runs. A violation run stops at a point that
varies between runs with 2 workers.

## Not modelled

- Timing beyond the order of events. Long-term intersection across epochs: see
  `docs/research/intersection-study.md`, which uses Monte Carlo, not TLC. Dummy traffic's privacy
  effect, as opposed to its integrity in `PrivacyRoster.tla`.
- More than two honest principals, more than one pseudonym each, or more than one epoch in the
  cascade model.
- Return addresses. Their single-use rule is covered by the Rust tests only.
- The correspondence between these models and `rust/chaum-privacy-research`. It is by inspection
  only; there is no refinement check.
