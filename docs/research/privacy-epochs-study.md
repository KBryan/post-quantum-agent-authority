# Larger-bounds privacy model study: three principals, two epochs

This is follow-up (c) from the Chaumian privacy brief:

- `privacy-architecture-assessment.md` §5 item 2(c): "Add a third principal and a second epoch to
  `PrivacyCascade.tla`, to check epoch-revocation observations";
- `chaum-pqaa-research-brief.md` §8 item 5.

| Item | Value |
|---|---|
| Base | `main` at `5d8cf4c` |
| Branch | `research/privacy-epochs` |
| Status | Research only |

`PrivacyCascade.tla` and its recorded results stay unchanged. The new module is
`tla/privacy/PrivacyEpochs.tla`.

## 1. Scope: what TLC can and cannot answer here

**Can answer.** Possibilistic, symbolic questions in the same self-composition style as
`PrivacyCascade.tla`, but with:

- three principals, `s1` and `s2` (the challenge pair) and a bystander `s3`;
- two epochs, with fresh pseudonyms in each;
- a mix key rotation and replay-cache reset at each epoch boundary;
- public revocation of the bystander between epochs.

Two relational questions:

1. **Within-epoch unlinkability across two epochs.** Swap `s1`'s and `s2`'s pseudonyms in both
   epochs. Is the view equal?
2. **Cross-epoch unlinkability.** Swap them in epoch 2 only. Does seeing all of epoch 1 help link
   `s1`'s epoch-2 pseudonym?

**Cannot answer** (stated, not attempted):

- **Long-term intersection** across many epochs, and **behavioural linkage**: a pseudonym acting the
  same way in every epoch. Both are statistical. A behavioural fingerprint also cannot be checked
  under a fixed coupling: the adversary does not know which fingerprint belongs to which principal,
  so equality would have to be checked up to renaming. These need probabilistic analysis, as the
  brief says.
- **Revoking a challenge principal.** The CP1 experiment requires both challenge principals to be
  eligible and admitted (`privacy-threat-model.md` §4 CP1). Revoking one changes the game, not the
  answer. Only the bystander is revoked.

## 2. Hypotheses, recorded before any run

| ID | Hypothesis | Configuration | Falsified if |
|---|---|---|---|
| EH1 | With one honest mix, swapping the challenge pair in both epochs leaves the view equal, with no mix corrupt, mix 1 corrupt or mix 2 corrupt | `PE_Safe_Both_*` hold | Any violation |
| EH2 | Swapping in epoch 2 only leaves the view equal: the whole of epoch 1 does not help link epoch 2 | `PE_Safe_Second` holds | Violation |
| EH3 | An adversarial bystander (the adversary knows `s3`'s items) does not break EH1, because every batch still holds two honest items | `PE_Safe_AdvBystander` holds | Violation |
| EH4 | Publicly revoking the bystander between epochs changes nothing: it is the same in both copies, and epoch 2 still has two honest principals | The revocation action is enabled in every safe configuration | Violation in a safe configuration |
| EH5 | **Cross-epoch replay.** If a mix empties its replay cache at the epoch boundary without rotating its key, the adversary can replay `s1`'s epoch-1 item in epoch 2. A replay of an old item reveals the old pseudonym again, and linking it to the replayed sender breaks epoch-1 unlinkability. That is so even though each epoch has a working replay cache | `PE_Bug_ResetWithoutRotate` violates | No violation |
| EH6 | Controls: all mixes corrupt, and an adversarial bystander plus blocking `s2`, which leaves one honest item (n − 1 with three principals), both violate | `PE_Bug_AllCorrupt`, `PE_Bug_NMinusOne3` violate | No violation |
| EH7 | The bounds stay tractable: every configuration finishes within the mandate's 30-minute budget for runs with no earlier result | Every run | A run hits its budget (it is then INCOMPLETE, not passed) |

**On EH5.** The Rust prototype already avoids this: `Mix::rotate` empties the cache in the same step
that installs a new key, and the epoch is bound into each layer's associated data. The test
`old_epoch_item_does_not_open_after_rotation` covers it. The model adds the *privacy consequence*
of getting it wrong: the rule is "empty the cache only together with a key change". Without the
model, that rule was a bare implementation detail.

## 3. Results

TLC 2026.12.06 (rev 5073dc5) on OpenJDK 17, at `b1fa6b3`. Raw output is in
`results/2026-12-15-b1fa6b3/privacy-epochs/tlc/`. Unless stated otherwise the bounds are: 3
principals, 2 epochs, 2 mixes, threshold 2, 1 chaff item, 1 replay.

### 3.1 The first run falsified EH1 as planned

The model as first written let a mix fire whenever it held two items. Under the configuration meant
to be safe, TLC found a violation at depth 4: `Submit(s1)`, `Submit(s3)`, `Fire(1)`.

- Mix 1 batched `s1` with the bystander before `s2` had submitted.
- Its output is the set `{ψ(s1), ψ(s3)}`. It is visible through the corrupt mix 2, and through the
  final output even when every mix is honest.
- That separates `s1` from `s2`. It is a real distinguisher, not an artefact of the fixed coupling:
  in copy B, `s2` holds pseudonym 1, and no batch of `s1` and `s3` can output it.

**Finding.** PA-BATCH, "at least two honest items per batch", is not enough once an epoch has more
than two principals. CP1's anonymity set is the **mix batch**, not the roster batch the experiment
assumed. The earlier model had only two principals, so it could not show this.

**The rule.** Each mix processes an epoch's registrations as **one** batch at the epoch's deadline.
Mix 1 fires once, after every non-revoked principal has submitted or been blocked; each later mix
fires once, after the one before it. This is the `SingleBatch` knob, added after this run and set
in every configuration except the split-batch controls.

`privacy-threat-model.md` is amended visibly (CP1 experiment, PA-BATCH, scenarios S19 and S20).

### 3.2 Runs

| Configuration | Swap in epochs | Corrupt | Expected | Observed | Distinct states | Depth |
|---|---|---|---|---|---|---|
| `PE_Safe_Both_NoneCorrupt` | 1, 2 | — | Holds | Holds | 164,746 | 14 |
| `PE_Safe_Both_FirstCorrupt` | 1, 2 | 1 | Holds | Holds | 164,746 | 14 |
| `PE_Safe_Both_LastCorrupt` | 1, 2 | 2 | Holds | Holds | 164,746 | 14 |
| `PE_Safe_Second` | 2 | 2 | Holds | Holds | 164,746 | 14 |
| `PE_Safe_AdvBystander` | 1, 2 | 2 | Holds | Holds | 164,746 | 14 |
| `PE_Safe_Big` (3 mixes, 2 chaff, 2 replays) | 1, 2 | 1, 3 | Holds | Holds | 53,554,359 | 18 |
| `PE_Can_SecondRoster` | — | 2 | Canary reached | Reached | 23,440 | 11 |
| `PE_Can_SecondRoster_Split` | — | 2 | Canary reached | Reached | 2,620 | 7 |
| `PE_Bug_SplitBatch` | 1, 2 | 2 | Violated | Violated | 73 | 5 |
| `PE_Bug_SplitBatch_NoneCorrupt` | 1, 2 | — | Violated | Violated | 324 | 6 |
| `PE_Bug_ResetWithoutRotate` | 1, 2 | 2 | Violated | Violated | 23,009 | 11 |
| `PE_Bug_ResetWithoutRotate_NoneCorrupt` | 1, 2 | — | Violated | Violated | 41,382 | 12 |
| `PE_Bug_AllCorrupt` | 1, 2 | 1, 2 | Violated | Violated | 2 | 2 |
| `PE_Bug_NMinusOne3` (adversarial bystander, `s2` blocked) | 1, 2 | 2 | Violated | Violated | 318 | 5 |

For a violation, the state count is the count when TLC stopped. It depends on the order of the two
workers, and differed slightly between the exploratory runs and these.

The safe configurations all explore one state graph, because corruption and the coupling change
only what is observed. The observation history is part of each state, so distinct states almost
equal generated states: the graph is a tree of executions, and it grows quickly with the bounds.

**The cross-epoch replay trace**, in full:

1. Epoch 1 runs normally: `s1` and `s2` submit, the bystander is revoked, both mixes fire.
2. `NextEpoch`.
3. In epoch 2, `s1` and `s2` submit, and the adversary replays `s1`'s epoch-1 item.
4. `Fire(1)`: with no key change, mix 1 opens the old item, and `s1`'s epoch-1 pseudonym re-emerges
   (1 in copy A, 2 in copy B).

The replay is tied to `s1`'s observed submission, so even all-honest mixes cannot hide it
(`_NoneCorrupt`).

### 3.3 Hypotheses

| ID | Verdict | Evidence |
|---|---|---|
| EH1 | **Falsified as planned. Holds under the single-batch rule** (§3.1) | `PE_Bug_SplitBatch*` violate; `PE_Safe_Both_*` hold |
| EH2 | **Holds**: epoch 1 does not help link epoch 2 | `PE_Safe_Second` |
| EH3 | **Holds** | `PE_Safe_AdvBystander` |
| EH4 | **Holds**: bystander revocation is enabled in every safe configuration, and the canary trace uses it | `PE_Safe_*`, `PE_Can_SecondRoster` |
| EH5 | **Holds, and is stronger than predicted**: it violates even with every mix honest | `PE_Bug_ResetWithoutRotate*` |
| EH6 | **Holds** | `PE_Bug_AllCorrupt`, `PE_Bug_NMinusOne3` |
| EH7 | **Holds**: the largest run, `PE_Safe_Big`, finished in 15 min 38 s, within the 30-minute budget | `PE_Safe_Big` |

## 4. What this changes

1. **A new design rule for registration: one mix batch per epoch.** The roster's mix must process
   every registration of an epoch together. This is the strongest finding of the follow-ups,
   because the two-principal model could not have found it.
   - The Rust prototype's roster tests already send each epoch through the cascade as one batch,
     but nothing in the prototype enforces it.
   - It makes the anonymity set the epoch's honest registrants, at the cost of registration latency
     up to one epoch.
2. **Cache reset must go with a key change.** This is already true in the prototype. It is now
   backed by a privacy counterexample, not only by the replay test.
3. **Cross-epoch unlinkability holds symbolically**, within these bounds, for fresh pseudonyms and
   keys rotated every epoch.
4. **Still open:** behavioural linkage and long-term intersection across epochs. They need
   probabilistic analysis (§1).

The go/no-go in the brief is unchanged: no implementation, and a conditional go for architecture B,
now with the single-batch rule.
