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

Filled in after the runs.
