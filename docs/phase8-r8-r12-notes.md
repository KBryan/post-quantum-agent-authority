# Review findings R8 to R12: documented behaviour (docs PR)

The Phase 8 stage 2 independent review (2026-12-07, at `b413067`) rated R8 low/info and R9 to R12 info. None breaks
an authority property. This note records each one, checked again at `4c13beb` (`main` after R3), and how it is
handled. Two of them, R8 and R12, have a small code change proposed below, **not made** in this PR: each needs
approval first. The only code change here is R10's message text.

| Finding | Severity | Checked at `4c13beb` | Handled here |
|---|---|---|---|
| R8 | low/info | [INSP] holds | documented; a specific warning proposed |
| R9 | info | [INSP] holds | documented |
| R10 | info | [INSP] holds | message text corrected (no behaviour change) |
| R11 | info | [INSP] holds | documented: the way out |
| R12 | info | [INSP] holds | documented; extra output fields proposed |

## R8. After a G1 burn, a later digest for the burnt leaf is absorbed

**What happens** [INSP] `rust/src/keystore.rs` `merge`. A leaf any replica records as burnt is skipped when the
bindings are merged (`if burnt.contains(&n) { continue; }`). That is G1-a's rule 2, and it is needed: without it a
restored backup brings one of the two digests back and the leaf is signed twice (`tla/KeyStoreG1.tla`,
`G1_Bug_BurnNotSticky_C3`). So when a replica comes back that binds a burnt leaf to a digest, any digest, the open
proceeds, and the only sign is a generic `RollbackDetected` or `ReplicasRepaired` warning. The digest is not named.

**Why it matters.** Such a digest, especially a third one beyond the two that `EquivocatingLeavesBurnt` named, is
evidence: the leaf was bound to it on some replica, so it may have been signed. It does not weaken one-time use (the
leaf is never signed again) but it is lost from the operator's view.

**Documented** in `rust/README.md` "Equivocation", step 5.

**Proposed fix (awaiting approval).** A warning `BurntLeafBound { leaf, digest, replica }`, emitted by the merge
for each binding it skips because the leaf is burnt. The state file keeps the burnt set, not the burnt digests, so
the signer cannot tell a third digest from one of the two it burnt; the warning names every one and the operator
compares. A test with a restored backup would pin it.

## R9. A relayer can change how a frame's target is written without changing `Drec`

**What happens** [INSP] `frame/recovery_digest.py`, `rust/src/frame.rs` `digest_with`. `Drec` (like strategy B's
`D`, `frame/STRATEGY_B.md` "Resolved values") holds each frame's resolved target: an empty target and the sender's
own address resolve to the same word. The transaction's canonical encoding writes them differently (an empty byte
string or the 20 bytes), so a relayer can switch one for the other: the recovery signature stays valid and the
transaction hash changes.

**Impact.** None on authority: the account and every frame see the same resolved target, and the fee stays within the
signed cap. Tooling that tracks a rotation by its transaction hash may lose it; track it by the `Rotated` event, or by
`Drec` and the account.

**Documented** in `frame/ROTATION.md`.

## R10. "No replica was written" in the retire refusals was not literally true

**What happens** [INSP] `rust/src/keystore.rs` `open`. When the tree cache is missing or invalid, the open rebuilds it
from the seed and writes `tree.bin` to the primary before the retire checks run. `RetireUnreachable` and
`RetireNoEvidence` said "No replica was written".

**Fixed** (message text and doc comments only): "No state file or tombstone was written (only the primary's tree
cache, derived from the seed, may have been rebuilt)". The cache is derived data, and it is checked against the public
key on every open.

## R11. Two different `n0` values refuse the store for good

**What happens** [INSP] `rust/src/keystore.rs` `merge`: replicas that record different `n0` values for a key are
refused (`StartNonceConflict`), on every open. G4-a binds `n0` in one durable write to every replica, so two values
need two stores for one seed (a violated A-ONESTORE), or an edited state file. Failing closed is right: either value
could be the one the chain uses, and signing with the other wastes leaves.

**Documented** in `rust/README.md`: the way out is the same as for a lost operational key, a recovery rotation to a
new key (`frame/ROTATION.md`). Do not edit a state file to choose a value. Keep every replica as evidence: two
values mean the key was used from two stores.

## R12. The recovery output did not show what the signature authorises

**What happens** [INSP] `rust/src/main.rs` `recovery_sign`. `frame-sign --recovery-floor` prints `recoveryFloor`,
`retiringKey`, `nonce`, `recoveryDigest`, `leaf`, `reused` and `signature`, but not the chain, the sender (the
account), the fee cap, or the new key and root that the rotation installs. All of these are in the transaction file
the operator passed, and `Drec` commits to all of them.

**Documented** in `rust/README.md`: check the transaction file before signing a rotation; `frame-rotate-data` prints
the new key's call data to compare.

**Proposed fix (awaiting approval).** Add `chainId`, `sender`, `cap` and `newKey` (the rotate call's key word and
root) to the output, all read from the transaction already parsed. No new check, and no change to `Drec`.

## Also in this PR: the TLC build list

`tla/README.md` "TLC version" listed 59 results on the `2026.12.06.191047` build. 75 are: the eight `RV_*` of
`RecoveryReplay.tla` (§19), the four `SF_*` of `StoreFork.tla` (§20) and the four `SFE_*` of `StoreForkEvidence.tla`
(§21) were missing from the list. Their rows in §19 to §21 and in `results/SUMMARY.md` were already there.
