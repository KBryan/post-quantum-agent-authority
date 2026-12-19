# Phase 5 review findings

The independent adversarial review of Phase 5 (Attack) followed mandate §10. Three reviewers each received the
repository at `99849d0` (branch `attack/phase5`) and the property list. They did not receive the implementer's
reasoning. Their dimensions:

- Ethereum consensus semantics;
- smart contract security;
- recovery and governance.

Baseline B = `314953d`. Each reviewer worked in its own copy. Every finding below was reproduced, by the reviewer or
in this repository, where the reproduction column says so.

**Status:**

- **fixed**: changed in the Phase 5 PR.
- **documented**: the docs that overstated it are corrected; the code is unchanged.
- **open**: needs a change outside Phase 5's scope (attack, not implement). Each open finding names the regression
  test that must accompany its fix.

## Summary

| ID | Severity | Property | Finding | Status |
|---|---|---|---|---|
| C1 | high | AP3, AP5, AP7, AP8 negatives | The harness counted a block invalid for another reason as agreement | fixed |
| C2 | medium | AP5 (T13) | Nethermind does re-add orphaned transactions to its pool; the Phase 5 claim was a timing artefact | fixed |
| C3 | low | AP7, AP8 (T15) | `mempool-refused` pool results depended on run order | fixed |
| C4 | info | — | A wrong README sentence; Nethermind does not check `slotNumber`; the reorg head was not asserted | fixed |
| C5 | info | AP5, AP8 | Same-block rotation attacks and more `VERIFY` side effects were not covered | fixed (scenarios added) |
| G2 | high | AP6, one-time use | A rolled-back recovery store passes the "Missing state files" check and signs a recovery leaf twice | **fixed in Phase 8** (R2: a lost replica is repaired only from a surviving witness, else `NoSurvivingWitness`; with G2b, every key kind). Cost: a lost only witness loses the key |
| G1 | medium | AP6 | Equivocation in a recovery store loses recovery for good | **fixed in Phase 8** (G1-a, opt-in burn) |
| G3 | medium | one-time use | Copying a key and witness, then retiring the originals while they exist, forks the store | **fixed in Phase 8** (R2 + R3a; unreachable originals by option A: a retire must mark every retired replica; review finding R2: and must find it there). Not closable locally: a whole-host clone, or a surviving medium retired as destroyed (A-ONESTORE) |
| G5 | medium | AP6 | An attacker can exhaust a recovery tree smaller than the operational tree's nonce count | **fixed in Phase 8** (option 3: the recovery path verifies `Drec`, no nonce or fees); see G5-R |
| G5-R | low | AP6 (liveness), fees | Under option 3, a rotation whose `rotate` frame fails does not end its epoch, so anyone can replay it at later nonces | **fixed in Phase 8** (option 1: the recovery VERIFY refuses a rotation whose `rotate` would fail); found while fixing G5; reproduction flipped (EELS) |
| S1 | low | AP7 | Extra empty-`msg` ARBITRARY entries are not committed and can be rewritten by anyone | **fixed in Phase 8**, with S1b (explicit `msg`, strategy B and RB) |
| G4 | low | AP6 (liveness) | A rotation that lands at another nonce leaves the new key unusable; the documented fix was circular | **fixed in Phase 8** (G4-a, n0 bound at the first signature) |
| R4 | low | AP6 (liveness), fees | Under EIP-7702 delegation `rotate` needs 58,026 gas and the precheck accepts 58,000, reopening G5-R (independent review) | **out of scope** (contract deployment only, part of A-GAS) |
| R8–R12 | low/info, info | — | Merge evidence, target encoding, message wording, `n0` conflict, recovery output (independent review) | **documented**; R10's message corrected; R8 and R12 **fixed** (a named warning; the recovery output) |
| R3 | medium | AP6 (liveness) | A wrong first `--n0` bound a rotation key for good (independent review) | **fixed in Phase 8** (option A: `n0` from the `Rotated` log, checked against the key and the account) |
| R1 (+R5–R7) | medium | AP6 (liveness) | The signer spent recovery and operational leaves on transactions the account always rejects (independent review) | **fixed in Phase 8** (option A, A1: the signer refuses what the account refuses and it can see) |
| S2 | info | — | The retired-tree slot formula was written ambiguously | documented |
| G6 | info | AP6 | The sponsor-griefing cost was overstated | documented |
| S3 | info | AP3, AP5, AP7 | 18 adversarial EELS cases not in the existing sets | added (`frame/eels_phase5_review.py`) |

No reviewer found a way to break the on-chain authority rules. Across the adversarial EELS cases and the existing
sets, no transaction:

- made an account approve without the right key's signature;
- made it approve for another sender or payer;
- accepted a leaf outside its window or a retired tree;
- rotated without the recovery key;
- lowered the recovery floor.

EELS and Nethermind never disagreed.

## Consensus semantics

### C1 (high, fixed): the harness counted a block invalid for another reason as agreement

**Finding.** `classify` in `frame/nethermind_engine.py` treated any INVALID answer without certain block-level words
as "tx-invalid". It never checked that the answer named the transaction EELS rejected. The reviewer changed a header
field in a block carrying a rejected transaction and recomputed its hash. Each of these errors was then counted as
agreement:

- `InvalidBaseFeePerGas`;
- `InvalidTimestamp`;
- `InvalidGasLimit`;
- `HeaderExcessBlobGasMismatch`;
- `InvalidExtraData`.

The committed results were not affected: every rejection named the right transaction.

**Fix.** A rejection now counts only when it matches `Transaction 0x<hash> at index <i>`, with the hash and index of
the transaction EELS rejected. Alternatively, a one-transaction block may be refused with a known per-transaction
code (`InvalidTxChainId`). Every such block also gets a control: the submitted payload without that transaction,
every other header field unchanged and the hash recomputed, must be VALID.

**Regression test.** `nethermind_engine.py selftest` (`results/nethermind-engine/selftest.json`) checks 9 cases:

- 4 header changes, each invalid on its own, are disagreements (the control fails too):
  - base fee + 1;
  - timestamp + 1;
  - gas limit × 2;
  - 33 bytes of extra data.
- 3 synthetic answers are disagreements:
  - one naming the other index;
  - one with the index right and the hash wrong;
  - a header error.
- The unchanged block and a two-transaction block still agree.

### C2 (medium, fixed): Nethermind re-adds orphaned transactions to its pool

**Finding.** The `reorg` scenario read `txpool_content` immediately after a reorg and recorded an empty pool. Polling
showed the node re-adds the orphaned rotation (A2) within about a second, because it is still valid on the new
branch. A3, which is invalid there, is not re-added. The Phase 5 README and T13 said the opposite.

**Fix.** The scenario polls until the pool is stable and asserts that A2 is pending and A3 is not. `frame/README.md`
and `docs/threat-model.md` T13 are corrected: the execution client itself re-offers an orphaned rotation wherever
its nonce is open.

### C3 (low, fixed): pool results depended on run order

**Finding.** `mempool-refused` sent every row to one pool, which kept every pending transaction. A control was
refused only because of the paymaster cap left by an earlier row.

**Fix.** The scenario reports the mempool verdicts of Phase 1's controlled runs (`results/nethermind/sponsor-state.json`,
`sponsor-cap.json`: a fresh pool per scenario), not of its own pool. Its consensus verdicts are unchanged.

### C4 (info, fixed)

- The README said a client accepting a rejected transaction "would answer VALID". It would answer INVALID with a
  commitment mismatch, because the header commits to the block without it. Corrected.
- Nethermind does not check the header's `slotNumber` (EIP-7843): blocks with slot 0 or 7 at height 1 were VALID.
  Agreement on it rests on EELS. This is noted in the module and the README.
- The reorg scenario now asserts that `latest` is the requested head after every `forkchoiceUpdated`.

### C5 (info, fixed): coverage

- `same-block`: the retired tree used in the block of its rotation, two rotations in one block (equal and
  increasing recovery leaves), and a rotation back to a retired tree (included, its rotate frame fails; since the G5-R
  fix, refused at VERIFY, with a control). 9 steps, all
  agreeing.
- `verify-effects` now also covers `CREATE`, `CREATE2` and `SELFDESTRUCT` in `VERIFY` (each invalid). It also covers
  a value-free `CALL` and a `DELEGATECALL` into a storage writer: valid, the inner call fails under the static
  context, and nothing is written, on EELS and Nethermind.
- Not added: replay of strategy B signatures into a sibling block with another base fee (covered only by nonce
  checks).

## Recovery and governance

Reproductions: `rust/tests/phase5_open_findings.rs`. Each test asserts the current behaviour, and fails once the
finding is fixed.

### G2 (high, fixed in Phase 8 by R2): a rolled-back recovery store passes the "Missing state files" check

**Finding.** `rust/README.md` "Missing state files" tells the operator to compare the store's `next` with the on-chain
nonce before repairing. For a recovery key the chain shows only the floor. Leaves spent in lost races or on fee
variants never reach the chain. The reproduction:

1. Four rotations are signed with leaves 0–3 and lost to races, so the floor stays 0.
2. The primary is restored to a backup from before them, and the witness is wiped.
3. The documented comparison passes (`next` 0, floor 0).
4. After the repair, leaf 0 signs a second digest.

The party collecting those leaves is the attacker racing with a compromised operational key. Two signatures from one
LM-OTS key break that key, and a forged rotation would hand over the account. No forgery was demonstrated.

**Remediation.** For recovery keys the floor is not evidence. Refuse to repair or retire a recovery store unless the
operator passes a forward burn to the highest recovery leaf ever published (for example from an append-only send
log).

The forward burn was not adopted: a local send log can be restored with everything else, and an operator-supplied
number is the same attestation that G2 shows to be unsafe.

**Fix (Phase 8, R2).** A replica the state files record, and that has lost its state file, is repaired only if a
recorded witness still has its state file; otherwise the open fails with `NoSurvivingWitness`, whatever the options
say (`rust/src/keystore.rs` `transact_inner`; spec §7.3; AP1-reconfig in `docs/authority-properties.md` §2). Under
the amended A-MONO no witness is rolled back, so the merge from a surviving witness holds every acknowledged
consumption. Cost: with one witness, losing it next to the primary loses the key; for a recovery key, recovery.

**Regression test.** `g2_repair_from_a_rolled_back_primary_is_refused` (inverted from
`g2_missing_state_check_cannot_see_lost_race_leaves`): the open is refused with and without the repair option, and
nothing is written.

**Generalisation (G2b, reproduced after Phase 7).** The same procedure is unsafe for every key kind, not only
recovery keys, because the chain shows only signatures that were included. A frame key's fee variant for a nonce
that has not advanced, and an ERC-1271 signature handed to a relayer and not yet executed, are invisible to the
nonce comparison. After the documented repair and sync, the same leaf signs a second digest
(`rust/tests/phase8_g2_generalisation.rs`: `h_g2b_frame_fee_variant_is_invisible_to_the_nonce_check`,
`h_g2b_erc1271_unexecuted_signature_is_invisible_to_the_nonce_check`). The README's warning, which named recovery
keys only, was therefore too narrow. Both tests are inverted by R2 (refused, nothing written).

### G1 (medium, fixed in Phase 8 by G1-a): Equivocation in a recovery store loses recovery for good

**Finding.** The Phase 4 residual (`rust/README.md` "Equivocation") halts the store for good. Its step 3 says to
rotate with the recovery key. When the equivocating store *is* the recovery key, there is nothing to rotate with: the
recovery tree cannot be replaced on chain. The account then runs on its operational tree until that is used up.

**Remediation.** Implement the repair the README already calls safe: burn the equivocating leaves and keep everything
else. Write the recovery-key case into the procedure.

**Regression test.** `g1_recovery_equivocation_disables_recovery_for_good`, inverted: after the repair, `recovery_sign`
returns a leaf above the equivocating one and never re-signs it.

**Fixed (Phase 8, G1-a; design in `docs/phase8-g1-g4-design.md`, PR #58).** An opt-in open
(`--burn-equivocating-leaves`, `OpenOptions::burn_equivocating_leaves`) burns every leaf two replicas bind to different
digests, on every replica, before anything else, and reports each with both digests. The burn is recorded (state
format v4) and wins over a binding on any replica in every later merge. It needs the same surviving witness as a
repair. [TEST] `g1_recovery_equivocation_repaired_by_burning_the_leaf` (inverted): a plain open still refuses; the burn
open succeeds; leaf 0 is burnt on every replica; the store signs at leaf 1; when the backup binding leaf 0 comes back,
leaf 0 stays burnt and its digest takes leaf 2. Negative controls (mutations, `results/2026-12-06-37be510/`): ignoring
the option fails the test at the burn open; letting a digest win over the burnt mark fails it at the returned backup.
The old test cannot run against the fix's API and vice versa. [MC] `tla/KeyStoreG1.tla` (PR #58). Residual: if both
digests were signed before the repair, that leaf's key was used twice; for a recovery key the next rotation raises the
floor past it (`rust/README.md` "Equivocation").

### G3 (medium, fixed in Phase 8 by R2, R3a and option A; A-ONESTORE boundary remains): copying a key and witness, then retiring the originals while they exist, forks the store

**Finding.** The operator copies the primary and witness, edits the copy's `key.json` witness list (ADV-OP), and
opens it with `--retire-replica` naming the originals. `retire_replicas` checks only that the path is not configured,
not that it is gone, so the open is accepted. Both stores then sign leaf 1 for different digests. `rust/README.md`
said a copied directory "keeps one seed in one store": corrected.

**Remediation.** Refuse to retire a replica whose directory still holds this key's state file, unless the operator
attests that it is destroyed.

**Fix (Phase 8).** Not the attestation suggested above (an operator attestation is what G2 showed to be unsafe).
Instead: a retire needs a recorded witness that stays configured and has its state file (R2, AP1-reconfig), so
retiring both originals from the copy is refused; and a retired replica that still exists has its state merged and
overwritten with a tombstone, durably and before the new replica set is written, and is refused from then on (R3a). Retiring the
original primary from a copy that keeps the original witness therefore stops the original at its next operation.
Not closed by R2 and R3a: originals that cannot be reached when they are retired (they are not marked) and a whole-host clone.

**Regression test.** `g3_copy_and_retire_is_refused` (inverted from `g3_copy_and_retire_forks_the_store`).

**The unreachable case reproduced (Phase 8 stage 2, G3-u).** [TEST] `rust/tests/phase8_g3_unreachable.rs`: a key
and its witness are copied. The copy retires each original while that original cannot be reached, and the originals
later retire the copies the same way. Every open passes R2 and R3a, and both stores hand out leaf 1. [MC]
`tla/StoreFork.tla` `SF_Bug_RetireUnreachable`. Design: `docs/phase8-g3-design.md` (option A: retire
only what the open can mark).

**Fixed (option A, approved 2026-12-07).** `--retire-replica DIR` is refused with `RetireUnreachable`, before anything
is read or written, unless `DIR` exists; the open then marks it. [TEST] The reproduction flips
(`g3u_retiring_unreachable_originals_is_refused`: refused, nothing written; with the original reachable the move
completes and the original is refused); run against the code before the fix it fails (negative control, `results/`).
[MC] `SF_RuleA` holds. A destroyed medium is retired through an empty directory made at its path; if the original
survives anyway, the store forks (`g3u_recreated_path_is_the_documented_limit`, [MC] `SF_RuleA_Recreate`): with the
whole-host clone, that is A-ONESTORE's boundary, which no local rule can cross.

**Review finding R2 (Phase 8 stage 2 independent review; fixed, `docs/phase8-r2-design.md`, option B).** Option A
accepted any directory at the path, so the empty mount point of an unmounted disk was retired and marked silently,
and the original, mounted again, was unmarked: the fork again, with no deliberate act. Now `--retire-replica DIR`
also needs this key's state file or its tombstone in `DIR` (`RetireNoEvidence` otherwise, before any replica is
written), and an empty directory is retired only with `--retire-destroyed-replica DIR`, which warns
(`RetiredAsDestroyed`). [TEST] `r2_retiring_an_empty_mount_point_is_refused` (flipped from
`r2_retiring_an_empty_mount_point_forks_the_store`), `r2_retire_as_destroyed_needs_an_empty_directory`,
`r2_cli_retire_destroyed_replica`; negative controls (mutations, `results/`): skipping the check fails the flipped
test and four others; not counting a tombstone as evidence fails both crash-retry tests. [MC] `SFE_RuleB` holds;
`SFE_RuleB_Destroyed` is the boundary.

**Phase 8 independent review.** It found two more ways to reach G2 through retire, which the R2 commit alone left
open: F1, retiring the lost witness and adding a new one in one open, and F2, a witness retired earlier whose old
state file vouches for a repair. Both are closed by the same two rules (`review_f1_*`, `review_f2_*` in
`rust/tests/phase8_g2_generalisation.rs`). A second review found A1-A4 and a third review found that a former primary
configured as a witness could vouch; see `docs/authority-properties.md` §2 and `rust/tests/phase8_review2.rs`,
`phase8_review3.rs`.

**Bounds of G3 (reproduced after Phase 7, `rust/tests/phase8_g3_bounds.rs`).**
- A copy of the key directory that keeps the original witness is fenced by that witness. The copy is refused
  until the original is retired from it. After that the original is refused (since R3a by its retirement tombstone),
  and no leaf is handed out twice (`copy_instead_of_move_with_shared_witness_fails_closed`).
- A clone of the primary and the witness at the same paths (a whole-host clone) cannot be told apart locally.
  Original and clone each open without a warning and sign the same leaf for different digests
  (`whole_host_clone_is_indistinguishable_locally`). This is AP1's boundary reached by copying. No fix that reads
  only local replicas can close it.

### G5 (medium, fixed in Phase 8 by option 3): racing can exhaust a recovery tree

**Finding.** Each lost race costs the recovery holder one recovery leaf and costs the attacker one operational nonce.
EELS `rotation_after_four_lost_races` shows the cost per race. An operational tree with more nonces than the recovery
tree has leaves lets a public-mempool attacker exhaust recovery and keep the account. keygen accepts H10 with K = 1
(1,024 nonces) next to an H5 recovery tree (32 leaves).

**Correction (Phase 8).** `PqaaFrameAccountR` fixes `K = 4` (`frame/yul/PqaaFrameAccountR.yul`), so an H10 operational
tree serves 256 nonces on this account, not 1,024. A K = 1 key signs outside the account's windows and is refused from
its second nonce on (`K1_key_leaf_outside_the_K4_window`). 256 nonces against 32 leaves still exhausts recovery.

**Reproduced (Phase 8).** [TEST] `frame/eels_phase8_g5.py`, EELS `52ca492`, H10/W2 operational and H5/W2 recovery:
32 lost races spend every recovery leaf; the operational tree stays active, `n0` and the floor stay 0, and the attacker
keeps operating with 222 of its 256 nonces left (`G5_recovery_tree_exhausted_by_32_lost_races`). A 33rd rotation
needs leaf 32, which is rejected (`G5_q32_no_recovery_leaf_left`). The account would still admit leaf 31 signed again
for a new nonce (`G5_reuse_boundary_leaf_31_signed_again_is_admitted`): on chain only the floor separates spent from
unspent leaves, so the only way out is a second message on a one-time key, which the key store refuses. Control: an
H5 operational tree (8 nonces) against the same recovery tree runs out after 7 races, and the 8th rotation lands
(`CTRL_recovery_wins_when_leaves_exceed_attacker_nonces`). [TEST] Nethermind `master-71667a0`
(`frame/nethermind_g5.py cases`): every transaction, frame, gas figure and final state agrees with EELS.

**Re-bids (new).** [TEST] On a Nethermind node that does not produce blocks (`frame/nethermind_g5.py race`), a pending
rotation is replaced by the attacker's higher-fee operational transaction at the same nonce; the owner's higher re-bid
replaces that, and needs a new recovery leaf (the canonical hash covers the fees); the attacker's next re-bid reuses its
leaf and replaces the rotation again. So a fee war at one nonce costs the owner one leaf per bid and the attacker
nothing. [MC] `tla/RecoveryRace.tla` (`tla/README.md` §16): with `B` owner bids per nonce, recovery survives at small
bounds when `2^h_R − floor > B · 2^h_op / K` and is exhausted otherwise (`RR_Rebid`, `RR_Rebid_Bound`).

**Remediation.** Phase 5 proposed: require `2^h_R − floor > 2^h_op / K` at keygen or deployment, or state it as a
deployment rule, and recommend private submission of rotations. The re-bid result shows that the rule needs the owner's
bids per nonce as a factor.

**Owner decision (2026-12-06).** Option 3 is the remediation direction, designed together with G4 (Phase 8 stage 2,
Step 3). Option 1 is the interim measure. Neither is built yet.

**Option 3 design (Phase 8, for approval).** `docs/phase8-g5-option3-design.md`: the recovery path verifies `Drec`,
strategy B's digest with the nonce replaced by the operational key being retired (slot 0) and its own tag, and the
recovery frame carries a signed fee cap. One recovery signature is then valid at every nonce and fee up to the cap in
one epoch, and the first rotation to land ends the epoch. [MC] `tla/RecoveryDrec.tla` (`tla/README.md` §18): one leaf
suffices against more attacker nonces and re-bids (`RD_NonceFree*`); without the retired tree a second signed rotation
lands later (`RD_Bug_NoEpoch`); today's message exhausts recovery at the same bounds (`RD_Canonical*`).

**Options (Phase 8, design only).** Costs other than gas are [INSP]; gas figures are [ASSUMED]
until measured.
1. **Signer-side sizing and a bid cap.** `pqaa` refuses to prepare an operational key whose nonces times `B` reach the
   recovery leaves left, and `frame-sign --recovery-floor` signs at most `B` bids per nonce. Cost: CLI changes and tests;
   no gas. Limits: advisory only (nothing on chain), the deployer must use it for the first tree, and it caps the
   operational tree (with an H5 recovery tree and `B = 1`, fewer than 32 nonces: an H5 operational tree, not H10).
2. **An on-chain bound in `rotate`.** Refuse a new operational tree unless `B · 2^h_new / K < 2^h_R − floor`, with `B`
   a code constant. Cost: a few arithmetic operations in `rotate`, a rebuilt account, re-run EELS and Nethermind
   suites, review. Limits: the first tree is still unchecked (nothing checks the initial state today), it cannot stop
   the owner bidding more than `B` times, and smaller trees mean more rotations (about 0.4 Mgas each).
3. **A recovery message without nonce or fees (removes the cause).** The recovery path verifies a digest over the tag,
   chain id, sender, the operational tree being retired, the `rotate` data, the sponsor, a fee cap and the gas limits,
   instead of the canonical hash. A lost race then costs no leaf: the same signature is valid at the next nonce and at
   any fee up to the cap. The floor still rises past the leaf, and naming the retired tree makes every other pending
   rotation invalid once one lands. Against an attacker with finitely many nonces, recovery needs one leaf. Cost: a
   new recovery path in Yul (like strategy B's `D`), a new signed message in the Rust signer, the EELS and Nethermind
   suites, a model variant and independent review. Interaction: the new tree's `n0` is unknown when the rotation is
   signed, so G4's correction becomes the normal path and must be designed with it.
4. **Rate limits on chain.** Not feasible: limiting the operational path needs a state write in `VERIFY` (forbidden,
   AP8) or `NUMBER`/`TIMESTAMP`, which Nethermind's pool bans in the validation prefix (`frame/ROTATION.md`). The
   owner-side bid cap is option 1.
5. **Private submission to a builder.** Operational advice; no guarantee if the attacker builds or bribes the builder.
   This is the feedback brief's question 5.

**Fix (Phase 8, option 3; design approved 2026-12-06, option 1 skipped).** `PqaaFrameAccountR` and
`PqaaFrameAccountRB` were changed in place:
- the recovery frame's data is `RECOVERY_TAG ‖ cap` (64 bytes), with `max_fee ≤ cap`;
- the recovery signature is over `Drec` (`frame/recovery_digest.py`, `frame/yul/recovery_digest.yul`);
- the old 32-byte frame is refused;
- R's recovery path refuses every `ARBITRARY` entry after entry 0 (S1b), since `Drec` does not commit its bytes.

`pqaa frame-sign --recovery-floor F --retiring-key K --tx FILE` signs `Drec` (`FrameTx::recovery_digest`), and the
`--sig-hash` form is gone for recovery keys. [TEST] `frame/eels_phase8_g5.py` (flipped, 17 cases):
- 32 lost races cost one recovery leaf, and the rotation lands at nonce 33 with leaf 0
  (`G5_32_lost_races_cost_one_recovery_leaf`); the same holds on RB.
- A re-bid keeps the leaf and the bytes.
- Negative cases, each with a re-signed control:
  - a stale rotation from the previous epoch;
  - `max_fee` above the cap;
  - the new key, the cap, the rotate gas limit or the sponsor changed after signing.

Mutation controls ([TEST], `results/2026-12-06-37af144/`), each making a named case fail:
- recovery over the canonical hash;
- `Drec` without slot 0;
- no cap check;
- R's recovery path with S1's check only.

The accounts as they were before the fix fail 11 of the 17 cases. In Rust, `tests/frame_recovery_digest.rs` checks
`Drec` against the Python vectors, and checks that the CLI re-signs leaf 0 at 32 further nonces; four mutants each
fail it. Nethermind `master-71667a0` (`frame/nethermind_g5.py`): see `results/2026-12-06-37af144/`.

**Regression test.** `frame/eels_phase8_g5.py` asserted the unsafe behaviour until this fix (PR #56); its G5 cases
are flipped, and the accounts from before the fix fail them.

### G5-R (low, fixed in Phase 8 by option 1; found while fixing G5): a failed rotation can be replayed under `Drec`

**Finding.** `docs/phase8-g5-option3-design.md` §2.4 says the first rotation that lands ends its epoch, because it
changes slot 0 and raises the floor. That holds only when the `rotate` frame succeeds. A rotation whose `rotate` frame
fails (a retired or malformed new key, or too little gas) is still included: the recovery VERIFY approved payment, so
it takes the nonce and the fee, but slot 0 and the floor do not change. `Drec` has no nonce, so the same signed
rotation is valid again at the next nonce, and the one after. Anyone who saw it can submit it again. Each copy is
included and fails the same way (the signed frames and the epoch's state decide the failure), takes a nonce and costs
the payer up to gas × cap. Before option 3 the canonical hash bound the signature to its nonce, so a failed rotation
could not be replayed. A sponsored failed rotation needs the sponsor's entry again at each nonce, so only the sponsor
or the owner can replay it.

**Reproduced.** [TEST] `frame/eels_phase8_g5_replay.py`, EELS `52ca492`:
- T0 → T1 lands; a rotation back to T0, a retired tree, is included at nonce 2 with its `rotate` frame failing;
- the same bytes are included again at nonces 3, 4 and 5, each failing, and the account ends at nonce 6 with T1 and
  floor 1 (`G5R_failed_rotation_replayed_at_three_later_nonces`);
- control: a rotation that lands cannot be replayed (`CTRL_landed_rotation_not_replayable`).

**Impact.** [INSP] It burns account nonces and the payer's balance. Each burnt nonce is `K` leaves of the operational
window. The replays stop once the account cannot pay or the owner lands a different rotation, which costs one more
recovery leaf. It needs an owner error: a rotation signed for a new key that is malformed, retired or the current
key, or with a `rotate` gas limit below what `rotate` uses.

**Options (not built; for the owner to choose).**
1. **The account refuses, in the recovery VERIFY, a rotation whose `rotate` would fail.** VERIFY may read storage, so
   it can apply `rotate`'s checks to the new key: the format; not the current, the recovery or a retired `I`. It can
   also require the `rotate` frame's gas limit to be at least a code constant. Such a rotation is then never
   included: no nonce and no fee. Cost: Yul in both accounts, a model change, the suites and review.
2. **The signer refuses rotations that would fail.** `pqaa` can check the new key's format, that its `I` differs from
   the retiring and the recovery key, and a minimum gas limit. It cannot see the retired set. Advisory only.
3. **Document it.** `frame/ROTATION.md` says it already: sign only rotations whose `rotate` will succeed.

**Owner decision (2026-12-06).** Option 1. Design, for approval: `docs/phase8-g5r-design.md`. The recovery VERIFY
applies `rotate`'s key checks through one shared function, and requires the `rotate` frame's execution and state gas
limits to cover `rotate`. [MC] `tla/RecoveryReplay.tla` (`tla/README.md` §19): with all five prechecks no signed
rotation is included twice; without any one of them, one is (`RV_Bug_*`).

**Fixed** (option 1, as designed; the exact state-gas need was chosen). R and RB's recovery VERIFY calls
`check_new_key` on the last frame's data and requires execution gas ≥ 58,000 and state gas ≥ 97,920 × (1 + [n₀ = 0] +
[floor = 0]). [TEST] EELS `52ca492`: the reproduction flips (`G5R_failing_rotation_refused_at_every_nonce`: every copy
refused, account nonce 2); `frame/eels_phase8_g5r.py` 38/38 (each refusal at its boundary, with controls, R and RB);
13 EELS cases and one Nethermind scenario move from "included, `rotate` fails" to "rejected". Mutation controls (each
precheck dropped in turn, and the minimum lowered) fail their named cases. Residual: assumption A-GAS
(`frame/ROTATION.md`).

### G4 (low, fixed in Phase 8 by G4-a): a rotation that lands at another nonce leaves the new key unusable

**Finding.** The rotation signer does not check that the transaction's nonce + 1 equals the new key's `startNonce`.
After the first signature, correcting `startNonce` in `key.json` does not help: the store then refuses the nonce
(`NonceWindowExhausted`). The documented fix ("generate the new key once the nonce is known") is circular, because
the new key is inside the signed rotation. The Phase 5 `rust-signer` run shows the same thing on Nethermind (C4 of
that run). Liveness only: the fix is another rotation.

**Remediation.** `frame-sign --recovery-floor` takes the new key's directory and refuses when the `rotate` data or
`n0` do not match the transaction. A command sets `n0` while no leaf of the key has been used.

**Regression test.** `g4_wrong_n0_cannot_be_corrected_after_first_signature`, plus the CLI cross-check.

**Fixed (Phase 8, G4-a; design in `docs/phase8-g1-g4-design.md` §2, PR #58).** The remediation above was replaced:
under G5 option 3 the nonce is not known when the rotation is signed. A key made with `keygen
--frame-n0-at-first-signature` has no `n0` until its first `frame-sign --n0 N` (since R3: `--rotated-log`, below), which binds it in the same durable
write as its leaf; any other value is refused after that (`StartNonceMismatch`), and without `--n0` an unbound key
refuses (`StartNonceUnbound`). A key bound at keygen checks `--n0` and refuses a mismatch before using a leaf. The
bound `n0` is in the state file (format v5); a bound value wins over none in the merge, and two values are refused.
[TEST] `g4_rotation_key_binds_n0_at_its_first_signature` (inverted): the keygen-bound key refuses n0 = 7 with no leaf
used; the first-signature key signs leaf 0 for nonce 7 (the chain's window), then leaf 4 for nonce 8, refuses n0 = 6,
and keeps n0 = 7 after its primary is rolled back to before the first signature. Negative controls (mutations,
`results/2026-12-06-3f7b612/`): without the mismatch check the test fails at the first refusal; with the primary's n0
winning the merge it fails after the rollback. [MC] `tla/RotationBind.tla` (PR #58).

### G6 (info, documented)

`frame/ROTATION.md` said every refused sponsored rotation broadcast spends a recovery leaf. Re-broadcasting the same
bytes is free (`reused`). A new leaf is spent only when the digest changes. Corrected.

### R1, R5, R6, R7 (Phase 8 stage 2 independent review; fixed, `docs/phase8-r1-design.md`, option A with A1): the signer spent leaves on transactions the account always rejects

- **R1 (medium).** `check_rotation` did not run the recovery VERIFY's G5-R checks (`check_new_key`, the rotate frame's
  gas) or the protocol's approval rules, so a recovery leaf was spent on rotations R and RB reject.
- **R5 (low).** `--retiring-key` was checked only for its length.
- **R6 (low).** `--n0` was accepted, and ignored, on the recovery path.
- **R7 (low).** An operational key signed a transaction whose VERIFY data is `RECOVERY_TAG ‖ cap`.

**Fixed.** `check_rotation` takes a `RotationContext` (`--retiring-key`, `--recovery-floor`, the recovery key's `I`)
and refuses everything in the design's table, before any leaf is used; the state gas rule is conservative (A1:
97,920 × (2 + [F = 0]); unused state gas is refunded). `--n0` is refused on the recovery path, and an operational key
refuses 64-byte `RECOVERY_TAG` VERIFY data. [TEST] `tests/phase8_r1_signer_gap.rs` (flipped): over 29 rotations run
on EELS against R and RB (`frame/phase8_r1_cases.py`, `tests/data/phase8_r1_rotations.json`), every rotation the
account rejects for a reason the signer can see is refused, every one it accepts is signed, and the one it accepts
with one slot's state gas after a rotation is refused (A1); through the CLI, no leaf is used. Negative controls
(mutations, `results/`). Residual: the account's retired trees, a well-formed but wrong `--retiring-key`, the
sponsor's code and balance, and the account's balance. R4 (EIP-7702 delegation) is out of scope.

### R3 (Phase 8 stage 2 independent review; fixed, `docs/phase8-r3-design.md`, option A): a wrong first `--n0` bound the key for good

- **R3 (medium, availability).** G4-a bound an unbound key's `n0` from its first `frame-sign --n0 N`, checked against
  nothing. The easy off-by-one, the rotation's own nonce, left every later signature outside the account's window, and
  the correction was refused: the key was lost until another recovery rotation.

**Fixed.** `--n0` never binds. An unbound key takes its `n0` from `frame-sign --tx T --rotated-log FILE` (a log or a
receipt): exactly one `Rotated` log must name the key's word and root and come from `T`'s sender, and `n0` is its
`n0` topic. On a bound key both are checks. The review's other suggestion, the rotation transaction's nonce + 1, is
unsound under the nonce-free recovery message ([MC] `tla/RotationBindFrom.tla`, `RBF_RotationTx`). [TEST]
`tests/phase8_r3_wrong_n0.rs` (flipped): `--n0` is refused on an unbound key, the log and the receipt bind, and a log
naming another key, root, account or event, a removed or failed one, two matches or a malformed file are refused
with no leaf used. On EELS (`frame/phase8_r3_wrong_n0.py`, flipped): the EELS `Rotated` log binds `n0 = 2` and both of
the new key's transactions are included. Negative controls (mutations, `results/`). Residual: a fabricated log, or one
from a block later reorganised out (the operator must take it from a final block).

### R4 (Phase 8 stage 2 independent review; out of scope, decided 2026-12-07): an EIP-7702-delegated account reopens G5-R

- **R4 (low; medium if delegated deployment were supported).** A delegated account's calls cost 100 more gas, so
  `rotate` needs 58,026 execution gas. The recovery VERIFY accepts 58,000, `rotate` runs out of gas, and the same
  signature can be included again at later nonces (G5-R). [TEST, the reviewer's run; SPEC EELS
  `resolve_delegated_code_address`.] Separately, the margin over the measured 57,926 is 74 gas.

**Out of scope.** R and RB are deployed as contracts only. This is now part of assumption A-GAS (`docs/threat-model.md`
§3 and §7, `frame/ROTATION.md`). The accounts' bytecode is unchanged; raising `rotate_exec_min` would have been the
alternative.

### R8 to R12 (Phase 8 stage 2 independent review; info; `docs/phase8-r8-r12-notes.md`)

Checked again at `4c13beb` [INSP]; none affects an authority property.
- **R8 (low/info).** After a G1 burn, a replica that binds a burnt leaf to a digest was merged without naming the
  digest. Fixed: `Warning::BurntLeafBound` names each one, with its replica [TEST].
- **R9.** `Drec` holds resolved targets, so an empty target and the sender's address are interchangeable; the
  transaction hash changes, nothing else. Documented.
- **R10.** The retire refusals said "No replica was written"; the tree cache may have been rebuilt. Message corrected.
- **R11.** Two `n0` values refuse the store on every open, with no documented way out. Documented: a recovery rotation.
- **R12.** The recovery output omitted the chain, account, cap and new key. Fixed: it names them, and the sponsor
  [TEST].

### R13 to R19 (Phase 8 stage 2, second independent review; all closed)

On 2026-12-07 three reviewers, each in its own worktree and without our reasoning, reviewed `b413067..a89995a`: the
fixes to R1–R3, R8, R10 and R12, and the models `StoreForkEvidence` and `RotationBindFrom`. Until 2026-12-19 only R13
and R18 were recorded in this repository. All seven were reproduced again that day, before the fixes below.

- **R13 (medium, AP2)** and **R18 (low, AP2). Fixed** (options I and H of `docs/phase8-r13-r18-design.md`). A retire
  could mark a directory other than the replica's, so a copied store and the original each signed one leaf. Both need a
  copy of the key (A-ONESTORE). Now the state files (format v6) record the inode of each replica's directory when the
  store first writes it, and never change it, also not at a repair. A plain retire of any other directory is refused
  (`RetireWrongDirectory`). The retired directory is opened once, then checked, read and marked through that handle. [TEST]
  `phase8_r13_r18.rs`: both reproductions, flipped (R18 at either end of its window); a repair made in the mount point; files that
  disagree; a key of an earlier version. Negative controls: 15 mutations, each failing a test.
  *Residuals:* section 7 of the design.
- **R14 (low, AP6). Fixed.** `--rotated-log` did not check that the log's block is final. `Drec` commits to no nonce,
  so after a reorg the same rotation can land at another nonce, and a log from the removed block bound a wrong `n0`
  for good. R3 recorded this as a residual. Now a log binds only with `--finalized-block N` and `--rotation-block FILE`,
  the block the chain has at the log's height: its number and hash must be the log's, and the height at most `N`. A
  check of the number alone would not do, since a removed block has the same number as its replacement. *Residual:*
  the signer is offline and trusts both inputs, so a hostile RPC node or a block fetched before `N` was final still
  passes; finality itself is A-FFG.
- **R15 (medium, evidence; no authority property). Fixed.** R8's `BurntLeafBound` warning was printed only if the
  command succeeded, but the replica had been rewritten without the binding by then. Now every digest seen bound to a
  burnt leaf is written to `burnt-<keyId>.jsonl` on every replica before any state file is rewritten, so a failure or a
  kill cannot lose it; `status` lists them as `burntLeafDigests`. A failing command also prints the warnings of the
  store it opened. *Residual:* a warning raised by an open that itself fails is still lost, except for those digests.
- **R16 (low, AP6, a spent recovery leaf). Fixed.** `check_rotation` accepted rotations that are invalid before
  execution. Now it applies the protocol's static rules on what `Drec` commits to: the sponsor does not approve
  execution and is not the expiry verifier, no frame carries value, at most 6 blob hashes of version 1, the frames'
  gas fits in 64 bits, and the gas is within EIP-7825's cap. [TEST] 14 new cases of
  `frame/phase8_r1_cases.py` on EELS, R and RB, with the cap accepted at 16,777,216 and refused one unit above;
  `frame/phase8_r16_cases.py` checks the reason for each rejection, and the cap with a secp256k1 sponsor and at the
  calldata floor. The gas constants are EELS `52ca492`'s and must follow the fork's.
- **R17 (low, AP6). Fixed.** `frame-rotate-data` built the rotation to a key whose `n0` was fixed at 0 by keygen, which
  is unusable once installed (`rotate` sets `n0` to at least 1). Now it refuses that key, and warns for any other
  fixed `n0`, which works only if the rotation lands at one nonce.
- **R19 (info, AP6). Closed: the refusal stays, now with its own message.** The signer refuses a rotation that has a
  VERIFY frame approving nothing (flags 0). The one such frame with a use is EIP-8141's expiry verifier, which would
  give a rotation a deadline. On EELS, R and RB accept it only at frame 1 and with no sponsor. Not supported, because:
  - *No public mempool.* The EIP lets an expiry frame come only first (after any `PROOF` frames), and no VERIFY frame
    follow the validation prefix. The accounts need the recovery VERIFY at frame 0. So it would need a private builder.
  - *No sponsor.* The expiry takes the sponsor's place, and a drained account needs the sponsor to recover.
  - *A lost leaf.* `Drec` commits to the deadline. A rotation that misses it can never land, and its leaf is spent.
  - *Little gain.* A signed rotation can already be withdrawn by landing another one: each names the key it retires.

  Supporting it properly means changing the accounts (an expiry at frame 0, the recovery VERIFY at 1). Before, the signer
  told the user to change frame 0's flags as for a sponsor; now it says that a deadline is not supported. [TEST]
  `frame/phase8_r19_cases.py` (9 shapes, R and RB; the mempool rule is from the EIP's text, not run) and the
  `expiry_verifier_frame` case of `phase8_r1_signer_gap.rs`.

[TEST] `rust/tests/phase8_r14_r17.rs`. Negative controls: 19 mutations of the four fixes, each failing a test. No
model was added; `RBF_Log` (`tla/RotationBindFrom.tla`) assumes the log is from the landed rotation, which R14's check
now establishes from the operator's inputs.

**R20 (low, AP6, a spent recovery leaf; found while fixing R16). Fixed.** The signer did not check frame 0's execution
gas. A rotation whose recovery VERIFY had too little, even 0, was signed and could never land: `Drec` commits to that
gas. A fixed minimum would not do. The cost depends on the key's parameter set, on every frame's data, and, through
the Winternitz digits, on the signature itself (at H5/W4, 139,000 to 203,000 over 4,000
random digests, with a worst case of 299,000).
- **Fix.** `C` is deterministic, so the signer knows the digits before it signs. Once the leaf is known and before it is
  bound, it computes the gas the VERIFY uses for exactly that signature (`FrameTx::recovery_verify_gas`) and refuses a
  rotation with less; no state is written. The refusal names an amount that is enough for any signature by that key.
- **Evidence.** [TEST] `rust/tests/phase8_r20.rs`, against `frame/phase8_r20_cases.py` on EELS `52ca492`: the number equals
  the gas used in 45 runs (H5 to H25, W1 to W8, sponsors, entries, blob hashes, up to 20,000 bytes of data), and for each
  W a frame with exactly that gas lands and one with a unit less is rejected. Negative controls: 16 mutations, each
  failing a test.
- **Limits.** The formula is fitted to the bytecode in `frame/out` and the fork's gas schedule (A-GAS): a change to
  either needs the script run again. It is R's number; RB uses 12 less. It is validity only, not a mempool's
  `MAX_VERIFY_GAS`.

Info items: `--rotated-log` on the recovery path is now a usage error, as `--n0` is (R6). Open, from the review: the
recovery output's `nonce` is not labelled as uncommitted, and a refused retire leaves a `.pqaa.lock` file.

Not covered by the review: lazy unmounts on Linux, crash points inside a retire, real clients' frame receipts, and more
than one rotation.

## Smart contract security

Cases: `frame/eels_phase5_review.py` (18 cases, all as expected on EELS @ `52ca4927`).

### S1 (low, fixed in Phase 8, with S1b): extra signature entries can be rewritten by anyone

**Finding.** The accounts check only signature entry 0 (strategy B commits only scheme, `msg` and length of the
others), and none refuses additional entries. EELS's canonical hash replaces the bytes of every empty-`msg` entry by
their length, but execution can still read them (`SIGDATACOPY`). Case A1: a third party replaces entry 1 of a signed
transaction, and a SENDER frame then logs the attacker's bytes. The LMS signature stays valid, and the transaction
hash changes.

**Impact.** None on the accounts, which never read those entries. A frame that trusts unauthenticated ARBITRARY data
can be fed attacker bytes, and wallets that track transactions by hash can be confused. The AP7 claim in
`docs/authority-properties.md` §8 was too strong for strategy A and R: corrected.

**Remediation.** In A, B and R, revert if any entry j ≥ 1 has scheme 0 (ARBITRARY) and an empty `msg`. secp256k1
sponsor entries keep working.

**Regression test.** A1 rejected, with the EOA-sponsor and SigSponsor controls still included.

**Fixed (Phase 8).** All four frame accounts (`PqaaFrameAccount`, `B`, `R` and `RB`, which postdates this
remediation text) revert when an entry after entry 0 is ARBITRARY with an empty `msg` (`frame/yul/unbound_entries.yul`).
`SIGPARAM` `msg` is 0 exactly when the `msg` is empty: an explicit all-zero `msg` is invalid [SPEC: EELS `52ca492`
`validate_signature`]. secp256k1 and P256 entries pass. [TEST] `frame/eels_phase8_s1.py`: the rewrite is now rejected on
every account and on the recovery path of R and RB, while an unused secp256k1 entry, and an explicit-`msg` entry under
the canonical hash, stay included. The same assertions fail on the earlier bytecode in exactly those 13 cases (negative
control). A1 and R6 of `eels_phase5_review.py` now assert rejection. The EELS frame, negative, strategy B, rotation and
rotation-B suites, the Rust signer end to end, and Nethermind `master-71667a0` (`send`, `compare`, `negatives`,
`rotation`, `rotation --strategy b`, `sponsor-sig`) agree; Nethermind did not run the new S1 cases (no harness). Gas:
+59 per VERIFY frame with one signature entry. Raw output: `results/2026-12-06-07e5da3/`.

**S1b (found in Phase 8, fixed).** Under strategy B and on RB's operational path, the LMS signature covers `D`, which
commits an entry's scheme, `msg` and length, not its bytes. An ARBITRARY entry with an *explicit* `msg` could therefore
also be rewritten by a third party. Under the canonical hash those bytes are committed. Owner decision: B and RB refuse
every ARBITRARY entry after entry 0, whatever its `msg`; A and R keep the S1 rule. [TEST] `B_S1b_*` and `RB_S1b_*` in
`eels_phase8_s1.py` assert rejection; on the S1-only bytecode the same assertions fail in exactly those 4 cases.
Explicit-`msg` ARBITRARY entries are no longer usable on B and RB (none was used). Same gas (+59). Raw output:
`results/2026-12-06-47da3ff/`.

### S2 (info, documented)

`frame/ROTATION.md` wrote the retired-tree slot as `keccak256(I ‖ 6)`. The code hashes the 32-byte word holding `I`
and the 32-byte word 6: `keccak256(uint256(I) ‖ uint256(6))`. Corrected in `ROTATION.md`. The Yul comment is left
as it is, because solc is not available to confirm that the compiled code is unchanged.

The slots are collision-free: slots 0–5 are fixed, and a record slot is a keccak output.

**Test to add.** Check the exact slot.

### S3 (info): cases added

`frame/eels_phase5_review.py`:

- **Rejections pinned:**
  - an explicit `msg` on entry 0 (A2, R7);
  - the LMS signature moved to entry 1 (A3);
  - `Nspk = 1` (A4);
  - a payment-only first frame (A5);
  - a key with a retired or recovery `I` but other types and root (R2, R3);
  - the same rotation replayed at the next nonce (R8);
  - the old tree in the new window (R9).
- **Harmless shapes pinned as included:**
  - one entry 0 for two VERIFY frames (A6);
  - VERIFY at index 1 (A7);
  - a VERIFY frame approving nothing in the sponsor slot (R4);
  - approval flags on the rotate frame (R5);
  - an extra entry on a rotation (R6);
  - an explicit rotate target (R10);
  - T0 → T1 → T2 → T0, with the last rotate frame failing and 2 records (R1).
