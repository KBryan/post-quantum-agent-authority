# Review finding R3: a key's n0 comes from the rotation that installed it (design)

**Approved 2026-12-07 (option A; `--rotated-log` takes a log or a receipt); implemented** (`rust/src/frame.rs`
`rotated_n0`, `rust/src/main.rs`; reproductions flipped). Below is the design as approved, with what the
implementation found in §7.

## 1. Finding

The Phase 8 stage 2 independent review (2026-12-07, at `b413067`; the code paths below are unchanged on `main` at
`fbb114d`) found:

- **R3 (medium, availability).** A wrong `--n0` on a key's first signature binds it for good. G4-a
  (`docs/phase8-g1-g4-design.md`) lets a `--frame-n0-at-first-signature` key take its `n0` from the first
  `frame-sign --n0 N`. That `N` is checked against nothing. The easy mistake is to pass the rotation's own nonce `x`,
  since `rotate` sets `n0 = x + 1`. The key then signs outside the account's window at every nonce. The correction is
  refused (`StartNonceMismatch`), so the key is unusable until another recovery rotation, which costs a recovery
  leaf.

The review suggested deriving `n0` from the rotation (its nonce + 1), or requiring a confirming flag on the first
signature and printing the windows it implies. §3 shows that the first suggestion is unsound as the signer is now
built.

No forgery follows. A wrong `n0` costs the operational key's leaves at the nonces it was used for, and possibly the
key itself.

## 2. Reproduction

- **Rust** [TEST] `rust/tests/phase8_r3_wrong_n0.rs`, `r3_a_wrong_first_n0_binds_the_key_for_good`. The rotation
  landed at nonce 5, so the chain's `n0` is 6, and the operator passes `--n0 5`.
  - The key binds `n0 = 5` and signs nonce 6 at leaf 4. Under `n0 = 6`, the account wants a leaf in `[0, 4)`.
  - `--n0 6` is then refused with "n0 mismatch".
  - Without `--n0`, nonce 7 takes leaf 8, while the account's window for nonce 7 is `[4, 8)`.

  The test asserts this behaviour, which is today's and unsafe; the fix must flip it.
- **End to end on EELS** [TEST] `frame/phase8_r3_wrong_n0.py`. Keys are held by `pqaa`, and EELS `52ca492` runs
  `PqaaFrameAccountR`, all in one block.
  1. The recovery key rotates the account from T0 to T1 at nonce 1, so the chain's `n0` is 2.
  2. T1's first signature, for nonce 2, is given `--n0 1`. It binds and signs leaf 4, and the account **rejects** it.
  3. `--n0 2` is refused. Signing nonce 2 again without `--n0` takes leaf 5, which is also **rejected**.

  The control is a T1 given `--n0 2`: it signs leaf 0, which is **included**.

  The run also reads the rotation's `Rotated` log. Its `n0` topic is 2, its `recoveryFloor` topic is 1, and its data
  is T1's key word and root. Option A binds from this log.

  Output: `results/2026-12-07-06375f1/eels-phase8_r3_wrong_n0.log`.

## 3. Where `n0` can come from

The account sets `n0 = x + 1`, where `x` is the nonce at which the rotation **lands**. It emits
`Rotated(uint256 indexed n0, uint256 indexed recoveryFloor, bytes32 key, bytes32 root)`
(`frame/yul/PqaaFrameAccountR.yul` and `RB.yul`) [INSP].

The signer has no view of the chain. Every candidate source is input from the operator; they differ in whether the
signer can check that the value belongs to this key.

| Source | What the signer can check | Sound? |
|---|---|---|
| **Today:** a bare `--n0 N` | nothing | no: any typo binds (§2) |
| **The rotation transaction's nonce + 1** (the review's suggestion) | that the transaction installs this key | **no.** Under G5 option 3 the recovery signature (`Drec`) does not cover the nonce. The same rotation is valid at any nonce while slot 0 holds the retiring key, and `frame/ROTATION.md` tells the operator to resend it at a new nonce after a lost race. The nonce in the signed transaction is then not where it landed. |
| **The `Rotated` log** (option A) | that the log names this key's word and root, and the account it signs for | yes, modulo §5's residuals. An account's `check_new_key` refuses an `I` that is current or retired [INSP, G5-R]. So at most one `Rotated` log per account names a given key, and its `n0` topic is where that rotation landed. |
| An RPC read of slot 2 | slot 2 at some block | gives nothing more than the log, adds a network dependency to the signer, and widens scope (§2.6) |

**Model** [MC], `tla/RotationBindFrom.tla`, §22 of `tla/README.md`. It extends §17's `RotationBind.tla` without
changing it, so no recorded result changes. The variable `BindFrom` picks where `startNonce` comes from:

- `"operator"`: `n0` or `n0 − 1`;
- `"rotationTx"`: the nonce of the last rotation the recovery key signed, + 1;
- `"log"`: the landed `n0`.

Binding happens once, before the first leaf. The attacker may take up to `MaxNonce` nonces before the rotation
lands.

| Config | Setting | Expected | Result (TLC 2026.12.06.191047, 2 workers) |
|---|---|---|---|
| `RBF_Log` | log, nonce-free recovery (as built) | `OneTimeUse`, `OneRecoveryLeaf`, `Usable` hold | **holds**, 184 distinct states, depth 13 |
| `RBF_Log_L` | as above, `K = 4`, `MaxNonce = 5`, `MaxSigs = 5`, `MaxDrops = 3` | as above | **holds**, 1,854 distinct states, depth 19 |
| `RBF_Log_Canonical` | log, per-nonce recovery message | `OneTimeUse`, `Usable` hold | **holds**, 194 distinct states, depth 16 |
| `RBF_Operator` | control: today | `Usable` violated | violated, 264 distinct states, trace 12: the attacker takes 0 to 2, the rotation lands at 3, `n0 = 4`, binds 3 |
| `RBF_Operator_NoAttacker` | control: today, `MaxNonce = 0` | `Usable` violated | violated, 27 distinct states, trace 9: lands at 0, `n0 = 1`, binds 0 |
| `RBF_RotationTx` | control: nonce + 1, nonce-free recovery (as built) | `Usable` violated | violated, 136 distinct states, trace 12: the attacker takes 0, the rotation is signed at 1, the attacker takes 1 and 2, it lands at 3, `n0 = 4`, binds 2 |
| `RBF_RotationTx_Canonical` | nonce + 1, per-nonce recovery message | holds | holds, 194 distinct states, depth 16 |

Reference results: `tla/results/RBF_*.out`, from a detached worktree at `06375f1` (`results/2026-12-07-06375f1/`).

What the model shows, at these bounds:
- `n0` from the landed rotation is always usable.
- An operator's number is not, even without an attacker.
- "Nonce + 1" is usable only with the per-nonce recovery message, which G5 option 3 replaced.

## 4. Options

**Option A (recommended): bind `n0` from the `Rotated` log.** `frame-sign --rotated-log FILE`. `FILE` is one log
object (`address`, `topics`, `data`) or a transaction receipt with a `logs` array, as `eth_getTransactionReceipt`
returns it.

For an unbound `--frame-n0-at-first-signature` key, the signer:
1. takes the logs with `topics[0]` = `keccak256("Rotated(uint256,uint256,bytes32,bytes32)")` whose data's first word
   is this key's word (`lmsType ‖ otsType ‖ I ‖ 0⁸`) and whose second word is its root;
2. requires exactly one such log;
3. requires the log's `address` to equal the transaction's `sender`, so the binding signature must use `--tx`, not
   `--sig-hash`;
4. binds `n0` = `topics[1]` in the same durable write as the first leaf, as today, and prints `n0` and the window of
   the nonce being signed.

It refuses before any leaf is used:
- a log that names another key or another account;
- no match, or more than one match;
- a malformed file.

`--n0` changes role:
- On an unbound key it no longer binds. It is refused, and the refusal names `--rotated-log`.
- On a bound key it stays a check, as today.
- On a key bound at keygen (`--frame-n0 N`), nothing changes.

Cost: one flag, a small parser, and one existing write path. `frame-rotate-data` and the recovery path do not
change.

**Option B: `n0` = the rotation transaction's nonce + 1** (the review's first suggestion). Rejected: it is unsound
under nonce-free `Drec` (§3, `RBF_RotationTx`).

**Option C: keep `--n0`, add a confirming flag, and print the windows** (the review's second suggestion). The signer
still checks nothing, and an operator who confirms a wrong number loses the key as before. Not recommended alone.
Option A already prints the window.

**Option D: allow a correction after use, keeping `next`.** Today a mismatch is refused, and `RotationBind.tla`'s
`RB_Keygen_CorrectAfterUse` shows that correcting after use leaves the key unusable in general. With `n0 − 1`, nonce
`n0`'s window lies below `next`. Not recommended.

## 5. Residuals (option A)

- *(Narrowed by review finding R14: the log's block must now be the chain's at a final height;
  `docs/phase5-review-findings.md`.)* **A log the operator fabricates, or one from a block later reorganised out.** The signer cannot tell. This is
  today's "once it is final" assumption, which moves from a number to a log: the log must come from a final block.
- **A key installed on two accounts.** The address check binds the account of the first signature's transaction.
  Signing for the other account afterwards is out of the key's design; the existing check refuses it only if its
  `n0` differs.
- Nethermind is not run in this design.

## 6. Implementation plan (after approval)

1. `rust/src/frame.rs`:
   - parse a log or receipt, and find `Rotated` logs for a key word and root;
   - `ROTATED_TOPIC`, cross-checked in a test against `frame/eels_rotation.py`'s value.
2. `rust/src/main.rs`:
   - the `--rotated-log FILE` flag (`--tx` only);
   - `--n0` refused on an unbound key;
   - usage text.
3. `rust/src/keystore.rs`: the `StartNonceUnbound` message names `--rotated-log`. `frame_sign_with_n0` is unchanged.
4. Flip the reproductions:
   - `phase8_r3_wrong_n0.rs`: `--n0` on an unbound key is refused and no leaf is used. The log binds. A log naming
     another key, another account, or two matches is refused with no leaf used.
   - `frame/phase8_r3_wrong_n0.py`: the operator passes the EELS `Rotated` log, and T1's first transaction is
     included at leaf 0. The wrong `--n0 1` is refused.
5. Adapt `frame/rust_signer_e2e.py` and the existing G4 tests that bind with `--n0`.
6. Negative controls:
   - binding with no key check;
   - binding with no address check;
   - `--n0` still binding.
7. Docs: `rust/README.md`, `frame/ROTATION.md` (the "Once the rotation is final" paragraph), findings, ledger and
   threat model.

## 7. Implementation notes

- `rotated_n0` also refuses a matching log marked `removed` (as `eth_getLogs` reports a reorganised log), a receipt
  whose `status` is 0, a `Rotated` log whose topics or data have the wrong shape, and an `n0` that does not fit in 64
  bits. Logs with another topic 0, or naming another key, are skipped, so a whole receipt can be passed.
- On a bound key, `--rotated-log` is a check like `--n0`; it still needs `--tx`.
- Usage errors (`--rotated-log` without `--tx`, or with `--n0`) exit with code 2, other refusals with 1.
- `KeyStore::frame_sign_with_n0` is unchanged: the library still binds from a given `n0`. Only the CLI derives it;
  its `StartNonceUnbound` message now names `--rotated-log`.
- No existing test bound through the CLI's `--n0`, so no other test changed.

