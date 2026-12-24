# pqaa-signer

The Rust half of the PQAA research prototype. It contains:

- `lms`: RFC 8554 LMS / LM-OTS (SHA-256, M = N = 32) key generation and signing, plus
  strict HSS verification for 1 ≤ L ≤ 8.
- `keystore`: the crash-safe, rollback-detecting leaf state machine of spec §7.
- `eip712`: the spec §6 EIP-712 digests and `keyId`.
- `pqaa`: a CLI that prints JSON.
- `lean_recovery` and `pqaa-lean`: the recovery signer of `PqaaLeanAccount`, without the signature
  scheme and for test keys only ([`docs/lean-recovery-signer.md`](../docs/lean-recovery-signer.md)).
- `claim_recovery` and `pqaa-lean sign-claim-r`: the recovery signer of `PqaaClaimAccountR`, on the same store,
  test keys only ([`docs/claim-recovery-signer.md`](../docs/claim-recovery-signer.md)).
- `claim_operational`, `claim_tx` and `pqaa claim-sign`: the operational signer of `PqaaClaimAccountR`, on the LMS key store,
  test keys only ([`docs/claim-operational-signer.md`](../docs/claim-operational-signer.md)).

[`docs/protocol-spec.md`](../docs/protocol-spec.md) is normative. This file records how the
code implements it, where it interprets the spec, and what is tested versus assumed.

```
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release
cargo run --release --example bench -- H20 W4 200       # performance numbers below
cargo run --release --example measure -- history H20 W4 20 0 1000 100000   # cost against history; see the file header
cargo test --release --features crash-points --target-dir target/crash-points --test kill_boundaries
pqaa vectors --out ../contracts/test/vectors/rust-lms.json
```

Dependencies: `sha2` (`compress` feature), `getrandom`, `hex`, `serde` + `serde_json`
(CLI and `key.json`), and `tiny-keccak`. Dev-only: `hbs-lms` 0.1.1, `proptest`, `tempfile`.
`unsafe` is forbidden. MSRV is 1.89, for `std::fs::File::lock`.

| File | Scope | Role |
|---|---|---|
| `src/lms.rs` | LMS/LM-OTS/HSS | keygen (App. A), deterministic `C`, sign, strict verify, tree + cache |
| `src/keystore.rs` | spec §7 | state machine, replicas, merge/repair, locking |
| `src/vfs.rs` | durability | `Vfs` trait, `durable_write`, `create_dir_durable`, `RealFs`, crash-simulating `SimFs` |
| `src/eip712.rs` | spec §3.1, §6 | `keyId`, domain separator, typed-data digests |
| `src/vectors.rs` | Foundry vectors | deterministic `rust-lms.json` generator |
| `src/main.rs` | CLI | `pqaa …` |
| `src/lean_recovery.rs`, `src/bin/pqaa-lean.rs` | `PqaaLeanAccount` | recovery signer, test keys only |
| `src/claim_recovery.rs` | `PqaaClaimAccountR` | recovery signer (`pqaa-lean sign-claim-r`), test keys only |
| `src/claim_operational.rs`, `src/claim_tx.rs` | `PqaaClaimAccountR` | operational signer (`pqaa claim-sign`): proof frames, both signature hashes, the gas fit; test keys only |

## CLI

Every command prints one JSON object on stdout. Hex is `0x`-prefixed. Integers can be
given in decimal or `0x` hex. On failure, `{"error": …}` goes to stderr and the exit code
is 1 (2 for usage errors).

```
pqaa keygen  --dir D --witness W [--witness W]... [--lms H10] [--ots W4] [--reserved-tail N]  -> {publicKey,keyId,h,w,...}
             [--frame-k K [--frame-n0 N | --frame-n0-at-first-signature]]         (EIP-8141 frame key, below)
             [--recovery]                                                         (recovery key, below)
pqaa pubkey  --dir D                                                              -> {publicKey,keyId,h,w,...}
pqaa reserve --dir D [--witness W]... [--for-rotation]                            -> {leaf}
pqaa sign    --dir D --leaf N --digest 0x.. [--witness W]...                      -> {leaf,signature}  (bind, then sign)
pqaa verify  --public-key 0x.. --digest 0x.. --signature 0x..                     -> {valid,index[,error]}
pqaa status  --dir D            pqaa sync --dir D --max-used-nonce N [--skip-leaves N]   pqaa keyid --public-key 0x..
pqaa vectors --out FILE
pqaa digest execute|approve|grant|revoke|rotate --chain-id N --account 0x.. --grant-id N --nonce N --deadline N <op fields>
pqaa frame-hash --tx FILE [--strategy a|b]                                        -> {sigHash,strategy}
pqaa frame-sign --dir D (--tx FILE [--strategy a|b] | --nonce N --sig-hash 0x..) [--n0 N | --rotated-log FILE [--rotation-block FILE --finalized-block N]] [--skip-windows N] [--witness W]...
                                                                                  -> {nonce,n0,sigHash,leaf,reused,signature}
pqaa frame-sign --dir D --recovery-floor F --retiring-key 0x.. --tx FILE [--skip-leaves N] [--witness W]...  (recovery key)
                                                                                  -> {recoveryFloor,retiringKey,nonce,recoveryDigest,leaf,reused,signature}
pqaa frame-sync --dir D (--account-nonce N [--skip-windows N] | --recovery-floor F [--skip-leaves N]) [--witness W]...  -> {next,burnt}
pqaa frame-rotate-data --dir D [--witness W]...                                   -> {data,startNonce,n0AtFirstSignature}
pqaa claim-sign --dir D --tx FILE --state FILE [--rules c1f411a6|1d62dd5e] [--skip-windows N] [--witness W]...   (PqaaClaimAccountR)
                                                                                  -> {raw,txHash,sigHash,rules,nonce,n0,window,leaf,reused,proofFrame,proofLimit}
```

`status` and `sync` also take `--repair-missing-replica DIR` (repeatable), for a replica
that has no state file (see "Missing state files" below).

`keygen` refuses a key without `--witness` (`NoWitness`), and every command that opens a
key refuses one whose replica set (`key.json`'s witnesses plus that call's `--witness`) has
no witness: spec §7.2 requires one, since a lone replica can be rolled back and sign a used
leaf again. `--insecure-no-witness` accepts that risk for one call. It is never stored, so
each call must repeat it, and each such call prints an `INSECURE` warning on stderr; `status`
reports `"insecure_no_witness": true`. To give an existing single-replica key a witness, run
`pqaa status --dir D --witness W --repair-missing-replica W` once. The state files then
require `W`, but `key.json` is not updated: pass `--witness W` on every later call, or add
`W` to `key.json`'s `witnesses`. The check counts replicas only. It cannot tell whether a
witness is on an independent medium; two directories on one disk pass it.

`digest execute` takes `--target --value --data --call-gas`, using the `callGas` field
added in spec commit 10e702d. `digest` prints `primaryTypeHash`, `domainSeparator`,
`structHash` and `digest`. `approve` also prints the spec §6.3 `approvalDigest`. Any
warning (see below) is added as a `"warnings"` array. `verify` reports `index` as a
decimal string because for L > 1 it can reach 200 bits.

## LMS implementation (`src/lms.rs`)

- **Key generation** follows RFC 8554 Appendix A: `x_q[i] = H(I ‖ u32(q) ‖ u16(i) ‖ 0xFF ‖ SEED)`.
  The randomiser follows spec §3.3: `C = H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ 0xFF ‖ SEED)`, so
  signing the same `(q, msg)` twice gives identical bytes.
- **Hashing fast path.** Every chain step, every `x_q[i]` and `C` hashes exactly 55
  bytes, which is a single SHA-256 block. These call `sha2::compress256` directly; the
  `sha2` crate picks SHA-NI at runtime. A unit test checks the fast path against
  `Sha256::digest`.
- **Tree.** Keygen computes all `2^(h+1) − 1` nodes, spreading the leaves over all cores.
  The tree is kept in memory and in `tree.cache`. On load the cache is checked for
  exact length, matching header (type, `I`), root equal to the public key's `T1`, and
  every interior node equal to the hash of its children. Leaf nodes cannot be checked
  without regenerating them, so `KeyStore::sign` verifies every signature before
  releasing it (`SelfCheckFailed` otherwise). A missing or invalid cache is rebuilt from
  the seed, with warning `TreeCacheRebuilt`.
- **Verification** (spec §3.2) rejects:
  - any length other than the one implied by the type codes, including trailing bytes;
  - type codes outside the permitted sets;
  - signature types that differ from the key's;
  - `q ≥ 2^h`;
  - `L ∉ 1..=8`;
  - `Nspk ≠ L − 1`.

  It then computes the candidate root per Algorithms 4b and 6a. For any L it reports
  `index = Σ q_i · Π_{j>i} 2^{h_j}`.
- Signing is implemented for L = 1 only. HSS verification covers L ≤ 8.

## Key store (`src/keystore.rs`, spec §7)

### Files

| Where | File | Contents | Mode |
|---|---|---|---|
| primary | `seed.bin` | `"PQAASD01" ‖ u32 lms ‖ u32 ots ‖ I ‖ SEED` | 0600 |
| primary | `key.json` | `version` (2), the signing `context`, params, publicKey, keyId, reservedTail, witness paths, and for a frame key `frame: {keysPerNonce, startNonce[, windowBy][, n0AtFirstSignature]}`. Written **last** at keygen | 0644 |
| primary | `tree.cache` | `"PQAATR01" ‖ u32 lms ‖ I ‖ nodes[1..2^(h+1))` | 0600 |
| every replica | `state-<keyId>.bin` | `"PQAAST06" ‖ keyId ‖ u32 next ‖ reserved set ‖ bound map ‖ replica set ‖ recorded primaries ‖ burnt set ‖ u8 has_n0 ‖ (u64 n0)? ‖ directory identities ‖ SHA-256 checksum` (v6, Phase 8 R13: the inode number of each replica's directory, as first written). v1 (`"PQAAST01"`, no replica set), v2 (`"PQAAST02"`, no recorded primaries), v3 (`"PQAAST03"`, no burnt set), v4 (`"PQAAST04"`, no `n₀`: the one a first-signature frame key bound) and v5 (`"PQAAST05"`, no identities) are still read and rewritten as v6; an older `pqaa` refuses v6 files. In the merge a recorded `n₀` wins over none, and two different values are refused (`StartNonceConflict`), on every open. Two values need two stores for one seed or an edited file; the way out is a recovery rotation to a new key. Do not edit a state file to choose one (review finding R11) | 0600 |
| every replica | `.pqaa.lock` | `flock` target | |

Witness directories are recorded in `key.json` at keygen, and every later open uses
them. `--witness` on later commands adds replicas to that call, and once written a replica
stays required (below). A configured
witness that cannot be reached is an error (`WitnessUnavailable`): the store fails closed
instead of writing to fewer replicas. Witnesses hold only state, never the seed. One
witness directory can serve many keys.

The configured replica set is what `key.json` lists plus the `--witness` flags of the
current call, and `key.json` is not integrity-protected. So every state file also records
the canonical paths of the replicas it was written to (spec §7.3, "Recorded replica set").
If a replica recorded by any reachable replica is not configured, because it was deleted
from `key.json` or a witness added with `--witness` was left off, every operation fails with
`ReplicaDropped` and writes nothing. Pass the replica again, or add it to `key.json`'s
`witnesses`. If it is really gone (or has moved), run `pqaa status --retire-replica DIR`, with
`DIR` reachable (below),
(`OpenOptions::retire_replicas`) once; like the repair flag it applies to that open only and
is not taken by the commands that hand out leaves or signatures. A copied key directory
refuses to open for the same reason (it records the original primary).

These rules make retiring safe (Phase 8, R2, R3a, G3 option A and review finding R2):

- **A recorded witness must survive.** Retiring shrinks the set of replicas the store reads,
  so, as for a repair, a recorded witness that stays configured must still have its state
  file. Otherwise the open fails with `NoSurvivingWitness`, even with
  `--insecure-no-witness`: retiring the last witness next to a primary that may have been
  rolled back is G2 again (`review_f1_*` in `tests/phase8_g2_generalisation.rs`). With one
  witness, a witness whose disk died therefore cannot be retired, and the key is lost.
- **A retired replica that still exists is destroyed as a replica.** The retiring open
  merges what it held, writes that merge to every configured replica (still recording the
  replicas being retired, so a crash after the next step loses nothing:
  `crash_during_retirement_keeps_the_retired_evidence`), then overwrites the retired
  replica's state file with a tombstone (`PQAARTRD ‖ keyId`), durably and under its lock,
  and only then writes the smaller replica set; if it cannot, the
  retire fails. Every operation refuses a configured replica holding the tombstone
  (`ReplicaRetired`). Deleting the tombstone only leaves a lost replica, which vouches for
  nothing. So a retired witness can never vouch for a later repair (`review_f2_*`,
  `review3_deleting_a_tombstone_*`), and an original store retired from a copy stops at its
  next operation (Phase 5 G3, now `g3_copy_and_retire_is_refused`).
- **Only the replica itself is retired** (G3 option A, `docs/phase8-g3-design.md`; review
  finding R2, `docs/phase8-r2-design.md`). `--retire-replica DIR` is refused with
  `RetireUnreachable` unless `DIR` exists, and with `RetireNoEvidence` unless it holds this
  key's state file or its tombstone; no replica is written. A replica that cannot be reached
  when it is retired (an unmounted disk, another host) would get no tombstone, and if it came
  back it would be a second store for the seed (`g3u_retiring_unreachable_originals_is_refused`).
  An empty directory at its path, such as the mount point an unmounted disk leaves behind, is
  not the replica: marking it would leave the replica unmarked
  (`r2_retiring_an_empty_mount_point_is_refused`). Make the replica reachable at its path and
  retry. A tombstone counts, so a retire interrupted after its tombstones completes when it
  is repeated.
- **And only its own directory** (review findings R13 and R18, `docs/phase8-r13-r18-design.md`). A stale
  copy of a replica beneath its mount point holds the same files. So the state files record the inode
  of each replica's directory when the store first writes it, and `--retire-replica DIR` is refused
  with `RetireWrongDirectory` for any other directory. The check and the tombstone use one
  handle, so an unmount in between cannot misplace the tombstone.
  - The record never changes while `DIR` is a replica, also not when it is repaired. To retire a
    replica whose directory was destroyed and then repaired in a new one, empty that directory and
    use `--retire-destroyed-replica` (below).
  - A key from an earlier version has no records until this version has opened it with that replica
    configured. Do that once, with every disk mounted, before retiring anything: the first open
    records whatever directory the path then shows.
  - On a file system without stable inode numbers (some network and FUSE ones) plain retires are refused.
- **A destroyed medium takes an explicit statement.** Only if its medium is destroyed, create
  an empty directory at exactly its recorded path (`pqaa status` lists it) and retire it with
  `--retire-destroyed-replica DIR`. The directory must hold nothing of this key (one that does
  is reachable: retire it with `--retire-replica`); the open marks it and warns
  (`RetiredAsDestroyed`). The flag is your statement that no copy of the medium survives
  anywhere: if the original comes back (another host, a disk mounted over the directory), the
  key forks, and no local check can see it (`g3u_recreated_path_is_the_documented_limit`;
  A-ONESTORE).
- **A former primary is never a witness.** State files (format v3) record every replica ever
  recorded as the primary. Such a replica never counts as the surviving witness, whatever it
  is configured as now: it was not covered by A-MONO when it was the primary
  (`review3_former_primary_*`). Every open writes back every former primary that any file
  records; a file without roles (a pre-v3 backup) erases none (`review4_*`). Files of format v1 or v2 record no roles; while any is present,
  no witness counts, so a repair or retire is refused until an ordinary open (nothing missing)
  has rewritten every file as v3 (`review3_v2_files_count_no_witness_until_rewritten`).

A replica being retired that still exists is also read: its state is merged before it is
dropped, so retiring an intact witness never loses what it holds (`review2_a2_*`). Its lock is
taken in the same sorted pass as the configured replicas, so two keys that share directories
cannot deadlock (`review2_a4_*`). A store whose state files are all v1 (no recorded replica
set) never counts a witness as surviving, so it can neither repair a lost replica nor retire
one (`review2_a3_*`).

**Residuals.**
- A replica retired with `--retire-destroyed-replica` (its medium destroyed, above) is
  marked only at the directory now at its path. If the original medium survives, it must never be used again: destroy
  it.
- A former witness whose directory is restored from a backup taken while it was a witness
  has no tombstone. Configured again next to a rolled-back primary whose witness is lost, it
  vouches for a repair, and a leaf is signed twice (`review2_a1_residual_*`, which pins this).
  This violates A-MONO, which covers a witness directory even after it is retired: never
  restore one from a backup.
- Roles are recorded from format v3 on. When a store's files are first rewritten as v3, only
  the current primary is recorded; a directory that was the primary before that is unknown,
  and if it is configured as a witness after being rolled back it could vouch. Do not reuse a
  former primary directory as a witness.
- On Linux, a retired path that is a bind mount of a configured replica shares its lock file;
  the retiring open then blocks on its own lock or marks a live replica (both fail closed). Not
  tested (macOS has no bind mounts).
A whole-host clone of every replica is not detectable locally
(`whole_host_clone_is_indistinguishable_locally`). Moving a key directory needs
`--retire-replica OLD_DIR` once, with `OLD_DIR` still reachable: the open overwrites its state
with a tombstone.

### State machine

`Free → Reserved → Bound(D)`, plus `Burnt`. A leaf is `Burnt` if it is below `next` but
neither reserved nor bound: lost to a crash, skipped by chain sync, or given up through
`burn_reserved`. Nothing goes back to `Free`. `Bound(D)` never changes.

| Call | Precondition | Effect (durable on all replicas before return) |
|---|---|---|
| `reserve()` | `next < capacity − reservedTail` | `reserved += {next}`, `next += 1`, returns the leaf |
| `reserve_for_rotation()` | `next < capacity` | same, and may use the tail |
| `bind(n, D)` | `n` Reserved, or already `Bound(D)` (idempotent) | `Bound(D)` |
| `sign(n, D)` | `n` is `Bound(D)` in the merged and repaired state | deterministic signature. No state change. Self-verified before release |
| `sync_with_chain(m, s)` | `m < capacity`; `s` is the number of free and reserved leaves this burns (`SyncBurnsLeaves` otherwise, no leaf burnt) | `next := max(next, m+1)`; reserved leaves `≤ m` become Burnt |
| `burn_reserved()` | none | every Reserved leaf becomes Burnt |
| `frame_sign_with_n0(n, n₀?, s, D)` | frame key. A given `n₀` must equal the key's (`StartNonceMismatch`); a first-signature key without one is refused until bound (`StartNonceUnbound`), and its first signature records `n₀` in the same durable write as the leaf. `s` must be the number of whole windows with no used leaf that a new leaf skips (`WindowsSkipped` otherwise, nothing written). Then as `frame_sign` | as `frame_sign` |
| `frame_sign(n, D)` | frame key; `n`'s window `[lo, hi)` inside the tree; a new leaf skips no whole unused window (`s` = 0) | a leaf of `[lo, hi)` already `Bound(D)` is signed again (no state change). Otherwise `next := max(next, lo)`, then if `next < hi`: `Bound(D)` on `next`, `next += 1`, in one durable write, then sign. Else `NonceWindowExhausted` |
| `frame_sign_fitted(n, n₀?, s, fit)` | as `frame_sign_with_n0` | as `frame_sign`, with the digest `fit` gives for the leaf. Used by `claim-sign` |
| `frame_sync(a, s)` | frame key; `s` is the number of whole windows with no used leaf that this burns (`WindowsSkipped` otherwise, nothing written) | `next := max(next, min(K·(a − n₀), capacity))`; reserved leaves below become Burnt |

### Frame-transaction keys (EIP-8141)

`keygen --frame-k K [--frame-n0 N₀ | --frame-n0-at-first-signature]` makes a key for **one** `(chainId, sender)` whose
account checks `K·(n − n₀) ≤ q < K·(n − n₀ + 1)` for the transaction nonce `n`
(`frame/PqaaFrameAccount.yul`). Such a key has no rotation reserve and is used only through
`frame-sign` and `frame-sync`. `reserve`, `sign` and `sync` refuse it, and the frame commands
refuse other keys (`WrongPurpose`). One tree serves one purpose
(docs/stateful-signer-security.md, M3).

The window chooses only **which** leaf `next` jumps to. Nothing else changes: leaves are
still handed out only at `next`, `next` only grows, and the binding is durable on every
replica before the signature exists. So a wrong nonce, a reorged nonce, an unfinalised
`frame-sync` or an edited `K` or `n₀` in `key.json` cannot reuse a leaf. They can only burn
leaves or produce a signature the account rejects.

- **Skipped windows.** A new leaf burns every free leaf before its window, and `frame-sync
  --account-nonce` every free leaf before the account's. `frame-sign`, `claim-sign` and
  `frame-sync` refuse to skip whole windows with no used leaf unless `--skip-windows N` gives
  their exact number. The error gives the windows and leaves that would burn, and a refusal
  writes nothing. Consecutive nonces and signing a digest again need no option. An account
  deployed with `n₀ = 0` starts at nonce 1, so its first signature takes `--skip-windows 1`.
  A sync after signing every nonce needs none. For a recovery key, see `--skip-leaves` below.
- **Fee bumps.** Each new variant of nonce `n` (a different signature hash) takes the next
  leaf of the window: at most `K` variants. The next one gets `NonceWindowExhausted`, before
  any leaf is used.
- **Retries and retransmission.** The same hash for the same nonce re-signs its leaf. The
  signature is identical (deterministic `C`) and no leaf is used (`"reused": true`).
- **Out of order.** After nonce `n + 2` is signed, a *new* variant for `n` is refused (its
  window is below `next`). Variants already signed for `n` can still be retransmitted, for
  example after a reorg.
- `frame-sign --tx` computes the canonical EIP-8141 signature hash
  (`keccak256(0x06 ‖ rlp(tx))`, with each empty-`msg` signature replaced by its length). It
  refuses, before using a leaf, a transaction with no empty-`msg` entry of this key's
  signature length. `frame-hash` prints the hash only. The transaction JSON is the format of
  `tests/data/frame_sighash.json`.
- `--strategy b` signs the fee-agnostic digest of `frame/STRATEGY_B.md` (for
  `frame/yul/PqaaFrameAccountB.yul`) instead of the canonical hash. It refuses, before using a
  leaf, a transaction whose VERIFY frame does not carry a 32-byte fee cap, or whose `maxFee` is
  above the cap, or whose cap equals the recovery tag (`PqaaFrameAccountRB` routes that to its
  recovery path). Fee variants share one digest, so they re-sign one leaf (`"reused": true`).
- Sync with a **final** account nonce: a reorg can bring back a nonce whose window a sync
  burnt, and the signer will then refuse new variants for it.

### Recovery keys (rotation)

`keygen --recovery` makes the recovery key of `frame/yul/PqaaFrameAccountR.yul`
(`frame/ROTATION.md`). The account admits any recovery leaf at or above its **recovery floor**
(storage slot 5), and a rotation raises the floor past the leaf it used. There is no fixed
window per rotation, so an attacker racing rotations with the operational key cannot exhaust
one. `key.json` records `"windowBy": "recoveryFloor"`. A key without the field is a nonce key,
as written before recovery keys existed.

- `frame-sign --recovery-floor F` signs with a recovery key (`recovery_sign`), with the same
  allocation as `frame_sign` over the window `[F, capacity)`: a durable bind before the
  signature, re-signing an identical digest bound at or above `F`, `next` raised to `F` first.
  It signs the rotation's recovery digest `Drec` (`FrameTx::recovery_digest`, Phase 8 G5
  option 3, `frame/ROTATION.md`), for the account's slot 0 given as `--retiring-key`. `Drec`
  has no nonce or fees, so the same rotation sent again at another nonce or fee (a lost race,
  a re-bid) is the same digest, and the store returns the leaf and bytes it already bound
  (`reused`). It refuses, before using a leaf, anything the account would refuse that the
  signer can see (`FrameTx::check_rotation` with a `RotationContext`: `--retiring-key`, `F` and
  its own key; review finding R1, `docs/phase8-r1-design.md`):
  - the shape: frame 0 a VERIFY frame on the sender whose data is `RECOVERY_TAG ‖ cap` (64
    bytes; the 32-byte form of before is refused) with `maxFee ≤ cap`, optionally a sponsor's
    VERIFY frame on another account, as the last frame a SENDER frame on the sender calling
    `rotate` with 68 bytes and value 0, and no `ARBITRARY` entry after entry 0;
  - the new key: `lmsType` 5..9, `otsType` 1..4, low 8 bytes zero, a non-zero root, and an `I`
    other than the retiring key's and the recovery key's;
  - the rotate frame's gas: execution ≥ 58,000 and state gas ≥ 97,920 × (2 + [F = 0]). The
    account needs one slot less once its n0 is non-zero, which the signer cannot see; unused
    state gas is refunded, so the extra slot is escrow, not a fee;
  - approval: frame 0's flags are 3 with no sponsor and 2 with one, the sponsor's allow
    payment, and no frame has `ATOMIC_BATCH`;
  - `--retiring-key` must have the key layout (R5), and `--n0` is refused (R6);
  - frame 0's execution gas: at least what the VERIFY uses for the signature it is about to make
    (`FrameTx::recovery_verify_gas`, review finding R20). It is checked once the leaf is known
    and before it is bound, and the refusal names an amount that is always enough
    (`frame/ROTATION.md` has a table).

  Not seen, so not checked: the account's retired trees, whether `--retiring-key` really is
  its slot 0, the sponsor's code and balance, and the account's balance. Each wastes that
  rotation's leaf. An EIP-7702-delegated account is out of scope (review finding R4; A-GAS in
  `docs/threat-model.md`): the accounts are deployed as contracts only. There is no `--sig-hash`
  form: a raw hash cannot be checked against the rotation. Tests:
  `tests/frame_recovery_digest.rs` (`Drec` against `frame/recovery_digest.py`'s vectors, and
  the CLI re-signing leaf 0 at 32 further nonces) and `tests/phase8_r1_signer_gap.rs` (every
  rotation of `tests/data/phase8_r1_rotations.json`, with its verdict on EELS against R and RB).
- `frame-sign --tx` with an operational key refuses a transaction whose VERIFY frame on the
  sender carries `RECOVERY_TAG ‖ cap` (64 bytes): R and RB send it to the recovery path, where an
  operational signature never verifies (review finding R7).
- The recovery output names what the signature authorises, as `Drec` commits to it: `chainId`,
  `sender` (the account), `cap`, `newKey` and `newRoot` (compare them with `frame-rotate-data`
  of the new key), and `sponsor` (`null` without one), beside the floor, the retiring key, the
  nonce, `Drec`, the leaf and the signature. Review finding R12, `docs/phase8-r8-r12-notes.md`.
- `frame-sync --recovery-floor F` burns the leaves below `F` (`recovery_sync`).
- A recovery key has no windows, so `frame-sign` and `frame-sync` refuse a floor that burns any
  unused leaf unless `--skip-leaves N` gives their exact number (`LeavesSkipped`, nothing
  written). A key that signed every rotation of its account is already at or above the floor,
  and needs no option. If it asks for one, check the floor (slot 5) with another source.
- A recovery key refuses `frame-sign` without `--recovery-floor`, `frame-sync
  --account-nonce`, `reserve`, `sign` and `sync`. An operational frame key refuses
  `--recovery-floor` (`WrongPurpose`).
- `frame-rotate-data --dir NEW` prints the `rotate(bytes32,bytes32)` call that installs the
  operational key `NEW`. Generate `NEW` with `--frame-n0-at-first-signature`: the rotation can
  land at another nonce than planned (a lost race, a reorg, and under G5 option 3 any nonce),
  so `n₀` is bound by `NEW`'s first `frame-sign --tx T --rotated-log FILE` (G4, fixed in
  Phase 8 by G4-a; `frame/ROTATION.md`). `FILE` is the rotation's `Rotated` log, or its receipt
  as `eth_getTransactionReceipt` returns it, from a final block. Before any leaf is used, the
  signer requires exactly one `Rotated` log naming `NEW`'s key word and root, from `T`'s
  sender, and binds `n₀` to its `n0` topic (review finding R3, `docs/phase8-r3-design.md`). A
  bare `--n0` never binds: on an unbound key it is refused; on a bound key it, like
  `--rotated-log`, is checked against `n₀`. Binding also needs `--finalized-block N`, the number of a
  finalized block, and `--rotation-block B`, the block the chain then has at the log's height
  (`eth_getBlockByNumber`, fetched after `N`): `B`'s number and hash must be the log's, and the
  height at most `N` (review finding R14). The signer is offline, so it trusts both.
  `frame-rotate-data` refuses a key whose `n₀` keygen fixed at 0, and warns for any other fixed `n₀` (R17). Tests:
  `tests/phase8_r3_wrong_n0.rs`, `tests/phase8_r14_r17.rs`.

Editing `windowBy` or `K` in `key.json` cannot reuse a leaf, for the same reason as an edited
`K` or `n₀`: `next` only grows.

### Exact durability and locking protocol

Every operation (`open`, `reserve`, `bind`, `sign`, `status`, …) runs this sequence. No
state is cached between calls.

1. Take the in-process mutex. This serialises threads that share one `KeyStore`.
2. Take an exclusive `File::lock` (`flock`) on `.pqaa.lock` in **every** replica, in
   sorted path order so no two processes can deadlock. Every call opens a new
   descriptor, so separate handles in one process also exclude each other.
3. Read and decode every replica's state file. Strict checks: checksum, key id, sorted
   and disjoint sets, everything below `next`, `next ≤ capacity`. A corrupt file is an
   error (`Corrupt`). If no replica has a state file, the call fails with `StateMissing`
   and the store refuses to restart from leaf 0. If some replicas have one and others do
   not, the call fails with `ReplicaStateMissing` and writes no state file, unless the
   store was opened naming each of them for repair (see "Missing state files" below).
4. Merge (spec §7.3):
   - `next = max(next_r)`.
   - `burnt = ⋃ burnt_r` (v4): a leaf any replica records as burnt by the G1 repair is
     burnt, whatever another replica binds it to.
   - `bound = ⋃ bound_r`, without burnt leaves. Two different digests for one leaf →
     `Equivocation`, and every operation, including `sign`, is refused, unless the open
     names `burn_equivocating_leaves` (`--burn-equivocating-leaves`): see "Equivocation".
   - A leaf is Reserved iff every replica reserves it and no replica binds it. A leaf one
     replica reserves and another has Free or Burnt is burnt: that replica may have been
     rolled back past a binding the others never saw, so binding the leaf to another
     digest could meet that binding again (TLC `KSS_AMONO_Adopt`; test
     `ambiguous_reservation_is_burnt_after_a_rollback`). Since Phase 4; before, such a leaf
     stayed Reserved. The cost: a reservation that was returned to a caller is burnt if a
     replica is later rolled back below it, and the caller learns it only when `bind`
     fails with `NotReserved { Burnt }`, and reserves again. The rule cannot see a restore
     to a backup that agrees with the other replicas on the leaf (both `Reserved`); see
     "Equivocation".
5. If any replica differs from the merged state, report the difference and rewrite every
   replica from the merged state (**repair before acting**):
   - `RollbackDetected` if `next` differs, or a state file was missing and is being
     repaired.
   - `ReplicasRepaired` otherwise.
6. Apply the transition. If the state changed, write it to every replica in order.
7. Each replica write is `durable_write`: write `state-….bin.tmp` → `fsync(file)` →
   `rename` over `state-….bin` → `fsync(directory)`. The call returns only after all
   replicas are done. Any I/O error aborts it.
8. `sign` computes and self-verifies the signature only after steps 1–7 succeeded. By
   then the binding is durable in every replica.

### Signing context

A signature is a function of the seed, `I`, the leaf, the digest and how each step is
computed: the LM-OTS private keys, the randomiser `C`, the encoding, and what is signed for
the bound digest. Regenerating a bound leaf's signature after an upgrade that changed one of
them would release a second value for that leaf (AP2 condition 5), or sign a second message
with it. So `key.json` (version 2) records them, with a known answer:

```json
"context": {
  "keyDerivation": "rfc8554-appendix-a",
  "randomiser": "pqaa-seed-fffd-v1",
  "encoding": "rfc8554-hss-l1",
  "message": "digest32-raw",
  "knownAnswer": "0x…"
}
```

The four identifiers are labels the implementation declares. The known answer is computed:
SHA-256 of an LM-OTS signature and public key at leaf 1 under a fixed **public** test seed,
with the key's types (`lms::PrivateKey::context_known_answer`). Every open recomputes it with
the running code and compares the whole context, before the tree cache, any lock, any state
read or any write, and refuses a difference with `UnsupportedContext`. So a changed key
derivation, chain function, randomiser, message hash or LM-OTS encoding is refused even if
its label was not changed. The LMS and HSS framing and the message mapping are covered by
their labels only, and by the committed test vectors (`tests/vectors_cli.rs`), which fail on
any change of the bytes. A version 1 `key.json` records no context and is refused: its key
must be replaced (there is no migration). A version 2 file with the context missing or
malformed is `Corrupt`.

The types, `I` and the key id were already recorded and checked at open. The seed is tied to
the public key leaf by leaf: before generating anything with leaf `q`, `sign` recomputes `q`'s
leaf node from the seed and compares it with the tree, which the root authenticates
(`KeyMismatch` otherwise). Without it, a seed file swapped for another with the same types
and `I` would produce a signature under other secrets that only the self-check rejects, after
it was generated. Tests: `signing_context_is_recorded_and_checked`,
`foreign_seed_is_refused_before_signing`.

Two deviations from the Phase 2 acceptance: `key.json` is not authenticated with the key (a
tampered context can only make open refuse, never select another derivation), and a key with
an unsupported context is refused as a whole instead of having its bound leaves burnt.

### Equivocation

`Equivocation` means two replicas bind one leaf to different digests. It does not by itself
show that A-MONO failed. The merge rule burns a leaf the replicas disagree on, but it cannot
see this sequence, in which the witness is never rolled back:

1. A leaf is reserved, and its binding to `D1` reaches the primary only (a crash).
2. The primary is restored to a backup taken after the reservation: it agrees with the
   witness that the leaf is `Reserved`.
3. The leaf is bound to `D2` and signed.
4. A later backup of the primary, with `D1`, comes back.

Nothing was generated for `D1`, so AP2 holds, but open now reports Equivocation (test
`rollback_to_an_agreeing_backup_still_equivocates`). Writing the witnesses before the primary
would close this case when a witness is the replica that is never rolled back. It is now
modelled, with one witness and at small bounds (`tla/README.md` §15, `KeyStoreWF.tla`), but it
is not implemented. Equivocation can also come from a rollback of
every replica or an edited state file. The store refuses every operation until an open
burns the equivocating leaves (below). Do not edit a state file to keep one of the digests:
if the other digest's signature was released, the kept one would make a second value for
the leaf.

What to do:
1. Stop using the key and keep every replica directory unchanged, as evidence.
2. Find out which replica was restored or changed, and when. The error names the leaf and both
   digests.
3. Burn the equivocating leaves: `pqaa status --dir D --burn-equivocating-leaves` (Rust:
   `OpenOptions::burn_equivocating_leaves`). Every leaf two replicas bind to different digests
   is burnt on every replica before the command returns, and the output names each with both
   digests (`EquivocatingLeavesBurnt`). Nothing else changes, and nothing is signed. A burnt
   leaf is recorded in the state file (v4) and stays burnt in every later merge, even if a
   backup that binds it comes back (`tla/KeyStoreG1.tla` shows that without this a later
   merge brings a digest back and the leaf is signed twice, `G1_Bug_BurnNotSticky_C3`). The
   burn needs the same surviving witness as a repair (`NoSurvivingWitness`). It is opt-in:
   without the flag the store keeps refusing.
4. The burn releases no new value, but it cannot undo the past: if both digests of a leaf
   were signed (a rollback of every replica, an edited file), that leaf's one-time key was
   used twice and a forger may use it. For a **recovery key** (Phase 5 review G1), sign the
   next rotation, which takes a leaf above the burnt ones; once it lands, the account's
   recovery floor passes them. For an **operational key**, rotate with the recovery key
   (`frame/ROTATION.md`). An ERC-1271 master key's `Rotate` is signed by this same store, and
   is available again after the burn.
5. Until the cause is known, treat the store's consumption record with suspicion: the burn
   relies on the witness never having been rolled back (A-MONO). After the burn, a replica
   that comes back binding a burnt leaf is named in a `BurntLeafBound` warning, with the
   leaf, the digest and the replica: the leaf stays burnt and the binding is dropped when the
   replica is rewritten. Every such digest, and the pair the burn named, is first recorded in
   `burnt-<keyId>.jsonl` on every replica, and `status` lists them as `burntLeafDigests` (review
   finding R15). A digest other than the two the
   burn named is evidence that the leaf may have signed it too; keep that replica's backups
   (review finding R8, `docs/phase8-r8-r12-notes.md`).

### Missing state files

A reachable replica without a state file, next to replicas that have one, is either a wiped
replica or a witness that was just added. The store refuses (`ReplicaStateMissing`) on every
operation, on an open handle as well as on open, until an open names it for repair.

**What can be repaired (Phase 8, R2).** A replica the state files record (it was written to
and has lost its state file since) is repaired only if a recorded **witness** still has its
state file. Witnesses are never rolled back (A-MONO), so the merge then holds every
acknowledged consumption. If only the primary has a state file, the store refuses with
`NoSurvivingWitness`, with or without the repair option. Nothing local can show that the
primary was not rolled back, and comparing its `next` with the chain does not help: the chain
shows only signatures that were included, not a frame fee variant for a nonce that has not
advanced, an ERC-1271 signature a relayer still holds, or a recovery leaf spent in a lost race.
Until R2 the repair accepted that comparison, and every one of those cases signed a leaf twice
(Phase 5 G2 and Phase 8 G2b; the regression tests are in `tests/phase5_open_findings.rs` and
`tests/phase8_g2_generalisation.rs`). A witness just added is not recorded yet, so it is
initialised from the replicas present, as before (`a_single_replica_key_can_be_given_a_witness`).

**After `NoSurvivingWitness`, the key must not sign again.** Keep the directories as evidence.
Move an operational key's account to a new key: a frame account rotates with its recovery key
(`frame/ROTATION.md`). A **recovery** key in this state is lost: the recovery tree cannot be
replaced on chain (the same consequence as Phase 5 G1). With one witness, losing it costs the
key. Give recovery keys at least two witnesses on independent failure domains: then one may be
lost and is repaired from the other.

To repair, open once naming each missing replica:
`OpenOptions { repair_missing_replicas: vec![dir] }` (`KeyStore::open_with`), or
`pqaa status --repair-missing-replica DIR` (or `sync`, which also raises `next` to the
on-chain nonce). That open rewrites the named replicas from the merge and reports
`RollbackDetected`. The option lasts for that open only. A missing replica that is not
named is still refused, so adding a witness (`--witness W2 --repair-missing-replica W2`)
cannot also repair a wiped one. `pubkey`, `reserve` and `sign` do not take the flag, so a
repair is never in the same call that hands out a leaf or a signature. A crash during the
repair loses nothing: the open is repeated (`crash_during_repair_of_a_missing_replica`).

**Residual.** A key that was given its first witness after keygen (`--witness W
--repair-missing-replica W`) records that witness from then on. A backup of the primary taken
*before* that migration does not record it, so if that backup is restored and the witness is
lost, the witness looks newly added and the repair is allowed. Before the migration the key had
no witness, so A-MONO never covered it; delete such backups after migrating.

Repair-before-acting (step 5) is required, not cosmetic. Without it, `sign` could release
a signature whose binding reached only the primary because a crash interrupted the
replicated write. If that replica were later rolled back, the leaf could be re-bound.
The crash test catches this (see "Sabotage checks" below).

## Threat model and assumptions

- **A-MONO [ASSUMPTION]: every witness is never rolled back; a witness may be lost; a directory that was ever configured as a witness (written to or not) is never restored from a backup, even after it is retired** (amended in Phase 8; it read "at least one replica"). If every replica is
  restored from the same old snapshot, nothing local can detect it. The test
  `amono_all_replicas_rolled_back` demonstrates both halves:
  - Without chain sync, the store hands leaf 2 out again and binds it to a new digest.
  - With `sync_with_chain(2, 1)` (leaf 2 was consumed on-chain), leaf 2 is protected, but
    leaf 3 is still reused. It was signed locally but never consumed on-chain. Chain sync
    closes the gap only for consumed leaves, exactly as spec §7.3 says.
- **Independent media [ASSUMPTION].** Witnesses must live on media that cannot be rolled
  back together with the primary. This is the operator's job; the code cannot check it.
- **`fsync` honesty [ASSUMPTION].** Durability is only as good as the platform's `fsync`
  and directory `fsync`. A disk or hypervisor that acknowledges writes it has not
  persisted breaks the protocol.
- **Rollback warnings are heuristics.** A crash between two replica writes leaves the
  replicas differing on `next`, exactly like a rollback. Both produce `RollbackDetected`,
  and both are handled safely by continuing from the maximum.
- **Chain sync input [ASSUMPTION].** An RPC that reports too *high* a nonce only burns
  leaves (a liveness loss). One that reports too low a nonce has no effect.
- **Out of scope:**
  - Seed confidentiality beyond file mode 0600. The seed file is not encrypted.
  - Memory zeroisation (there is no `zeroize` dependency).
  - Side channels. Chain lengths depend on the message digest, which is public anyway.
  - Malicious local users with write access to the directories.

## What is tested vs assumed

`cargo test --release` runs 180 tests. G1 and G4 are fixed (Phase 8, G1-a and G4-a): their tests are regression tests (`g1_recovery_equivocation_repaired_by_burning_the_leaf`, `g4_rotation_key_binds_n0_at_its_first_signature`, `tests/phase5_open_findings.rs`). G2, G2b and G3 (for reachable originals) are fixed (Phase 8, R2 and R3a): their tests are regression tests (`g3_copy_and_retire_is_refused`, and the review's `review_f1_*`/`review_f2_*`) (`g2_repair_from_a_rolled_back_primary_is_refused`, `tests/phase8_g2_generalisation.rs`, `tests/phase8_review2.rs`, `tests/phase8_review3.rs`, `tests/phase8_review4.rs`), and `residual_backup_from_before_the_first_witness_is_not_detected` and `review2_a1_residual_restored_former_witness_vouches_for_a_repair` pin the documented residuals. Two bound G3 (`tests/phase8_g3_bounds.rs`): a copy that keeps the original witness fails closed, and a whole-host clone cannot be detected locally. Each property test counts
once. The real-process kill tests need a test-only feature and add 4:
`cargo test --release --features crash-points --target-dir target/crash-points --test kill_boundaries` (its own target directory, so that the
pausing build never replaces `target/release/pqaa`).

| Claim | Evidence | Where |
|---|---|---|
| RFC 8554 Test Cases 1 and 2 (HSS, L = 2) verify | [TEST] | `tests/rfc8554.rs` |
| Appendix A keygen reproduces both TC2 public keys from the published SEED/I, and the TC2 auth path | [TEST] | `test_case_2_keygen_from_seed` |
| Every single-bit flip in RFC sig / pub / msg is rejected (one bit per byte, all bytes) | [TEST] | `mutations_fail_case_{1,2}` |
| Structural rejections: L, Nspk, unknown types, type mismatch, q ≥ 2^h, trailing, truncated | [TEST] | `structural_rejections`, 27 negative vectors |
| Our signatures (W1/2/4/8 × H5, W4/W8 × H10) verify under hbs-lms; hbs-lms signatures (L = 1, 2; all W) verify under ours with the right index | [TEST] differential | `tests/differential.rs` |
| Both verifiers agree on 600 random corruptions of the RFC vectors | [TEST] differential | `verifiers_agree_on_rfc_vectors_and_corruptions` |
| Random messages and leaves verify; any single bit flip in sig/pub/msg fails (96 cases × 4 W) | [TEST] proptest | `tests/proptest_lms.rs` |
| P1 under crashes: no leaf is ever released for two digests; `next` never falls below an acknowledged value, and every acknowledged leaf is below the recovered `next` and not free (AP1, per leaf); acknowledged bindings and signatures survive; every acknowledged transition is in **every** replica | [TEST] crash injection | `tests/keystore_crash.rs` |
| … at every one of 168 fault points × 6 crash models (lose unsynced, keep all, 4 mixed), 3 replicas | 1008 runs | `crash_at_every_fault_point` |
| … with a second crash at each of the first 14 operations of recovery | 4704 runs | `crash_during_recovery` |
| Keygen into new directories, crashed at each of its 34 fault points or after it returns, × 6 crash models: either `key.json` is lost, or every replica directory and state file survives. The crash model loses a new directory whose parent was not fsynced | 210 runs | `crash_during_keygen`, `sim_new_directory_needs_a_parent_sync` |
| Equivocating replicas → `Equivocation`; open and sign refused | [TEST] | `equivocation_refuses_to_sign` |
| The Phase 3 `KSS_AMONO_Adopt` sequence (a bind on the primary only, a crash, the primary restored to genesis, then its later backup): the ambiguous leaf is burnt, the other digest is never bound, no `Equivocation`; a half-written reservation is burnt. Both fail with the earlier merge rule | [TEST] | `ambiguous_reservation_is_burnt_after_a_rollback`, `half_written_reservation_is_burnt`, `merge_rules` |
| Signing context (AP2 condition 5): keygen records version 2, the four identifiers and the known answer; open refuses version 1 (with or without a context), version 3, no version, another randomiser, another message mapping and another known answer (`UnsupportedContext`), and a missing context, a missing field or an unknown field (`Corrupt`), writing nothing in either replica (contents and modification times); the CLI refuses too | [TEST] | `signing_context_is_recorded_and_checked`, `cli_refuses_an_unsupported_context` |
| A seed file with one SEED bit flipped next to a valid tree cache: open succeeds, `sign` refuses with `KeyMismatch` before generating | [TEST] | `foreign_seed_is_refused_before_signing` |
| The residual of the merge rule: a restore to an agreeing backup still ends in `Equivocation` (documented behaviour, see "Equivocation") | [TEST] | `rollback_to_an_agreeing_backup_still_equivocates` |
| AP2 condition 4: a real `pqaa sign`, `pqaa frame-sign --nonce` and `pqaa frame-sign --recovery-floor` process is SIGKILLed at each of its 9 file-operation boundaries (before the bind's first write, then after each write, fsync, rename and directory fsync on both replicas), just before the signature value is computed, after it is computed and after it is printed. A new process re-requesting the digest returns bytes identical to an uninterrupted twin store. At the pre-generation point the binding is on every replica. On a second store killed at the same point, another digest is refused (or gets another leaf) exactly when some replica already has the binding. SIGKILL keeps writes the kernel accepted, so this covers process death, not power loss (that is `keystore_crash.rs`) | [TEST] real processes | `tests/kill_boundaries.rs` (feature `crash-points`) |
| AP3: `FrameParams::window` equals the window `W` wherever it returns one, and refuses only windows `W` leaves partial or empty, over the Phase 2 boundary set (`n = n0`, last whole window, the one after, `2^64 − 2`, `n < n0`; `K` = 1, 2, 3, 7, `2^h/2`, `2^h − 1`, `2^h`; h = 5..25) and 20,000 random inputs; windows of consecutive nonces are adjacent | [TEST] property | `tests/frame_window.rs` |
| Old primary restored while the witness is newer → `RollbackDetected`, continue from max, no reuse, primary repaired | [TEST] | `rollback_of_primary_is_detected_and_no_leaf_is_reused` |
| All replicas restored → reuse is possible (A-MONO is necessary); chain sync protects only consumed leaves | [TEST] | `amono_all_replicas_rolled_back` |
| 8 threads × 25 reserves, 6 independent handles, and 12 processes × 3 CLI reserves → all leaves unique and contiguous | [TEST] | `threads_…`, `independent_handles_…`, `processes_…` |
| Concurrency and process death together: 12 rounds of 12 concurrent `pqaa frame-sign` processes, one per nonce in each round paused at a signalled boundary (one of the 12 of a fresh request: before and after each of its 8 file operations, `generating`, `generated`, `released`) and SIGKILLed there, every killed digest asked again. No kill depends on a sleep or the host's speed: the highest nonce's target is killed at every one of the 12 boundaries (asserted). No leaf signs two digests, every signature verifies with an in-window leaf `Bound` to its digest, including one printed before a kill at `released`, and a repeat returns the same leaf and bytes. About half of the ~160 requests are refused because a later nonce signed first burns earlier windows (liveness). A mutant without the inter-process lock fails, through racing state-file writes | [TEST] real processes | `processes_frame_sign_under_kills` in `tests/kill_boundaries.rs` (feature `crash-points`) |
| Exhaustion reserve: normal reserves stop at `capacity − 1`; only rotation gets the last leaf | [TEST] | `exhaustion_reserve` |
| EIP-712 encoder matches the EIP-712 specification's `Mail` example (domain separator, struct hash, digest) | [TEST] KAT | `eip712::tests` |
| Committed `rust-lms.json` equals the generator's output; CLI `digest` matches the KATs | [TEST] | `tests/vectors_cli.rs` |
| `rust-lms.json` against **Solidity**: 28 positive sigs pass `LmsVerifier.verifySingleLevel`, 27 negatives fail `verifyHss`, all EIP-712 KATs equal `PQAuthorityAccount.hashTypedData`/`domainSeparator` (2 domains), FFI end-to-end `keygen → digest execute → reserve/sign → execute` succeeds and replay reverts | [TEST] CI | `contracts/test/RustXCheck.t.sol` (see below) |
| EIP-8141 signature hash equals EELS `compute_frame_signature_hash` (`eips/bogota/eip-8141` @ 52ca492) on 11 transactions: PQAA shapes, elided lengths 0/127/128/255/256, explicit `msg`, an EOA-sponsored rotation with an elided secp256k1 entry, max values, many frames, blobs; each of 14 field changes changes the hash | [TEST] differential | `tests/frame_sighash.rs` (vectors: `frame/sighash_vectors.py`) |
| Strategy B digest (`FrameTx::fee_agnostic_digest`) (v2) equals the Python reference `frame/strategy_b.py` on 20 vectors (other modes and flags, explicit-`msg` entries, blobs, maximum values, 8 frames, secp256k1 and P256 entries); 18 field changes each change it, fee changes do not; a protocol-validated entry's signer, `msg` and scheme change it, its bytes do not; 8 entries the protocol would refuse are refused with the reference's error | [TEST] differential | `tests/frame_strategy_b.rs` (vectors: `frame/strategy_b_vectors.py`) |
| Frame keys: leaves only in the nonce's window; `K` variants then refusal; retry re-signs with identical bytes and no new leaf; skip ahead burns, never reuses; sync burns only dead windows; `n₀`, range, purpose refusals; params survive reopen; rollback of the primary detected | [TEST] | `tests/frame_keystore.rs` |
| Frame keys: `key.json` edited to 5 other `(K, n₀)` values, then signing nonces 0..5 under each: no leaf twice | [TEST] | `tampered_params_never_reuse` |
| Frame keys: 8 threads, each with its own store handle, sign 6 variants over 3 nonces: no leaf twice, every leaf in its window | [TEST] | `concurrent_signers_never_share_a_leaf` |
| Frame keys under crashes: a script of retries, skips, refusals and syncs crashed at each of 56 fault points × 5 crash models: no leaf released for two digests, released signatures re-sign identically, `next` never below an acknowledged value | 280 runs | `frame_keystore::crash_at_every_fault_point` |
| Recovery keys: leaves only at or above the floor, retry re-signs, a digest bound below the floor gets a new leaf, a raised floor burns, sync burns below the floor, the tree's last leaf then `RecoveryExhausted`; one purpose per key in both directions; `windowBy` survives reopen and defaults to nonce for old `key.json`; `key.json` edited between nonce windows and the floor and `K` values: no leaf twice; `rotate` data layout; the rotation shape, with and without a sponsor, is accepted and 16 other shapes refused (value on `rotate`, a frame after `rotate` or before the recovery VERIFY, a middle frame on the account or in SENDER mode, two sponsors, …) | [TEST] | `tests/frame_rotation.rs`, `frame::tests::window_by_defaults_to_nonce`, `rotation_constants` |
| Frame keys end to end: `pqaa frame-sign` signs transactions EELS includes; fee variants, refusals, retransmission after a reorg, `frame-sync`; strategy B: four fee variants on one leaf, an over-cap `maxFee` refused; rotation: operational, recovery and new keys from `pqaa`, in one EELS block, the purpose refusals, a sponsored rotation of a drained account, and an EOA-sponsored rotation and transaction (`frame-hash` covering the EOA's secp256k1 entry) | [TEST] run by hand | `frame/rust_signer_e2e.py` → `frame/results/rust-signer-e2e.json` |
| `fsync` and rename atomicity of the real FS; A-MONO; independent media | [ASSUMPTION] | |
| The `SimFs` crash model is faithful. It models per-directory durability of renames and new subdirectories, and per-inode durability of data. There are no torn writes within an fsynced file | [ASSUMPTION] | `src/vfs.rs` |

**Sabotage checks.** I broke the implementation four ways to confirm the crash test is
sensitive, and it failed every time:
1. skipping the directory `fsync`;
2. merging with `min(next)`;
3. writing only the primary;
4. not repairing diverged replicas before acting.

The fourth was caught only after adding the per-replica assertion. Before that, the test
would have missed it.

Two sabotaged frame allocators also fail the frame tests:
1. a window-relative allocator that ignores `next` (4 tests fail);
2. one that signs before the binding is durable (the concurrency test fails).

Phase 4 mutations, each made by hand in `rust/`, run, then reverted:

| Mutation | Command | Result |
|---|---|---|
| `merge` keeps a leaf reserved unless some replica has it burnt (the rule before Phase 4) | `cargo test --release --test keystore -- ambiguous half_written` | both fail (`merge_rules` fails too) |
| `window_sign` generates (`sign_hss` on `max(next, lo)`) before its binding transaction | the kill test command | `frame_sign_…` and `recovery_sign_…` fail: "killed generating: binding not durable"; `sign_…` passes (not on that path) |
| `C` mixed with the process id (`randomiser`: `c[0] ^= std::process::id() as u8`) | the kill test command | all kill tests fail: "re-request differs" |
| `D_RAND = 0xFFFC` with the labels unchanged, binary built after a key was made and signed with the unmodified one | `pqaa sign` on that key with the new binary | refused: `unsupported signing context` (the known answer differs) |
| Phase 8 R2: the surviving-witness condition removed (`if false && !lost.is_empty() …` in `transact_inner`) | `cargo test --release --no-fail-fast` | 9 fail: the 4 changed `keystore.rs` tests, `crash_during_repair_of_a_missing_replica`, `g2_repair_from_a_rolled_back_primary_is_refused`, `an_open_handle_refuses_once_the_witness_is_lost` and both `h_g2b_*` |
| Phase 8 review F1: the retire guard removed (`if false && !retire.is_empty() …`) | `cargo test --release --no-fail-fast` | 5 fail: `cli_retires_a_dropped_replica`, `retiring_the_only_witness_is_refused_even_with_the_opt_in`, `g3_copy_and_retire_is_refused`, both `review_f1_*` |
| Phase 8 R3a: retired replicas never marked (tombstone not written) | `cargo test --release --no-fail-fast` | 6 fail: `a_witness_can_be_retired_while_another_survives`, `cli_retires_a_dropped_replica`, `crash_during_retirement_of_a_witness`, `g3_copy_and_retire_is_refused`, `review_f2_*`, `copy_instead_of_move_with_shared_witness_fails_closed` |
| Second review A2: a retired replica's state not merged | `cargo test --release --no-fail-fast --test phase8_review2` | `review2_a2_*` fails |
| Second review A3: v1-only stores count a present witness as surviving | same | `review2_a3_*` fails |
| Second review A4: the retired directory locked after the sorted pass | same | `review2_a4_*` fails (timeout: deadlock) |
| Fourth review: retire writes tombstones before persisting the merge | `cargo test --release --no-fail-fast` | `crash_during_retirement_keeps_the_retired_evidence` fails |
| Fourth review: a file without roles erases the recorded primaries | same | both `review4_pre_v3_*` and `review4_former_primary_*` fail |
| Third review: a former primary counts as a surviving witness | `cargo test --release --no-fail-fast` | both `review3_former_primary_*` fail |
| Third review: roles not required (v2 files count a witness) | same | `review3_v2_files_count_no_witness_until_rewritten` fails |
| Third review: no tombstone written on retire | same | 8 fail, including `review3_deleting_a_tombstone_*`, `review_f2_*`, `g3_copy_and_retire_is_refused`, `crash_during_retirement_of_a_witness` |
| Phase 8 R2: every missing replica counted as recorded (`lost = missing.clone()`), so a witness just added cannot be initialised | `cargo test --release --no-fail-fast` | 3 fail: `adding_a_witness_does_not_repair_a_wiped_one`, `a_single_replica_key_can_be_given_a_witness`, `cli_status_reports_the_opt_in` |
| `sign` without the `leaf_matches` check | `cargo test --release --test keystore foreign_seed` | fails |
| `FrameParams::window`: capacity bound `+ 1`; `lo` offset by `nonce >> 63`; `hi = lo + min(K, 3)` | `cargo test --release --test frame_window` | each fails |
| `FrameParams::window` admits `n = n0 − 1` | as above | passes: equivalent in a release build (the subtraction wraps out of the tree) |

**Solidity cross-check.** `contracts/test/RustXCheck.t.sol` is a Foundry test that was run
against `contracts/` at `10e702d`, with forge 1.10.1, solc 0.8.30, and `FOUNDRY_PROFILE=ffi`. It
passed 4 of 4. It now lives in `contracts/test/`, and CI runs it: the contracts job runs the
vector tests (`testLmsPositive`, `testLmsNegative`, `testEip712Kats`), and the end-to-end job
builds the release binary and runs `testFfiEndToEnd` (`PQAA_FFI=true forge test --profile ffi
--match-test Ffi`). Without `PQAA_FFI` the end-to-end test skips.

## Performance (measured)

The tables below are from an earlier Linux machine and predate Phase 4. Phase 6 measured the
current code on another machine (Apple M5 Pro, APFS, where each durable write uses
`F_FULLFSYNC`), including cost against key history, replica count, crash cost and out-of-order
nonces: [`docs/phase6-measurements.md`](../docs/phase6-measurements.md). Its main result is not
visible in these tables: every signature rewrites the whole state file, so cost grows with the
number of signatures already made (an H20 key ends near 0.9 s per signature).

Machine: Cloudroom cloud sandbox, 4 vCPU AMD EPYC with SHA-NI, 7 GB RAM, ext4 on a
virtual disk. Release build, `cargo run --release --example bench -- <H> W4 200`. The
primary and one witness sit on the same ext4 volume, so one state transition costs 4
`fsync`s (file + directory × 2 replicas).

| Parameter set | Keygen (4 threads, incl. durable writes) | Open (load + check cache) | Tree cache |
|---|---|---|---|
| H10 / W4 | 0.02 s | < 1 ms | 64 KiB |
| H15 / W4 | 0.43 s | 6 ms | 2 MiB |
| H20 / W4 | 13.5 s | 180 ms | 64 MiB |
| H25 / W4 | **not measured**; extrapolated ≈ 32 × H20 ≈ 7–8 min | ≈ 6 s | 2 GiB (and 2 GiB RAM) |

| Operation (H20/W4, 200 iterations) | mean | p50 | p99 |
|---|---|---|---|
| `reserve` (2 replicas, 4 fsyncs) | 2.57 ms | 2.55 ms | 3.31 ms |
| `bind` (2 replicas, 4 fsyncs) | 2.55 ms | 2.53 ms | 3.48 ms |
| `sign` (lock + reload + LM-OTS + self-verify) | 0.12 ms | 0.11 ms | 0.58 ms |
| reserve + bind + sign | **5.24 ms** | 5.18 ms | 7.25 ms |
| verify | 0.026 ms | 0.026 ms | 0.061 ms |

H10 and H15 give the same per-operation latencies within noise (5.4 ms and 5.2 ms per
reserve + bind + sign). Through the CLI, each call is a new process that loads the tree
cache. That costs about 7 ms per call at H10 and about 190 ms at H20, dominated by the
64 MiB cache load and check. A long-running signer should keep one `KeyStore` open. The
fsync latency reflects this virtual disk. Expect different numbers on real hardware, and
much larger ones with network-attached witnesses.

## Interpretations of and deviations from the spec

1. **Reserved leaves persist across restarts.** Spec §7.3 says a Reserved leaf with no
   digest "is never signed after restart". Here, reservations are durable state, so the
   CLI's separate `reserve` and `sign` processes work (the requested CLI shape needs
   this). Safety is unchanged: P1 depends only on bind-before-sign and immutable
   bindings. `KeyStore::burn_reserved()` gives the spec's strict behaviour on request,
   e.g. right after `open` in a long-running signer.
2. **Chain sync burns, it does not reserve.** Leaves skipped by `sync_with_chain`, and
   reserved leaves `≤ m`, become Burnt. Making them Reserved would let them be bound.
   `pqaa sync` refuses to burn any unless `--skip-leaves N` gives their exact number, so a wrong
   nonce cannot burn the key. If this store signed for every nonce up to `m`, it burns none and
   needs no option. If it asks for a number and the nonce is right, the store may be behind the
   chain, for example after a restore: sign nothing with it before the sync, or a leaf can be
   signed twice.
3. **Burnt in the merge rule.** Burnt beats Reserved, and Bound beats Burnt. A replica
   with no state file is "all Free" and burns nothing. The store refuses to open if no
   replica has a state file.
4. **Repair before acting.** Diverged replicas are rewritten before any transition and
   before any signature is released. The spec only says "continue from the maximum".
5. **Extra warning.** `ReplicasRepaired` covers replicas that agree on `next` but differ
   otherwise. `RollbackDetected` also fires for a missing state file and for a crash
   between replica writes.
6. **Fail closed on a missing witness.** Spec §7.2 requires writing to all replicas but
   does not say what to do if one is unavailable. Here the operation fails.
7. **Exhaustion reserve for all keys.** The default `reservedTail = 1` applies to every
   key. Use `--reserved-tail 0` for delegate keys, which never sign `Rotate`.

## Spec issues and ambiguities found

- §7.3 "never signed after restart" conflicts with any two-process reserve/sign flow
  (item 1 above). Suggest restating it as policy ("MAY burn") rather than a safety rule.
- §7.3 chain sync should say skipped leaves are **burnt** and reserved leaves ≤ m are
  burnt (item 2). As written, `next := max(…)` alone leaves this open.
- §7.2 does not define behaviour when a witness is unreachable, or whether the witness
  set may change after keygen. Here it may grow (a replica becomes required once written)
  and shrinks only by an explicit retire; §7.3 "Recorded replica set" now says so.
- §7.3 `RollbackDetected` cannot distinguish a rollback from a crash between replica
  writes. Worth stating, so operators do not treat it as proof of tampering.
- §6 `nonce` is `uint256` while the leaf `q` is `u32`, so `nonce ≥ 2^h` can never verify.
  This is harmless but could be stated.
- Not a spec issue, but relevant to the differential evidence: **hbs-lms 0.1.1 accepts
  trailing bytes** after both the signature and the public key, and **panics** instead of
  returning an error on several malformed inputs (unknown LM-OTS code, truncations). Both
  violate spec §3.2 rule 1. The tests pin these deviations, so the differential claim is
  exact.

## Limitations

- Every state transition rewrites the whole state file. Its size is O(#bound) at 36
  bytes per signature: about 36 MiB if every leaf of an H20 key has been signed. That is
  fine for research-scale keys; a production signer would use an append-only log with
  the same fsync discipline.
- H25 needs about 2 GiB of RAM and 2 GiB of cache, and keygen takes minutes.
- No HSS signing (L > 1), by design; the account accepts only L = 1 (spec §8.8).
