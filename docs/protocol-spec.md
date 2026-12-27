# PQAA Protocol Specification (v0.1, draft)

Status: draft for review. Every normative statement here is mirrored by a check in
`contracts/src`, `rust/`, or `tla/`. The evidence for each one is listed in
[assurance-ledger.md](assurance-ledger.md).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Layers and the one thing each layer owns

| Layer | Owner in PQAA | Existing standard reused |
|---|---|---|
| Identity | ENS name → account address | ENS / ERC-137 (via ERC-8107) |
| Trust | Web-of-trust edges between names | ERC-8107 (unchanged) |
| Coordination | Multi-party intents and acceptances | ERC-8001 (unchanged) |
| Authentication | Proving that a key signed a message | RFC 8554 LMS (NIST SP 800-208) |
| Authorisation | Which key may do what, how often, until when | **PQAA account (this spec)** |
| Execution | Performing the authorised call | The PQAA account / ERC-4337 / EIP-8141 |

PQAA adds no identity, trust or coordination semantics. It is an **ERC-1271 smart
account** whose signers use hash-based post-quantum keys and whose authority is
explicit, bounded, revocable and single-use. ERC-8001 and ERC-8107 already accept
ERC-1271 signers, so a PQAA account can take part in both without changing either.

## 2. Notation

- `H` = SHA-256. `keccak` = Keccak-256 as used by the EVM.
- `u32(x)`, `u16(x)`, `u8(x)` = big-endian fixed-width encodings (RFC 8554 §3.1.1).
- `‖` = byte concatenation.
- `now` = `block.timestamp`.
- An *account* `A` is one deployed `PQAuthorityAccount`.

## 3. Authentication: algorithm suite

### 3.1 Algorithm identifiers

```
ALG_LMS_SHA256 = 1   // RFC 8554 HSS/LMS with SHA-256/M32/N32. Stateful.
// Reserved (not implemented in v0.1; dispatch reverts UnsupportedAlgorithm):
ALG_ML_DSA_44  = 2   // FIPS 204, via a precompile (EIP-8051/EIP-8355) when available. Stateless.
ALG_SLH_DSA    = 3   // FIPS 205. Stateless.
ALG_FALCON_512 = 4   // via a precompile (EIP-8052) when available. Stateless.
```

A **key** is the pair `(alg, publicKeyBytes)`. Its identifier is

```
keyId = keccak(u8(alg) ‖ publicKeyBytes)
```

`keyId` commits to the algorithm, so a signature can only be checked under the
algorithm that the key was registered with (downgrade resistance, §8.6).

### 3.2 ALG_LMS_SHA256 encoding

Public keys and signatures use the HSS encoding of RFC 8554 §6 so that the RFC's test
vectors apply directly:

```
publicKeyBytes = u32(L) ‖ lms_type ‖ lmots_type ‖ I[16] ‖ T1[32]       (L = number of levels)
signature      = u32(L-1) ‖ (signed_pub_key ‖ lms_sig)* ‖ lms_sig       (RFC 8554 §6.2)
lms_sig        = u32(q) ‖ lmots_sig ‖ lms_type ‖ path[h][32]
lmots_sig      = lmots_type ‖ C[32] ‖ y[p][32]
```

Permitted parameter sets (anything else MUST be rejected):

| Kind | Names | Codes |
|---|---|---|
| LMS | `LMS_SHA256_M32_H5/H10/H15/H20/H25` | `0x05`–`0x09` |
| LM-OTS | `LMOTS_SHA256_N32_W1/W2/W4/W8` | `0x01`–`0x04` |

The verifier library (`LmsVerifier.sol`) accepts `1 ≤ L ≤ 8` so that RFC 8554 test
vectors can be checked. **The account accepts only `L = 1`** (see §8.8 for why).

Verification MUST:
1. reject any input whose length differs from the exact length implied by its type codes;
2. reject a signature whose `lms_type` or `lmots_type` differs from the public key's;
3. reject `q ≥ 2^h`;
4. compute the candidate root as in RFC 8554 Algorithms 4b and 6a, and accept iff it
   equals `T1`.

For `L = 1` the **signature index** is `q`. For `L > 1` it is
`Σ q_i · Π_{j>i} 2^{h_j}` (reported by the library, unused by the account).

### 3.3 Deterministic randomiser (signer-side)

RFC 8554 lets the signer choose `C` at random. PQAA signers MUST derive it
deterministically, so that signing the same `(q, message)` twice yields the same bytes:

```
C = H(I ‖ u32(q) ‖ u16(0xFFFD) ‖ u8(0xFF) ‖ SEED)
x_q[i] = H(I ‖ u32(q) ‖ u16(i) ‖ u8(0xFF) ‖ SEED)          (RFC 8554 Appendix A)
```

This makes a retry after a crash idempotent. It does not make reuse of `q` for a
*different* message safe: that still exposes chain values and enables forgery.

## 4. Authorisation state (on-chain, per account)

```
epoch            : uint64                 // bumped on master rotation
masterKeyId      : bytes32
used[keyId][n]   : bitmap                 // consumed (keyId, nonce) pairs
grants[g]        : Grant                  // g ≥ 1, sequential
approvals[D]     : Approval               // ERC-1271 standing approvals
nextGrantId      : uint256

Grant {
  parent        : uint256   // 0 = issued by master
  keyId         : bytes32   // delegate key
  scopeRoot     : bytes32   // Merkle root of permitted scope items (§5)
  maxValuePerCall, valueBudget : uint256   // valueBudget decreases with use
  usesLeft      : uint32
  validAfter, validUntil : uint64
  epoch         : uint64
  depth         : uint8     // 1 for master-issued grants; ≤ MAX_DEPTH = 4
  revoked       : bool
}
Approval { grantId : uint256, epoch : uint64, expiry : uint64 }   // exists iff expiry ≠ 0
```

## 5. Scope items (Merkle-committed authority)

A grant's `scopeRoot` is the root of an OpenZeppelin `StandardMerkleTree`-compatible tree
(sorted pairs, leaves double-hashed): `leaf = keccak(keccak(item))`.

```
SCOPE_CALL     = keccak("pqaa.scope.call")
SCOPE_TRANSFER = keccak("pqaa.scope.transfer")
SCOPE_APPROVE  = keccak("pqaa.scope.approve")
SCOPE_DELEGATE = keccak("pqaa.scope.delegate")

item(call)     = abi.encode(SCOPE_CALL, target, bytes4 selector)    // calldata of 4 bytes or more
item(transfer) = abi.encode(SCOPE_TRANSFER, target)                  // empty calldata
item(approve)  = abi.encode(SCOPE_APPROVE, domainSeparator, typeHash)
item(delegate) = abi.encode(SCOPE_DELEGATE)
```

There is no wildcard. Calldata of length 1–3 MUST be rejected.
Empty calldata needs `item(transfer)`, and calldata of 4 bytes or more needs `item(call)` with its
first four bytes as the selector. The two never stand in for each other: permission to send value to
a target does not cover calldata whose selector is `0x00000000`, which would reach the target's
fallback (or a function with that selector) with arbitrary arguments. Calling selector
`0x00000000` needs `item(call)` with that selector, named explicitly.
An approve item names the counterparty's full EIP-712 domain separator, which already
commits to its `chainId` and `verifyingContract`. A delegate therefore can only approve
typed messages of one type for one contract on one chain per approve item. It can approve,
for example, a Permit2 transfer only if the grantor puts Permit2's `(domainSeparator, typeHash)`
in its scope.

The account never sees the item list: a `Grant` commits to `scopeRoot` alone, and each use
proves one item against it. The grantor SHOULD build the scope tree itself, only from items it
has checked, and SHOULD NOT sign a `scopeRoot` it received from another party, including the
delegate the grant is for. A root built by someone else binds the grantor to whatever items
hash to it, and that rests on the collision resistance of Keccak-256 (A-KECCAK,
[threat-model.md](threat-model.md) §3.1).

## 6. Operations

All operations are EIP-712 typed data under the domain
`{name: "PQAA", version: "1", chainId, verifyingContract: A}`.
Every operation starts with `grantId` (the authorising grant, `0` = master) and `nonce`.

```
Execute(uint256 grantId,uint256 nonce,address target,uint256 value,bytes data,uint256 callGas,uint64 deadline)
ApproveTyped(uint256 grantId,uint256 nonce,bytes32 domainSeparator,bytes32 typeHash,bytes encodedData,uint64 approvalExpiry,uint64 deadline)
Grant(uint256 grantId,uint256 nonce,bytes32 delegateKeyId,bytes32 scopeRoot,uint256 maxValuePerCall,uint256 valueBudget,uint32 maxUses,uint64 validAfter,uint64 validUntil,uint64 deadline)
Revoke(uint256 grantId,uint256 nonce,uint256 targetGrantId,uint64 deadline)
Rotate(uint256 grantId,uint256 nonce,bytes32 newKeyId,uint64 deadline)
Invalidate(uint256 grantId,uint256 nonce,uint256[] targetNonces,uint64 deadline)
```

Each call carries an `Auth` envelope:

```
Auth { bytes publicKey; bytes signature; bytes32[][] proofs }   // proofs[i] = scope proof for chain level i
```

### 6.1 Common checks (all operations)

Let `op` be the typed operation and `D_op` its EIP-712 digest. The account MUST, in order:

1. `now ≤ op.deadline`, else `Expired`.
2. Resolve the authorising key: `keyId = keccak(u8(ALG_LMS_SHA256) ‖ auth.publicKey)`.
   If `op.grantId = 0` then `keyId = masterKeyId`; otherwise `keyId = grants[op.grantId].keyId`. Else `WrongKey`.
3. `used[keyId][op.nonce] = false`, else `NonceUsed`.
4. Verify `auth.signature` over the 32-byte message `D_op` under `auth.publicKey` (§3.2), with
   `L = 1`, and require that the signature index `q = op.nonce`. Else `BadSignature`.
5. Set `used[keyId][op.nonce] = true`.

Steps 3–5 happen in the same transaction as the operation's effect. The effect either
happens together with step 5 or the transaction reverts and nothing is consumed. This is
**atomic authority consumption**.

For LMS, `nonce < 2^h` always (`q` is a 32-bit index below `2^h`), so a larger `nonce` can never
verify. Binding `nonce` to the LMS leaf `q` means that **each one-time key authorises at most one
operation on-chain**. That holds even if the signer has leaked two signatures from the
same leaf: whichever lands first consumes the leaf, and every later use is rejected.

### 6.2 Chain validity

`live(g)` holds iff, for `g` and every ancestor `g'` reached through `parent`:
`g'` exists, `¬g'.revoked`, `g'.epoch = epoch`, and `g'.validAfter ≤ now ≤ g'.validUntil`.

`authorised(g, item, value)` holds iff `live(g)` and, for every grant `g_i` on the chain
from `g` up to the master (`i = 0` is `g`):
`MerkleVerify(proofs[i], g_i.scopeRoot, leaf(item))`, `g_i.usesLeft > 0`,
`value ≤ g_i.maxValuePerCall`, and `value ≤ g_i.valueBudget`.

**Consumption:** when an operation is authorised through `g`, every `g_i` on the chain
gets `usesLeft -= 1`, and `valueBudget -= value` if the operation is an `Execute`.

The master (`grantId = 0`) is authorised for every item with no bounds.

### 6.3 Operation semantics

| Operation | Scope item required (if `grantId ≠ 0`) | Effect |
|---|---|---|
| `Execute` | `item(transfer: target)` if `data` is empty, else `item(call: target, selector(data))` | A relayer must not be able to burn an authorisation by under-funding it, so the whole call reverts with `InsufficientGas` and nothing is consumed unless the full `callGas` is forwarded. (1) Pre-check, for cheap early rejection: `gasleft() ≥ callGas + callGas/63 + 10 000`. (2) Copy `data` to memory, then, immediately before the call, `gasleft() ≥ callGas + callGas/63 + 1 + CALL_OVERHEAD`, where `CALL_OVERHEAD = 20 000` bounds the call's own charge (cold target, an EIP-7702 delegate's code, value transfer, a few opcodes) at Osaka and Amsterdam prices; the bound must be checked again for every fork that reprices calls. The copy's memory cost grows with `data`, so no fixed margin taken before it can bound it; after it, the 63/64 rule forwards all of `callGas`. Then `target.call{gas: callGas, value}(data)`. (3) Post-check, defence in depth: if the call failed with at most `callGas/63` left, revert. Otherwise, if the inner call fails, the leaf and use are still consumed and the value is not deducted. Emits `Executed(…, success)`; does not revert on an inner failure. |
| `ApproveTyped` | `item(approve: domainSeparator, typeHash)` | `D = keccak(0x1901 ‖ domainSeparator ‖ keccak(typeHash ‖ encodedData))`; if `approvals[D]` is currently valid (§6.4: present, unexpired, current epoch, made by the master or through a grant that is still live), requires that `grantId` is the master (`0`), `approvals[D].grantId`, or an ancestor of it, else `AlreadyApproved`; stores `approvals[D] = {grantId, epoch, approvalExpiry}`, where `approvalExpiry > now`, replacing any previous approval. A replacement may extend or shorten the expiry, and the approval then depends on the new `grantId`'s chain. |
| `Grant` | `item(delegate)` | Creates grant `nextGrantId++` with `parent = grantId`, `depth = parent.depth + 1 ≤ 4`, `epoch = epoch`, and `validAfter < validUntil` |
| `Revoke` | none: `grantId` must be `0` (master), `targetGrantId` itself, or one of its ancestors, and the signer is that grant's key. The authoriser need not be live. | `grants[target].revoked = true` (permanent) |
| `Rotate` | master only | `masterKeyId = newKeyId`, `epoch += 1` |
| `Invalidate` | none: like `Revoke`, the authoriser (the master, or any grant whose key signs) need not be live, and no use is consumed | Requires `targetNonces` non-empty, else `InvalidParameters`. Let `keyId` be the authorising key (§6.1 step 2). For each `n` in `targetNonces` with `used[keyId][n] = false`: set `used[keyId][n] = true` and emit `LeafInvalidated(keyId, n)`. Leaves already used are skipped, so the call still lands when an operation it meant to cancel landed first; the events show which leaves it burnt. A key can invalidate only its own leaves. |

`Invalidate` is how a signer withdraws an operation it has signed but that has not been included:
a leaf can otherwise be consumed only by an operation signed with that leaf, and signing a second
message with it is one-time-key reuse (§3.3). The `Invalidate` itself MUST be signed with a fresh
leaf, never with one of its `targetNonces`. Until it is included, the withdrawn operation can still
land; afterwards it never can. The master cannot invalidate a delegate's leaves: revoking the grant
(`Revoke`) is how it withdraws a delegate's pending operations.

`Execute` with `value > 0` requires `address(A).balance ≥ value`, else the inner call fails.

### 6.4 ERC-1271

```
isValidSignature(D, sig) = MAGIC  iff  a = approvals[D] exists ∧ now ≤ a.expiry
                                     ∧ a.epoch = epoch ∧ (a.grantId = 0 ∨ live(a.grantId))
```

`sig` is ignored, and callers SHOULD pass empty bytes. `isValidSignature` is `view`.
It performs no cryptography: the PQ signature was checked and its leaf consumed when the
approval was created.

This **bind-then-verify** split is required because ERC-1271 is called via `STATICCALL`
(ERC-8001 reference implementation; ERC-8107 §Signature Authority) and so cannot consume
a one-time key. Revoking a grant, rotating the master, or reaching expiry withdraws all
pending approvals at once.

## 7. Signer-side key management (Rust `pqaa-signer`)

### 7.1 Leaf state machine

Each leaf `n` of a key is in exactly one state:

```
Free ──reserve──▶ Reserved ──bind(D)──▶ Bound(D)
```

- The persistent cursor `next` satisfies: every `n < next` is not `Free`.
- `reserve()` returns `n = next` after `next := n + 1` has been durably written.
- `bind(n, D)` succeeds iff `n` is `Reserved`, or `Bound(D)` with the same `D`. It is
  durably recorded **before** any signature bytes leave the process.
- `sign(n, D)` produces the signature only for a leaf in state `Bound(D)`. Since `C` is
  deterministic (§3.3), repeated calls return identical bytes.
- No transition ever leads back to `Free`, and `Bound(D)` never changes to `Bound(D')`.

### 7.2 Durability

A write is *durable* when the new state has been written to a temporary file, the file has
been `fsync`ed, renamed over the old file, and the parent directory has been `fsync`ed.
A directory created for a replica (at key generation) is durable once the parent of each
newly created directory has been `fsync`ed; this MUST happen before anything is written
inside it, or power loss can drop the directory with every durable file in it.
Every durable write goes to **all** replicas (a primary and at least one witness on an
independent medium) before the operation returns.

State transitions MUST be serialised: one transition at a time across all threads and processes
using the store (in-process mutex plus an inter-process file lock), and each one re-reads the
replicas under the lock. Without this, two writers can overwrite a newer state with an older
snapshot and reissue a leaf with no rollback at all (TLC counterexample `KS_RACE`).

**Signing context.** The signature bytes for a bound leaf depend on the key material, the
LMS and LM-OTS types, and how each step is computed: the LM-OTS private keys (RFC 8554
Appendix A), the randomiser `C` (§3.3), the encoding (§3.2), and the message signed for a
bound digest (the digest itself). An implementation that computed any of them differently
would produce a second signature value for an already bound leaf, or sign a second message
with it. Key generation MUST record identifiers for them with the key, and opening a key
whose recorded identifiers (or `key.json` version) the implementation does not support MUST
fail before anything is read into the store or written. The implementation also records a
known answer computed from a fixed public test seed and recomputes it on open, so that a
changed computation is refused even if its identifier was not changed.

### 7.3 Crash and rollback rules

- **Crash** at any point loses at most one leaf per in-flight request. A leaf that is `Reserved` with no
  recorded digest MAY be kept across restarts (so `reserve` and `sign` can be separate processes)
  or burnt (`burn_reserved`). Either is safe, because binding happens before signing.
- **Open/recovery:** load every replica and take `next = max(next_r)`. The bound-digest
  map is the union of all replicas. If two replicas record different digests for the
  same leaf, the store MUST refuse to sign (`Equivocation`), until an operator-requested open
  burns that leaf: it is then recorded as burnt on every replica before anything else
  happens, and never bound or signed again. A leaf any replica records as burnt MUST stay
  burnt in every merge, whatever another replica binds it to (Phase 8, G1). A leaf stays `Reserved` only if
  every replica records it as `Reserved`; a leaf that one replica has `Reserved` and another
  has `Free` or `Burnt` MUST be burnt, never reassigned. The disagreeing replica may have
  been rolled back past a binding that no other replica saw, and binding the leaf to another
  digest would meet that binding again when the old state returns. If the replicas disagree on
  `next`, the store reports `RollbackDetected` and continues from the maximum. A rollback and a
  crash between two replica writes look identical, so this is a warning, not proof of tampering.
  Replicas that differ are repaired before any further operation.
- **Missing state file:** a reachable replica that has no state file while another replica has
  one MUST be refused (`ReplicaStateMissing`); nothing is signed and no state is written. A
  wiped replica is that replica rolled back to nothing, and next to a rolled-back primary it
  would let the store continue from a stale `next`. Keygen makes its new directories durable
  (§7.2) and writes the state files before `key.json`, so a crash cannot leave one missing. The
  operator MAY repair it explicitly (copy the state from the other replicas). The repair names
  each replica it may rewrite, applies to that one open, and SHOULD NOT be part of a call that
  signs. A replica the state files record (one that was written to) MUST be repaired only if a
  recorded witness that was never recorded as the primary still has its state file; if only the primary does, the store MUST refuse
  (`NoSurvivingWitness`) and no option overrides it. Nothing local can show that the primary
  was not rolled back, and the on-chain nonce does not show a signature that was released but
  not included (a fee variant, a signature held by a relayer, a lost race). The key must then
  not sign again: an operational key is rotated, and a recovery key is lost. A replica the
  state files do not record (a witness just added) MAY be initialised from the replicas
  present. Reconfiguring the replica set is governed by AP1-reconfig
  (`docs/authority-properties.md` §2).
- **Unreachable replica:** the operation fails. The store never writes to fewer replicas than
  the set fixed at key generation.
- **Recorded replica set:** every state write also records the set of replicas it went to. Each
  operation MUST refuse (`ReplicaDropped`), writing nothing, if a replica recorded by any reachable
  replica is not in the configured set. So once a replica has been written it stays required, and
  a configuration change (a witness deleted from the key's configuration, or one added for a
  single call and then left off) cannot quietly remove the replica that was not rolled back. The
  operator MAY retire a replica that is really gone, explicitly and for one open. A retire MUST
  be refused (`NoSurvivingWitness`) unless a recorded witness that stays configured has its
  state file, whatever other options are given (AP1-reconfig). A retired replica that still
  exists MUST have its state merged and then be overwritten with a retirement tombstone,
  durably and before the new replica set is written, and a retire that cannot do so MUST fail;
  every operation MUST refuse a configured replica holding the tombstone (`ReplicaRetired`).
  State files record which directory each replica is (its inode number) when the store first writes
  it, and MUST NOT change the record while it stays a replica. A retire MUST be refused
  (`RetireWrongDirectory`) if the directory at the path is another one, or if none is recorded,
  unless the operator states that the replica is destroyed; and the check and the tombstone MUST
  go through one handle to that directory (review findings R13, R18).
  Before any tombstone is written, the merged state MUST be written to every configured
  replica, still recording the replicas being retired, so a crash after a tombstone loses none
  of their state. State files record every replica ever recorded as the primary, and an open
  MUST write back every such replica any file records (a file without roles erases none);
  such a replica MUST NOT count
  as the surviving witness of a repair or retire, and while any present file records no roles
  (format v1 or v2), no replica counts. A replica that cannot be reached when it is retired is
  not marked and MUST NOT be configured again. This cannot help if every reachable replica was
  rolled back to before the dropped replica was added (A-MONO). Since a recorded replica is identified by
  its location, a copy of a key's directory also refuses to open: it would be a second store for
  the same seed (§7.4). Retiring the original from such a copy marks the original, which then
  refuses.
- **Chain sync (optional):** `next := max(next, maxUsedNonceOnChain + 1)`. Leaves skipped by the
  jump, and `Reserved` leaves `≤ maxUsedNonceOnChain`, become burnt and can never be bound. `pqaa sync`
  refuses a sync that burns any, unless the operator states their exact number. If the nonce is right,
  a refused sync means the store may be behind the chain. The operator MUST NOT sign with it until the
  sync is done; the store does not enforce this. The sync covers only leaves already used on-chain (A-MONO).
- **Invalidation:** `targetNonces` SHOULD be leaves the store has already issued (`< next`).
  Chain sync counts an invalidated leaf as used, so invalidating a leaf far beyond `next` makes the
  next sync burn every leaf below it. A master MUST NOT invalidate the leaves held back for `Rotate`.
- **Exhaustion reserve:** the last `R` leaves are held back for `Rotate` (default `R = 1`). Delegate
  keys, which are replaced through `Grant` rather than `Rotate`, SHOULD use `R = 0`. A `Rotate` signed
  with the last reserved leaf SHOULD use `deadline = 2^64 − 1`, so a relayer that withholds it until
  its deadline passes cannot lock the account; alternatively reserve `R ≥ 2`.

**Assumption A-MONO.** Every witness is never rolled back, ever; a witness may be lost. A
directory that was ever configured as a witness of the key (written to or not) stays covered after it is retired: it is never
restored from a backup (Phase 8 second review A1). A lost
witness is a detected fault (its state file is missing, `ReplicaStateMissing` or
`NoSurvivingWitness`), not an undetected rollback. The primary may be rolled back. (Before
Phase 8 this read "at least one replica is never rolled back".) Restoring one replica and later the other counts as rolling back every replica, even if the two restores are far apart and from
different snapshots (TLC finds a P1 violation, and `RollbackDetected` does not fire). If every replica is
restored from the same old snapshot, local state cannot detect it. Chain sync then closes
the gap only for leaves that were already consumed on-chain. This assumption is stated in
the threat model and is shown to be necessary by a TLC counterexample (`tla/`).

### 7.4 One key in several accounts

A `keyId` MAY be registered in more than one account, as a master or in grants. Each account
tracks used leaves only for itself (P2), so no account can see that a leaf was used in another,
and on-chain single use does not stop one leaf from signing for two accounts. Leaf uniqueness
across accounts rests on the key store alone: every signature for the key MUST go through one
store (one replica set) under §7.1–§7.3, whichever account it is for. Two stores holding the same
seed can issue one leaf twice, which is one-time-key reuse and enables forgery against any account
where that leaf is still unused. For the same reason, under a rollback (A-MONO) a use landing
on-chain in one account does not protect the others, and chain sync MUST take the largest used
leaf across all accounts that register the key. One key per account avoids all of this.

## 8. Security properties (targets)

| ID | Property | Statement |
|---|---|---|
| P1 | Single-use key safety (signer) | Under A-MONO, no leaf is ever bound to two different digests. |
| P2 | On-chain single use | For every account and every `(keyId, n)`, at most one operation is ever accepted by that account, on every chain history. (A key registered in two accounts is tracked separately in each.) |
| P3 | Replay resistance | An accepted signature cannot be accepted again on the same account, on another account, or on another chain. |
| P4 | Bounded execution | The total native ETH (`value`) moved through grant `g` and its descendants is at most `g.valueBudget`, and the number of `Execute`, `ApproveTyped` and `Grant` operations authorised through `g` (and its descendants) is at most `g.maxUses`. `Revoke`, `Rotate` and `Invalidate` consume no uses. `valueBudget` bounds native ETH only: ERC-20 and other token amounts are not bounded, because call scope is target + selector and calldata arguments (such as a `transfer` amount) are free, and `ApproveTyped` consumes no value budget (only a use). |
| P5 | Revocation correctness | After `Revoke(g)` is included, no `Execute`, `ApproveTyped` or `Grant` authorised through `g` or any descendant succeeds (a revoked grant's key may still `Revoke` its own descendants), and `isValidSignature` rejects every approval made through them. |
| P6 | Delegation monotonicity | The effective authority of a grant (scope, time window, per-call value, budget, uses) is a subset of its parent's effective authority. |
| P7 | Downgrade resistance | A signature is verified only under the algorithm and parameter set committed to by `keyId`. |
| P8 | Atomic consumption | A leaf is consumed iff the operation's account-level effect is applied in the same transaction. For `Execute`, the effect is the consumed use plus the attempted call; a failed inner call is still an applied effect. The one exception: a leaf named in an included `Invalidate` signed by its own key is consumed with no effect of its own, and never authorises an operation. |
| P9 | Trust liveness | Let an honest delegate sign an operation through grant `g` with leaves and budget left. Assume every grant on `g`'s chain stays live, the epoch does not change, the deadline has not passed, the operation stays includable, and inclusion with full `callGas` is weakly fair. Then the operation is eventually accepted, unless the same digest already has a valid approval made through a grant that is neither `g` nor below `g` (`AlreadyApproved`), or the delegate's own key has invalidated the operation's leaf (`Invalidate`). Relayers may still withhold, reorder or under-fund; reorgs are bounded. |

### 8.8 Why the account uses L = 1

With HSS (`L > 1`), each upper-level leaf signs a child public key. If an upper leaf were
ever reused, an attacker could certify a child key of their own and obtain fresh
bottom-level indices, which the per-index bitmap would not catch. Making that safe needs
on-chain bind-then-verify of child keys per upper leaf. v0.1 omits this and accepts only
single-level LMS (up to 2^25 signatures per key; agents rotate keys via `Grant`).
