# Ethereum specification review (EIP-8141, ERC-1271, ERC-8001, ERC-8107)

Retrieved 2026-12-05 with `gh api`. Local reference: worktree
`<scratch>/p1` at `314953d291437a274cfb4a404e12003c654550a0`.
Fetched spec texts (current master) are saved in
`<scratch>/p1-results/src/` and line numbers below refer to them.

Upstream heads at retrieval:

| Repo | master SHA | Commit date |
|---|---|---|
| ethereum/EIPs | `4ed6403103781ff0876b220f7aad5fa3e659e32e` | 2026-12-05T14:02:34Z |
| ethereum/ERCs | `fb579ff3c954072309a3bccf4dcd211e3217207e` | 2026-12-05T08:45:37Z |
| ethereum/execution-specs `eips/bogota/eip-8141` | `52ca4927fa58c3158e68faa62cec26ae7e4c3d96` | 2026-11-24T11:01:04Z |

Method for "Changes since pin": (1) `compare/<pin>...<master>` to confirm the pin is an ancestor of
master; (2) blob SHA of the spec file (and asset tree) at pin vs master via `contents?ref=`;
(3) `commits?path=<file>&sha=master` for the last-changed commit.

---

## 1. EIP-8141 (Frame Transaction)

### Pins

| | Repo-pinned | Upstream today |
|---|---|---|
| Source of pin | `docs/stateful-signer-security.md` §2 line 36; `docs/standards-analysis.md` line 136 | |
| Commit | ethereum/EIPs `dc5d5fa688b7fe87b95a907fcc128b4fde2f4d2f` (2026-11-01T11:20:25Z) | ethereum/EIPs master `4ed6403103781ff0876b220f7aad5fa3e659e32e` (2026-12-05) |
| `EIPS/eip-8141.md` blob | `9bc38a368881fa52e1a1a9970274e6511874d13f` | `9bc38a368881fa52e1a1a9970274e6511874d13f` (identical) |
| Status | | `status: Draft` (line 7) |
| Last-changed commit | | `dc5d5fa688b7fe87b95a907fcc128b4fde2f4d2f` "Update EIP-8141: Transaction nonce check boundary" (2026-11-01), i.e. the pin itself |

`compare dc5d5fa6...4ed64031`: `ahead`, ahead_by 77, behind_by 0. None of the 77 commits touches
`EIPS/eip-8141.md` (blob unchanged).

### Changes since pin

**No change.** The file at master is byte-identical to the pin.

### Current text (quoted from master = pin)

**VERIFY frames and state writes** (Behavior, lines 453-456):
> 1. If frame has mode `VERIFY` the following additional requirements are imposed:
>     - Execute the frame as a `STATICCALL`, disallowing state manipulation.
>         - Only `APPROVE` can modify the state or transaction context in `VERIFY`.
>     - If the frame fails by reverting or halting exceptionally, the transaction is invalid. This unrolls any effects of `APPROVE`.

Mempool, Validation Trace Rules (line 1065): "For `VERIFY` frames, the usual `STATICCALL` restrictions apply except for the protocol-defined effects of `APPROVE`." Banned opcodes include (lines 1090-1091): "SSTORE (0x55) / Except `SSTORE`s to `tx.sender`'s storage inside the first `deploy` frame." Line 1058 rejects when "execution performs a state write, except inside the first `deploy` frame for (a) `CREATE`, `CREATE2`, or `SETDELEGATE` operations that install code at `tx.sender`, or (b) `SSTORE`s to `tx.sender`'s storage". Line 1026: "a `VERIFY` frame may use state gas only through `APPROVE` when incrementing the nonce creates the sender account."

**APPROVE scopes** (Scope Operand, lines 754-760):
> - `APPROVE_NONE` (`0x0`): No approval scope allowed - the current frame is not allowed to approve any scope.
> - `APPROVE_PAYMENT` (`0x1`): Approval of payment - the contract approves paying the total gas cost for the transaction.
> - `APPROVE_EXECUTION` (`0x2`): Approval of execution - the sender contract approves future frames calling on its behalf.
>     - Note this is only valid when `resolved_target` equals `tx.sender`.
> - `APPROVE_EXECUTION_AND_PAYMENT` (`0x3`): Approval of payment and execution.

**Which scopes increment the nonce** (Behavior, lines 771-788):
> - For `APPROVE_EXECUTION`:
>     - If `sender_approved == true`, revert the current call frame.
>     - If `resolved_target != tx.sender`, revert the current call frame.
>     - Set `sender_approved = true`.
> - For `APPROVE_PAYMENT`
>     - ...
>     - If `sender_approved == false`, revert the current call frame.
>     - ...
>     - Increment the sender's nonce, set `payer = resolved_target`, and collect the transaction's `max_cost` from `payer`.
> - For `APPROVE_EXECUTION_AND_PAYMENT`:
>     - ...
>     - Set `sender_approved = true`, increment the sender's nonce, set `payer = resolved_target`, and collect the transaction's `max_cost` from `payer`.

So `APPROVE_PAYMENT` (0x1) and `APPROVE_EXECUTION_AND_PAYMENT` (0x3) increment the nonce; `APPROVE_EXECUTION` (0x2) does not. Line 1159: "The sender's nonce is consumed exactly once per transaction when payment is approved". Line 423: "Ensure `tx.nonce == state[tx.sender].nonce`". Line 147: `assert tx.nonce < 2**64 - 1`. Line 1252: "Unrolling a failed batch therefore never rolls back the sender nonce increment".

**Signature hash** (lines 248-261):
> The canonical signature hash is defined such that any signature with empty `msg` will have its raw `signature` bytes elided and replaced by their byte length.
> ```python
> def compute_sig_hash(tx: FrameTx) -> Hash:
>     for i, sig in enumerate(tx.signatures):
>         if len(sig.msg) == 0:
>             # Elide the raw bytes, but commit to their length.
>             tx.signatures[i].signature = len(sig.signature)
>     return keccak(bytes([FRAME_TX_TYPE]) + rlp(tx))
> ```
> The replaced `signature` field is RLP-encoded as an unsigned integer. Before computing the hash, a signer must therefore know the byte length of every empty-`msg` signature entry, including its own. Schemes with variable-length output must encode to a length fixed in advance, e.g. by padding, and their verifiers should reject non-canonical padding.

Fields covered = the whole payload (lines 68-74):
> `[chain_id, nonce, sender, frames, signatures, fees, blob_versioned_hashes]`
> `frames = [[mode, flags, target, limits, value, data], ...]` / `limits = [execution, state]` / `signatures = [[scheme, signer, msg, signature], ...]` / `fees = [max_fee, max_priority_fee_per_gas]`

Rationale (lines 1211-1212): "Signatures with explicit 32-byte `msg` values do not induce this circularity, so their raw bytes are committed by the canonical signature hash."

**MAX_VERIFY_GAS** (line 933): "| `MAX_VERIFY_GAS`   | `100_000`  | Maximum amount of gas a node should expend validating signatures and simulating the validation prefix |".

### PR #12644 (MAX_VERIFY_GAS)

`gh pr view 12644 -R ethereum/EIPs`: title "Update EIP-8141: raise MAX_VERIFY_GAS to 300_000", `state: OPEN`, not draft, `mergedAt: null`, head `a97aa17838f7ed7dd456be7ed850327c80ce7039`, updated 2026-12-04T18:53:57Z, `reviewDecision` empty. Reviews: LukaszRozmej APPROVED 2026-11-10; marioevz COMMENTED 2026-11-11; jflo APPROVED 2026-12-04; qu0b APPROVED 2026-12-04. Diff (only file `EIPS/eip-8141.md`): `100_000` -> `300_000` in the constants table, plus a new Rationale section "Validation work bound", which says in part: "hash-based post-quantum signature verifiers written in EVM code cost between `101_000` and `223_000` gas of `VERIFY` frame execution, excluding signature calldata." Repo statement "PR #12644 ... is open" remains accurate.

Other open PRs touching EIP-8141 (titles only; **NOT REVIEWED** in content): #12617 "exclude calldata cost from MAX_VERIFY_GAS", #12559 "price frame and signature entries at the floor", #12616 "add lean sphincs", #12668 "clarify SPHINCS signatures with frames", #12505 "Check signer key authority", #12776 "Treat exceptional halts like reverts in rollback wording", #12775 "Tighten static chain ID and fee-product bounds", #12803 "set a key for the default code", #12670, #12642, #12596, #12537, #12041.

### EELS `eips/bogota/eip-8141`

| | Pinned | Head today |
|---|---|---|
| SHA | `52ca492` = `52ca4927fa58c3158e68faa62cec26ae7e4c3d96` (2026-11-24) | `52ca4927fa58c3158e68faa62cec26ae7e4c3d96` |

`compare 52ca4927...eips/bogota/eip-8141`: `identical`, ahead_by 0. **No commits since pin.**

### Relevance

- Signature hash, VERIFY semantics, APPROVE scopes, nonce handling, signature-length commitment: unchanged since pin (spec and EELS).
- `SSTORE` in `VERIFY` remains forbidden (STATICCALL); only `APPROVE` mutates state, consistent with the repo's nonce-binding design.
- `MAX_VERIFY_GAS` is still `100_000` in the text; #12644 (300k) still open with 3 approvals.

### Not reviewed

- Content of the other open EIP-8141 PRs listed above (could change signature pricing, schemes, or MAX_VERIFY_GAS accounting if merged).
- EELS source code itself (only branch head identity checked).

---

## 2. ERC-1271 (Standard Signature Validation Method for Contracts)

### Pins

| | Repo-pinned | Upstream today |
|---|---|---|
| Source of pin | **None found.** No commit/ref pin for ERC-1271 in `docs/`, `contracts/external/SOURCE.md` or scripts (searched for `erc-1271.md`/`eip-1271.md` paths and SHAs). The repo describes its semantics in `docs/standards-analysis.md` §"ERC-1271 — Contract signatures" without a version. | |
| File | | ethereum/ERCs `ERCS/erc-1271.md` at master `fb579ff3...`; blob `39f9e4e057b9252f5e625ff343d28131ff6a308c` |
| Status | | `status: Final` (line 7) |
| Last-changed commit | | `8dd085d159cb123f545c272c0d871a5339550e79` "complete erc move" (2023-10-25). Last content edit in EIPs repo before move: `3188cbec28ad924082d818023601b1f7a8251659` (2023-08-08). |

The blob is also identical at ERCs `d4ede02` (the repo's ERCs pin for 8001/8107).

### Changes since pin

No pin, so no delta can be computed. File unchanged since 2023-10-25; identical at `d4ede02` and master.

### Current text (lines 39-48)

> * MUST return the bytes4 magic value 0x1626ba7e when function passes.
> * MUST NOT modify state (using STATICCALL for solc < 0.5, view modifier for solc > 0.5)
> * MUST allow external calls
> ...
> function isValidSignature(bytes32 _hash, bytes memory _signature) public view returns (bytes4 magicValue);

### Relevance

isValidSignature semantics unchanged: still `view` / must not modify state, so the repo's bind-then-verify reasoning holds. Recommend pinning `fb579ff3...` (or blob `39f9e4e0...`) explicitly.

### Not reviewed

Nothing outstanding.

---

## 3. ERC-8001 (Agent Coordination Framework)

### Pins

| | Repo-pinned | Upstream today |
|---|---|---|
| Source of pin | `docs/erc-8001-errata.md` line 10; `contracts/external/SOURCE.md` ("ethereum/ERCs@d4ede02a59da8fcfda7017d8705c54a869729896 (assets/erc-8001, assets/erc-8107)") | |
| Commit | ethereum/ERCs `d4ede02a59da8fcfda7017d8705c54a869729896` (2026-12-01T05:46:11Z) | master `fb579ff3c954072309a3bccf4dcd211e3217207e` (2026-12-05) |
| `ERCS/erc-8001.md` blob | `3915c5b82e5707a1c76c634bfc57b437a5441503` | `3915c5b8...` (identical) |
| `assets/erc-8001` tree | `f18e127e513c43735dc3dd5d6e045358f5c869be` | `f18e127e...` (identical) |
| Status | | `status: Final` (line 7) |
| Last-changed commit | | spec `110d5c24b0ce6ee0043f2aeb1d4f575c7673d298` "Update ERC-8001: Move to Final" (2025-12-16); assets `212d016753e767f93fbcfcd846b0143538eb2d3c` (2025-12-02) - matches the errata doc |

`compare d4ede02...fb579ff3`: `ahead`, ahead_by 65, behind_by 0.

### Changes since pin

**No change** to spec or assets. Domain, intent hashing and signature checks are as at the pin.

Errata PR ethereum/ERCs#2258 "Update ERC-8001: Fix reference implementation errata": `state: OPEN`, not merged, head `1be56953b803a61deb9bb72f756ab28bc812f7da`, updated 2026-12-02T06:19:15Z (content not re-reviewed here).

### Relevance

Line 99: "bytes   signature;             // ECDSA (65 or 64 bytes) or ERC-1271". No change affecting the repo.

### Not reviewed

Content of PR #2258 (repo's own errata PR; only state checked).

---

## 4. ERC-8107 (ENS Trust Registry for Agent Coordination)

### Pins

| | Repo-pinned | Upstream today |
|---|---|---|
| Source of pin | `scripts/erc8107-replay.sh` takes the ERCs ref as an argument and pins nothing itself. No `replays/` directory exists in the worktree, so **no replay record is committed**. The only pinned ref is the vendored copy: `contracts/external/SOURCE.md` -> ERCs `d4ede02a59da8fcfda7017d8705c54a869729896` (assets/erc-8107). | |
| Commit | ERCs `d4ede02a59da8fcfda7017d8705c54a869729896` (2026-12-01) | master `fb579ff3c954072309a3bccf4dcd211e3217207e` |
| `ERCS/erc-8107.md` blob | `b4579817d362ffb2a226877ffc474e7557fdd130` | `b4579817...` (identical) |
| `assets/erc-8107` tree | `33b4e88cfce78a47dbe1eb5bb7162a3706aa5265` | `33b4e88c...` (identical) |
| Status | | `status: Review` (line 7) |
| Last-changed commit | | `831b1c15a6d83bf3fbb46c6ce4c2c8ec13a59743` "Update ERC-8107: Add a reference coordinator that applies every check through execution" (2026-10-23), spec and assets |

### Changes since pin

**No change** to spec or assets. Trust/participation semantics as at the pin. Line 538 still reads: "Implementations MUST attempt ECDSA recovery before [ERC-1271](./eip-1271.md), and MUST reject malleable (high-s) signatures."

Open PR ethereum/ERCs#2099 "Update ERC-8107: Move to Last Call" (updated 2026-11-24): not merged; status is still Review. The replay script's documented target ("the master commit where erc-8107.md first says `status: Last Call`") does not yet exist.

### Relevance

No change. Replay at `d4ede02` and at master would use identical spec and asset bytes.

### Not reviewed

- Whether a replay was ever run (no `replays/erc-8107/` record in the worktree; untracked or uncommitted runs not visible).
- Content of PR #2099.
