# Phase 9: agent authority under proof replacement

Workstream H. What changes for autonomous agents when they act through EIP-8141 frame transactions,
whose proofs are unsigned and replaceable, and whose identifier depends on the profile. ERC-8001 and
ERC-8107 are read, not modified. Profiles: [`phase9-specification-matrix.md`](phase9-specification-matrix.md).
Earlier agent work: [`standards-analysis.md`](standards-analysis.md);
`contracts/test/Erc8001Integration.t.sol` runs three PQ agents through the unmodified ERC-8001
reference implementation.

## 1. Two paths, kept apart

| Path | What the agent signs | Consumed by | Leaf namespace |
|---|---|---|---|
| ERC-1271 (`PQAuthorityAccount`) | EIP-712 digests: ERC-8001 `AgentIntent` / `AcceptanceAttestation`, ERC-8107 attestations | `isValidSignature` in third-party contracts | `erc1271` (`reserve`, `sync_with_chain`) |
| EIP-8141 frame transaction (`PqaaFrameAccount*`, `PqaaClaimAccountZ`) | the signature hash of a payload (strategy A) or `D_B` (strategy B) | the protocol, through proof frames and `HASCLAIM` | frame windows (`frame_sign`) |

The key store refuses to use one key in both namespaces (AP4, `authority-properties.md` §5). Proof
replacement exists only on the second path.

## 2. Findings

**H1. ERC-8001 and ERC-8107 are not exposed to proof replacement.**
- An `AgentIntent` carries `payloadHash`, `expiry`, `nonce`, `agentId`, `coordinationType`,
  `coordinationValue` and `participants`. An `AcceptanceAttestation` carries `intentHash`,
  `participant`, `nonce`, `expiry`, `conditionsHash` and a signature, checked through ERC-1271.
- No field is a transaction identifier, and nothing in either standard reads one [INSP,
  `contracts/external/erc8001/contracts/IAgentCoordination.sol`].
- Replacing a frame transaction's proof changes no EIP-712 digest and no acceptance.

**H2. An application must not put a transaction identifier in `payloadHash`.** ERC-8001 leaves
`payloadHash` application-defined (`erc-8001-errata.md` D3). Three choices fail and one works:

| Value in `payloadHash` | Problem |
|---|---|
| RLP-M or SSZ-45 RPC ID | changes when the key holder re-proves, and does not survive a fee bump |
| RLP-74 or SSZ-45B ID (= the 32-byte signature hash) | stable across proofs, but still commits nonce and fees, so a fee bump changes it |
| strategy B's `D_B` | fee-agnostic, but commits the nonce and only the proof frame's length, not its claim (stage 4, cases 8 and 9) |
| **what the coordination is about** (target, calldata, value, bounds) | **works**: the frame transaction that executes it is then checked against those bounds by the account or the bounded executor |

This is guidance for applications. It is not a change to ERC-8001.

**H3. Tracking completion: by nonce, not by hash.** An orchestrator that waits for "my transaction"
and retries when it cannot find it is the `Rpc` signer of `ProofReplacement.tla`:
- under RLP-M and SSZ-45, a miss does not mean the payload is not on chain: it may be included with
  another proof [MC]. Nethermind returned `null` for a transaction replaced by a re-signed fee bump
  (stage 6, R2), so a miss with a consumed nonce is an ordinary pool outcome;
- under RLP-74 and SSZ-45B, a hit does not say which proof is on chain;
- releasing a leaf on either inference loses one-time use (`PR_Rpc_*`, all profiles).

The rule for agent runtimes:
- completion = the account's nonce reached `n + 1` on a final block, plus the receipt of whatever
  transaction took nonce `n`;
- retries go through the key store, which serves a bound digest from its record and never releases
  a leaf (P6, P3).

**H4. Several agents on one account share one nonce sequence, and its leaf windows.**
- **Contention costs leaves.** Two agents with different payloads for the same nonce each take a
  leaf, and only one is included. With `K = 4` leaves per window, four competing payloads exhaust
  a nonce under strategy A (`PR_Canary_Exhaust_A` at `K = 2`). Strategy B shares one leaf across fee
  variants, not across payloads.
- **One pending transaction.** The public mempool keeps at most one pending frame transaction per
  sender, so agents on one account are serialised anyway (EIP-8141 Mempool rule 4).
- **Safety needs one store.** Agents that share a key must share one store, under its locks
  (A-ONESTORE). Separate copies break one-time use (`FS_Bug_TwoChains_SeparateStores`).
- **Recommendation:** one sequencer per account (one process owning `frame_sign` for it), or one
  account per agent. The claim accounts of this phase hold one operational key, with no delegation:
  per-agent scope on the frame path needs per-agent accounts, or a delegation layer that is not built.

**H5. Proof replacement does not widen what an agent can do.**
- A replacement keeps the payload, so it keeps the frames, targets, values and bounds (EIP-8141
  "Unsigned proof bytes"; stage 4, cases 2, 2c and 6).
- A hostile agent that holds the key can make further valid proofs. That is no more authority than
  signing gives it: AP7 bounds what it can sign.
- A third party cannot make a valid LMS proof [ASSUMED, `phase9-cryptographic-dependencies.md` §3.4].
- On the measured pool, a third party also cannot swap a pending transaction's proof: the swap has
  the same fees and is refused as a replacement (stage 6, R1).

**H6. Payer and sponsor.**
- A sponsor that tracks "transactions I pay for" by RPC ID has the H3 problem.
- Under RLP-74 it also cannot tell from the ID which proof it paid for. That does not matter:
  proof frames are charged their full limit, and proof length is committed, so every variant costs
  the same ([SPEC] "Unsigned proof bytes"; [TEST] stage 6: gas does not depend on the signature).

## 3. What would be needed beyond this

- **Bounded execution.** The ERC-8001 bounded execution layer is in `KBryan/ERC8001VoxelVerse`, not
  in this repository. Checking that its executor's view of a coordination survives proof
  replacement would mean running it against frame transactions. Not done.
- **Per-agent authority on the frame path.** A frame account whose `VERIFY` accepts claims from
  several agent keys, each with its own scope, does not exist here. The claim accounts check one
  stored key.
