# Stateful post-quantum signers in EIP-8141 frame transactions

Status: research note, 2026-12-04; §2.1 added 2026-12-08 for later EIP-8141 revisions, and
updated with §2.2 (related work) on 2026-12-13 and §2.3 (leaf reuse example) on 2026-12-29. Evidence labels follow `docs/assurance-ledger.md`:
**[SPEC]** normative text, **[MC]** bounded TLC model checking (not a proof), **[TEST]** an
executed test, **[INSP]** code or spec inspection, **[ASSUMED]** an explicit assumption.

## 1. Answer

**Can Ethereum support stateful post-quantum transaction authority without the protocol
managing signing state? Yes, for safety. But the property that matters, that no one-time key
signs twice, is enforced entirely by the signer, and nothing in Ethereum can check it.**

What the protocol and the account can do:
- **[SPEC]** Bind every signature to one `(chain, sender, nonce, frames, fees)`, through the
  canonical signature hash.
- **[SPEC]** Consume each nonce at most once on any given chain history.
- **[MC]** Through a nonce-derived leaf range in the verifier, make a double-signed leaf
  harmless once its nonce is consumed **on every fork the adversary can still produce**.

What they cannot do:
- Stop a signer from signing twice.
- Stop a reorg from un-consuming a nonce.

Requirements, each of which is shown below to be necessary (its absence yields a
counterexample or a failed test):
1. Durable, rollback-resistant signer state, updated before a signature is released.
2. One key namespace per `(chain, sender, purpose)`.
3. A range check in the verifier.
4. Rotation that counts as effective only after finality.
5. A recovery path that does not depend on the exhausted key set.

Requirement 3 is the nonce-as-leaf-index construction that BlazePhoenix posted in the EIP-8141
thread (#192, 2026-12-05; note at DOI 10.5281/zenodo.24808846). We reached it independently, as
our reply (#194) says.

## 2. Pinned sources

| Source | Version |
|---|---|
| EIP-8141 | ethereum/EIPs master `dc5d5fa6` (2026-11-01). PR #12502 (committed signature length) is merged into it, at `46005d74`, 2026-10-22. PR #12644 (`MAX_VERIFY_GAS` 300k) is open. Later revisions: §2.1. |
| EELS | ethereum/execution-specs `eips/bogota/eip-8141` @ `52ca492` |
| Nethermind | `nethermindeth/nethermind:master-71667a0` |
| Magicians | frame-transaction thread, post #152 (derek, 2026-05-12) |
| RFC 8554 | LMS. §2 forbids signing two messages with one private key value. §5.4.1: two signatures on one LM-OTS key let an attacker "potentially generate a forged signature of a third message". |
| NIST SP 800-208 | Stateful hash-based signatures (LMS, XMSS). Referenced in §9, not re-audited here. |
| TLC | `tla/tla2tools.jar` (TLA+ v1.8.0 release), OpenJDK 17 |

### 2.1 Later EIP-8141 revisions (update, 2026-12-08)

Everything else in this note is at `dc5d5fa6`. Its evidence was produced there and is unchanged. Master is now `d44d2fd4`, after three merges:

| EIPs commit | PR | Merged | Change |
|---|---|---|---|
| `7188434f` | #12714 | 2026-12-05 | `PROOF` frames and `HASCLAIM` replace the signature list (`SIGDATACOPY` and `SIGPARAM` removed); a native leanSPHINCS protocol verifier; `PROOF_COMMIT_FLAG` |
| `6eb8de50` | #12848 | 2026-12-07 | `PROOF_COMMIT_FLAG` removed: the signature hash again commits only to each proof's length |
| `d44d2fd4` | #12852 | 2026-12-07 | An empty `nonce_keys` list reserved before `nonce`, for EIP-8250; the encoding and both hashes change |

Since then (2026-12-09), master is `8f987970`. `1f9cc159` (#12826) specifies leanSPHINCS by its leanVM crate, with the same key, signature size and gas. #12867 (verifier-defined claims) was merged and reverted pending review, and is open again as #12882. Nothing below changes.

**Unchanged at `d44d2fd4` and `8f987970` [SPEC, INSP]:**
- the nonce check before any frame runs;
- nonce consumption by a payment `APPROVE`;
- invalidation by a failing `VERIFY` frame;
- the one-pending-per-sender and 10% replacement policy;
- `MAX_VERIFY_GAS = 100,000`, which now also covers the proof frames.

The consensus and mempool items of §3 therefore still hold.

**What changes for this note:**
- **§3, the signature-hash bullet.** Signature entries become proof frames. The hash covers each proof frame's verifier, `key`, `msg` and proof length, but not the proof bytes. It also covers `nonce_keys`. The accounts in `frame/yul/` read signature-list entries, so they do not run on `7188434f` or later as written.
- **§1, requirement 3 (range check).** An `ARBITRARY` entry becomes a contract verifier in a proof frame. The verifier runs in the pure context and cannot read the nonce. The range check therefore has to move into the account's `VERIFY` code, which can only test claims (`HASCLAIM`). It needs the leaf's window in the claim. A measurement account does this (`frame/README.md`, "LMS under proof frames"; `feedback-brief.md` §7, question 3): the verifier accepts only `key = keccak256(pkHash || floor(q / K))`, and the account tests `HASCLAIM(verifier, keccak256(pkHash || nonce), sig_hash)` [TEST, EELS and Nethermind]. It has no rotation or strategy B, and is not reviewed or model-checked.
- **§1, requirement 3, under keyed nonces.** The new "Nonce Introspection" section says code "should not rely on `TXPARAM(0x01)` being the account nonce". Once a fork allows non-empty `nonce_keys` (EIP-8250), transactions from one sender with different key sets "may all be included with the same `TXPARAM(0x01)` value". The range check `q ∈ [K·n, K·n + K)` with `n = TXPARAM(0x01)` assumes each `n` is consumed once per chain history. Under keyed nonces, a leaf in the window of `n` could authorise more than one included transaction. The [MC] result in §1 would no longer apply. Under that fork, an account must refuse non-empty `nonce_keys`, as EIP-8250 permits (`TXPARAM(0x0D) == 0`), or key its leaf range by key set. The refusal cannot be added earlier: `TXPARAM(0x0D)` is defined by EIP-8250, and on EIP-8141 alone it is an undefined `param`, which halts and would invalidate every transaction. Nor is it needed earlier: while `nonce_keys` must be empty, as at `d44d2fd4`, the argument stands.
- **§7, strategy B, under keyed nonces.** `D` commits the nonce (`TXPARAM(0x01)`) but not `nonce_keys` (`frame/STRATEGY_B.md`). Once a fork allows non-empty `nonce_keys`, a strategy B signature can therefore be included again under another key set, with the same nonce. The EIP's "Nonce Introspection" section names this case: "An authorization bound to `nonce` but not to `nonce_keys` could be replayed under other keys". Strategy A is not affected, because the canonical signature hash covers `nonce_keys`. `Drec` omits the nonce by design and is bound to the tree it retires, which cannot be installed again. Refusing non-empty `nonce_keys` closes this case too. So would binding `D` to the key set (`threat-model.md` T16).
- **§7, strategy B.** "The other signature entries and their schemes" becomes the other proof frames' claims. `D` would also have to leave out the claim that carries it (`feedback-brief.md` §7, question 4).
- **§11, proposed text.** It is written for `ARBITRARY` entries and `VERIFY` frames. The EIP now has a "leanSPHINCS Signature Limit" section, which already says the signer, not the protocol, counts signatures. A note on stateful schemes would sit beside it, reworded for contract verifiers in proof frames (`feedback-brief.md` §7, question 2).

**Since 2026-12-09.** Master was `2a8d5a46` on 2026-12-13. `4ac9c0fd` (#12559, 2026-12-10) prices every encoded frame byte at the floor. `2a8d5a46` (#12912) moves leanSPHINCS to ethereum/lean-sphincs: claim key `keccak256(pk)`, proof `pk (36 B) || signature (5,646 B)`, 21,200 gas, and a limit of 340,000 signatures (standard profile) or 32,610,000 (automated profile) per key. Neither changes the nonce rules, `MAX_VERIFY_GAS` or anything in §3 [SPEC, INSP]. Post #204 (2026-12-13) proposes one EIP-8250 nonce key per one-time key; why that conflicts with the window above and with refusing `nonce_keys`, and what binding it would need, is in `post-204-notes.md`.

**Since 2026-12-17.** Master is `d2bd6d42` (2026-12-18). The signature hash is a 40-byte SHAKE256 output, a claim carries a key and a message of 32 to 64 bytes each, and an account tests for the signature hash with a zero `msg` instead of reading it (#12931, #12954, #12958). The window still moves into the claim key, so the design above carries over, but the claim and `HASCLAIM` encodings in it do not: the 2026-12-08 account must be rebuilt. The claim accounts of Phase 9 are that rebuild for strategy A ([phase9-measurements.md](phase9-measurements.md)). Strategy B has not been ported. The nonce rules and `MAX_VERIFY_GAS` are unchanged [SPEC].

**Since 2026-12-19.** Master is `9d3f9505` (2026-12-21). leanSPHINCS follows lean-sphincs `27c690a` (#12932): a 40-byte public key and message, a 6,772-byte signature, 23,500 gas, and a limit of 130,687 signing requests (standard profile) or 33,981,680 (automated profile) per key; the text now counts every signing request, including repeats and requests that return no signature. Keyed accounts (#12975) and self-paying-only propagation (#12991) are added. `MAX_VERIFY_GAS` and the one-pending-transaction rule are unchanged [SPEC]; nothing in this section has been re-tested at this revision.

**Open:** EIPs PR #12882 was rewritten and no longer changes claims; it now removes proofs from the transaction hash. EIPs PR #12845 moves the transaction to standard SSZ, with SHAKE256/320 tree hashes since it was re-based (head `28729d6a`). Under it, the signature hash becomes the EIP-6493 SSZ signature hash of the payload. `authority-properties.md` §8 describes the fields it commits, as SPEC only.

### 2.2 Related work (2026-12-13)

- **EIP-8310**, "Post-Quantum Keystore for Stateful Keys" (Draft, ethereum/EIPs `104f9902`). Its §4
  makes commit-before-sign normative: the advanced high-water mark is durably persisted "before"
  the signature is released, which is requirement 1. It also defines disjoint **reserved leaf
  ranges** for concurrent signers (exhaustion "MUST cause the signer to refuse rather than wrap or
  borrow"), a **counter mode** whose state is a dedicated store, and refusal to sign on a detected
  high-water regression. It is written for validator keys (leanXMSS), not accounts. PQAA's store
  adds: witness replicas, with safety resting on A-MONO (no witness rolled back) rather than on
  detecting regression from one store; Equivocation, a state in which the store holds two bindings
  for one leaf and fails closed, with an opt-in burn; and the fixes to operator procedures from the
  G1–G5 review (G2 repair from a rolled-back primary, G3 retiring a replica that still exists)
  (`assurance-ledger.md` §5, §7). EIP-8310 does not bind leaves to a nonce, since validators have
  none; requirements 2–5 have no counterpart there.
- **#192** (BlazePhoenix, 2026-12-05): the nonce-as-leaf-index construction (§1, requirement 3).
- **EIP-8483**, "Post-Quantum Material Registration" (Draft, `c0a4ab4c`, 2026-12-13). A system
  contract checks a leanXMSS proof of possession in EL bytecode, "at any leaf index", and says
  preventing leaf reuse "belongs in registration and key management". Post #204 cites it in asking
  whether a stateful scheme could get a protocol verifier (`post-204-notes.md` §5).

### 2.3 Example: leaf reuse on orb-devnet-1 (2026-12-29)

The consensus-layer test network orb-devnet-1 (genesis 2026-12-28) shows how a new network can reset signer
state while the keys live on. Its [spec page](https://notes.ethereum.org/@ethpandaops/orb-devnet-1), read on
2026-12-29, says [INSP]:
- orb-devnet-0's validator keys (leanXMSS) were "converted, not regenerated", and the chain ID was kept;
- Lighthouse and ethlambda start at leaf 200,000, "past every leaf used on orb-devnet-0";
- the other clients "reuse leaves from the start, which the network accepts but which weakens those keys. Don't
  use them for anything of value."

This is a documented choice on a test network with throwaway keys. The page reports no forgery, and we did not
inspect the signatures. Three points carry over to the signers in this note:
- **The network does not catch reuse.** It accepts the signatures, as in §1: only the signer can prevent it.
- **A chain ID is not always enough for requirement 2.** Two networks can share one. A signer that keys its
  store by `(chain, sender, purpose)` must keep that store when a network is relaunched under the same chain
  ID, or use new keys.
- **Skipping ahead works only with a known bound.** Starting at leaf 200,000 is safe because it is past every
  leaf already used. A signer that has lost its state and has no such bound must retire the key.

The scheme and layer differ from ours (leanXMSS validator keys, not LMS account keys), so this illustrates the
hazard and is not evidence about our signer. The model has the same shape of failure in `FS_Bug_Restore` and
`FS_Bug_TwoChains_SeparateStores` (§6).

**Our signer under the same relaunch (2026-12-29).** We put the account back at its first nonce, recovery floor
or epoch, under the same chain ID, and kept the signer's store (`rust/tests/chain_relaunch.rs`, and one test in
each of `claim_operational.rs`, `claim_recovery.rs` and `lean_recovery.rs`).
- **No leaf signs twice [TEST].** The store belongs to the key and records no chain ID, and `next` never goes
  down, whatever nonce the chain reports. This holds for frame, LMS recovery and ERC-1271 keys. The control, a
  fresh store for the same seed, reuses leaf 0. The CLI cannot make one: keygen takes no seed, and a key without
  its state files does not open.
- **An operational key gets stuck [TEST].** The windows of the nonces already used are refused, so at nonce 0 the
  account cannot move with that key. It needs a rotation by the recovery key.
- **The leanSPHINCS recovery signers can refuse too [TEST].** They take the relaunched chain for an old state.
  `pqaa-lean sign-claim-r` refuses until the final block reaches the last one it signed from. `pqaa-lean sign` refuses for
  good if it has signed at a later epoch than the account's, also with `--replace`. Neither has an override.
- **The signer cannot stop replay [INSP].** Everything it signs names the network only by chain ID. If the account
  exists on both networks with the same key and state, anyone can submit the first network's signatures again on
  the second: transactions at their nonces, ERC-1271 approvals, and `Drec`, which has neither nonce nor deadline.
  This reuses no leaf, but it repeats actions the owner meant for the other network.

So the rule for a relaunch is new keys, operational and recovery. Keeping the store protects the leaves only.

## 3. What EIP-8141 guarantees, and what it does not

**Consensus [SPEC]:**
- `tx.nonce == state[tx.sender].nonce` is checked before any frame runs.
- The nonce is incremented only inside `APPROVE` with a **payment** scope (`APPROVE_PAYMENT`
  or `APPROVE_EXECUTION_AND_PAYMENT`). `APPROVE_EXECUTION` alone does not touch the nonce.
- `APPROVE_PAYMENT` requires `sender_approved` already set.
- A reverting or exceptionally halting `VERIFY` frame makes the transaction **invalid**, which
  unrolls `APPROVE`.
- A transaction in which no frame sets `payer` is invalid.
- Once `payer` is set, failures of later `SENDER` frames do not restore the nonce.
- **[SPEC + TEST]** `compute_sig_hash` covers `chain_id`, `nonce`, `sender`, every frame
  (`mode`, `flags`, `target`, `limits`, `value`, `data`), every signature entry (elided bytes by
  length) and both fee fields.
  - EELS rejects cross-chain replay with `INVALID_CHAINID`.
  - EELS rejects cross-account replay of identical signature bytes, through the account's
    `VERIFY` frame.
- `nonce < 2^64 − 1` is checked by EELS (`NonceOverflowError`).

**Mempool policy [SPEC]**, which binds no builder:
- At most one pending frame transaction per sender.
- A replacement should raise both `max_fee` and `max_priority_fee_per_gas` (10% by convention).
- `MAX_VERIFY_GAS` limits validation work.
- Safety arguments must not depend on any of these. The model (§6) lets the builder include
  any valid transaction.

**Not guaranteed by anything on chain:**
- **The nonce is consumed only on a given chain history.** A reorg that drops the including
  block makes the nonce unconsumed again on the new head, and every signature ever released for
  it is valid again there.
- That a leaf was used once.

**I-10, answered.** Only payment approval consumes the nonce. It happens at the
`APPROVE(…PAYMENT)` instruction. It is undone by:
- the approving frame reverting, which can happen only through a reverting call path within
  `resolved_target`, because `APPROVE` itself exits the frame successfully;
- a later `VERIFY` frame failing, which invalidates the whole transaction;
- a reorg removing the block.

Execution approval and payment approval are separate flags. In a sponsored transaction the
nonce is consumed by the **paymaster's** `APPROVE`.

## 4. The admissibility predicate

```text
Admissible(q, n, n₀, K, h) ≜ n ≥ n₀ ∧ K > 0 ∧ K·(n − n₀) ≤ q < K·(n − n₀ + 1) ∧ q < 2^h
```

Here `n` is `TXPARAM(0x01)` and `n₀` is the nonce at which the active tree was installed.

**Integer representation [INSP]:**
- `n < 2^64 − 1` (consensus), and `K` is a small constant, so `K·(n − n₀ + 1) < 2^256`.
- The EVM's `sub` wraps. If an implementation stores `n₀`, it must check `n ≥ n₀` explicitly.
  Without the check, a wrapped `n − n₀` gives an empty range, so the transaction is rejected.
  That is safe by accident and should not be relied on.
- The measured account (`frame/yul/PqaaFrameAccount.yul`) has no `n₀`, which is the same as
  `n₀ = 0`.

**Capacity [INSP]:**
- A tree serves nonces `n₀ … n₀ + ⌊2^h / K⌋ − 1`.
- There are `K − 1` replacements per nonce.
- The account must rotate (§7) before `n − n₀` reaches `⌊2^h / K⌋`.
- Retransmitting an already-signed transaction costs no leaf.

**What the range check buys [MC]:**
- It makes a leaf usable only at one nonce. A leaf double-signed by a faulty signer then
  threatens only that nonce:
  - `FS_Bug_ReuseOld_NoRange`: without the range check, a stale signer reusing a leaf from
    consumed nonce 0 lets the adversary forge an arbitrary transaction at nonce 1.
  - `FS_ReuseOld_Range_NoReorg`: with the range check, the same signer fault is harmless.
  - `FS_ReuseOld_Range_Reorg`: the same fault becomes exploitable again after a reorg brings
    nonce 0 back.
- So the range check bounds damage. It does not replace signer durability, and "consumed"
  means **final**, not "included".

**What it does not buy:**
- `TXPARAM(0x01)` is the **transaction's** nonce, the sender's. Used as a paymaster for other
  senders, an account would key its leaves to someone else's nonce. So the account approves only
  when `TXPARAM(0x02)` is itself (§9, M1, fixed).
- Cross-chain and cross-account replay are already prevented by the signature hash, not by the
  range.

## 5. Invariants

| ID | Invariant | Enforced by | Evidence |
|---|---|---|---|
| I-01 | Consumed keys never return (`U` monotone) | **Signer only** | [MC] `ConsumedMonotone` holds in `FS_Safe_A`/`FS_Safe_B`; violated by `FS_Bug_UnconsumeOnReorg_Mono`. [MC] `KeyStore.tla` `MonoNext` under A-MONO (an existing result) |
| I-02 | One message per key; retransmitting an identical signature is not signing | **Signer only** | [MC] `NoDoubleSign`; violated by `FS_Bug_ReleaseFirst`, `FS_Bug_ChainDerived`, `FS_Bug_UnconsumeOnReorg`, `FS_Bug_TwoChains_SeparateStores`. Retransmission is modelled: `Include` may re-include any released transaction |
| I-03 | A signature for nonce `n` authorises nothing at another nonce | Protocol (signature hash) + verifier (range) | [SPEC]; [TEST] `replay_against_advanced_nonce` rejected (`NONCE_MISMATCH_TOO_LOW`); [MC] `Authentic` |
| I-04 | Reorgs never release keys | **Signer only** | [MC] `FS_Bug_UnconsumeOnReorg`: Sign, Include, Reorg, Sign gives a double-signed leaf in 4 steps |
| I-05 | Removing `VERIFY` frames leaves execution unchanged | Protocol (`VERIFY` = `STATICCALL`, only `APPROVE` writes) | [SPEC]. The design adds no `VERIFY` writes. [INSP] the measured account writes nothing |
| I-06 | Authentication commits to every later `SENDER` frame and every execution-relevant field | Signature hash (strategy A) or the account's digest (strategy B) | [SPEC] Execution Approval section; [MC] `FS_Bug_B_NoFrames`, `FS_Bug_B_NoCap`; [TEST] strategy B: 10 post-signing changes rejected, each with an included re-signed control (`frame/eels_strategy_b.py`), and 18 field changes in Rust (`rust/tests/frame_strategy_b.rs`) |
| I-07 | No interchange across accounts, chains, trees, epochs or purposes | Signature hash (chain, sender) + per-namespace keys | [TEST] cross-chain, cross-account, other-tree and wrong-root cases rejected; [MC] `FS_Bug_TwoChains_SeparateStores` (one key, two nonce sequences, two stores) violates `NoDoubleSign` in 2 steps |
| I-08 | Recovery restores capacity without reviving retired authority | Verifier (active tree only) + finality | [MC] `FS_Bug_RotKeepsOld`; `FS_Bug_LeakBeforeFinal` (a leaked retired tree is active again on a fork that drops the rotation). [TEST] `PqaaFrameAccountR` on EELS and Nethermind: after a rotation the retired tree is rejected at its own window and at the new tree's; a retired tree cannot be installed again; only the recovery tree rotates (`frame/ROTATION.md`) |
| I-09 | Crash, restore or concurrency never permits reuse | **Signer only** | [MC] `FS_Bug_ReleaseFirst`, `FS_Bug_ChainDerived`, `FS_Bug_Restore`; existing `KeyStore.tla` (`KS_AMONO*` hold, `KS_ALL`/`KS_PARTIAL`/`KS_RACE` violate); [TEST] `rust/tests/keystore_crash.rs` |
| I-10 | Exactly which approvals consume the nonce | Protocol | [SPEC] §3 |

## 6. Model: `tla/FrameSigner.tla`

**Separate state machines:**
- **Signer.** Durable `U`, volatile `vol`, backups.
- **Chain per domain.** A sequence of blocks, nonce = position, reorgs, a moving base fee, and
  rotations authorised by a recovery key.
- **Adversary.** It keeps every released signature, including those from orphaned blocks. It
  builds blocks and includes any admissible transaction it can construct.

**Cryptographic assumptions, stated rather than proved:**
- **C1.** Two messages on one leaf let the adversary sign anything on that leaf.
- **C2.** Trees are independent.
- **C3.** The recovery key is not forged.
- **C4.** The signed digest is `Msg(tx)`.
- **Leaked.** A retired tree's secret may be learnt, since compromise is the usual reason to
  rotate.

**Constants.** `K = 2`, two nonces per tree, two trees, three blocks, two execution choices,
two fee levels. Where enabled: one reorg of depth ≤ 2, one crash, one restore. Liveness runs
have no reorgs or crashes, one execution choice and one nonce per tree.

| Config | Change from the safe model | Checks | Result | Distinct states | Counterexample |
|---|---|---|---|---|---|
| `FS_Safe_A` | none: sign the canonical hash | TypeOK, NoDoubleSign, Authentic, ConsumedMonotone | holds | 8,978,458 | |
| `FS_Safe_B` | fee-agnostic digest over frames + cap, cap checked | same | holds | 18,430,626 | |
| `FS_TwoChains_SharedStore` | one key on two chains, one consumed set | TypeOK, NoDoubleSign, Authentic | holds | 2,832,898 | |
| `FS_ReuseOld_Range_NoReorg` | stale signer reuses an old leaf; range check; no reorg | Authentic | holds | 1,778,798 | |
| `FS_Bug_ReleaseFirst` | release before persisting | NoDoubleSign | violated | 118 | Sign, Crash, Sign |
| `FS_Bug_ChainDerived` | allocation from chain nonce + memory only | NoDoubleSign | violated | 95 | Sign, Crash, Sign |
| `FS_Bug_UnconsumeOnReorg` | reorged leaves returned to the free set | NoDoubleSign | violated | 276 | Sign, Include, Reorg, Sign |
| `FS_Bug_UnconsumeOnReorg_Mono` | same | ConsumedMonotone | violated | 80 | Sign, Include, Reorg |
| `FS_Bug_Restore` | durable store restored from a backup | Authentic | violated | 505 | Sign, Restore, Sign, Include (forged) |
| `FS_Bug_ReuseOld_NoRange` | stale leaf reuse, no range check | Authentic | violated | 326 | Sign, Include, ReuseOld, Include (forged) |
| `FS_ReuseOld_Range_Reorg` | stale leaf reuse, range check, reorg | Authentic | violated | 1,171 | Sign, Include, ReuseOld, Reorg, Include (forged) |
| `FS_Bug_B_NoFrames` | B digest omits the frames | Authentic | violated | 22 | Sign, Include (other frames) |
| `FS_Bug_B_NoCap` | B cap not enforced | Authentic | violated | 16 | Sign, Include (fee above cap) |
| `FS_Bug_RotKeepsOld` | verifier still accepts the retired tree | Authentic | violated | 86,836 | RotateAuth, Include, Sign, Include, Sign, Include, Leak, Reorg, Include (old tree) |
| `FS_Bug_LeakBeforeFinal` | retired tree leaks before the rotation is final | Authentic | violated | 2,532 | RotateAuth, Include, Leak, Reorg, Include (forged on old tree) |
| `FS_Bug_TwoChains_SeparateStores` | one key on two chains, a store per chain | NoDoubleSign | violated | 27 | Sign (A, nonce 0), Sign (B, nonce 0): leaf 0 twice |
| `FS_Live_Rot` | rotation on exhaustion; SF inclusion; fee low infinitely often | Progress | holds | | |
| `FS_Live_NoRot` | no rotation | Progress | violated | 22 | tree exhausted |
| `FS_Live_K1_FeeFairness` | `K = 1` | Progress | holds | | retransmission suffices |
| `FS_Live_NoFeeFairness` | `K = 1`, the base fee may stay high | Progress | violated | 34 | the only leaf was signed at the low fee |
| `FS_Live_K2_NoFeeFairness` | `K = 2`, the base fee may stay high | Progress | holds | | the second leaf signs the top fee |

**Fairness.**
- Strong fairness on inclusion: a transaction includable infinitely often is eventually
  included. Weak fairness is not enough. TLC found a cycle in which the base fee flips and the
  transaction is never continuously includable.
- Weak fairness on signing and on rotation.
- `FeeFairness`: the base fee returns to its minimum infinitely often.

**Liveness conclusion [MC]:**
- `K` buys fee responsiveness, not liveness. With `K = 1` an account makes progress as long as
  the fee it signed eventually clears.
- `K` must be at least the number of fee steps the wallet may need before the fee falls back.
- Rotations are a finite resource. The first `FS_Live_Rot` run used a rotation early and
  stalled when the second tree ran out.

**Limits.**
- Small bounds and one key per domain.
- Fee levels are abstract.
- The digest is a tuple. Hash collisions and LMS internals are out of scope (C1–C4).
- Paymasters are not modelled; see M1 in §9.

## 7. Fee replacement: strategy A versus strategy B

**Strategy A: sign the canonical signature hash (`TXPARAM(0x08)`).**
- Every distinct variant costs a leaf. Retransmitting the same bytes costs none.
- Nothing new to get wrong in the digest: the protocol defines it.
- `K` caps the number of variants per nonce.
- **[TEST]** Measured on EELS and Nethermind (`frame/README.md`).
- **[MC]** `FS_Safe_A`.

**Strategy B: a fee-agnostic digest computed by the account.**
- The signature is verified over `D = H(domain ‖ chain_id ‖ sender ‖ nonce ‖ frames ‖ cap ‖ …)`
  and the account checks `TXPARAM(0x04) ≤ cap`.
- EIP-8141's `max_fee` is a **total** in wei, not a per-gas price, so one comparison bounds the
  payer's whole exposure.
- **[MC]** `FS_Safe_B` holds. `FS_Bug_B_NoFrames` and `FS_Bug_B_NoCap` show that omitting the
  frames or the cap check is enough to break it.
- **Implemented:** `frame/yul/PqaaFrameAccountB.yul`, with `D` specified in
  [`frame/STRATEGY_B.md`](../frame/STRATEGY_B.md). The cap is the VERIFY frame's 32-byte data.
  There are three encoders (Yul, Python, Rust).
  - **[TEST]** Yul = Python on EELS; Rust = Python on 14 vectors; Rust = Yul end to end.
  - **[TEST]** One leaf for four fee variants; `max_fee > cap` refused on EELS and by
    Nethermind's pool.
  - **[TEST]** Four strategy-B transactions included on Nethermind with gas identical to
    EELS. All 33 strategy-B EELS cases give the same outcome on Nethermind.
- **On proof frames (version 3, EIP-8141 `2a8d5a46`; update 2026-12-14):**
  `frame/yul/PqaaProofAccountB.yul`, `frame/STRATEGY_B.md` "Version 3". The account tests the claim
  `(verifier, keccak256(pkHash ‖ nonce), D)`. `D` leaves out each proof frame's claim (no frame can
  read it; `D` commits its length) and, deliberately, each proof frame's declared execution limit:
  an exception to "both `limits`" below, which applies to the frames that execute calls. The
  account refuses proof frames to any contract verifier other than its own, since `D` cannot cover
  their claims.
  - **[TEST]** EELS `forks/bogota` @ `ab54779a2` (`3506d51`): 47/47 cases; the same bytes at three
    fees and three proof limits; 9 post-signing changes rejected, each with a re-signed control.
  - **[TEST]** geth `hegota-devnet-0` @ `94a7e8fa45` (`a17e78f`): 24/24; one signature refused at
    prefix 100,001 and at one gas below its need, included at exactly 100,000.
  - **[ARITH]** declared exactly, 89% of H5/W2 and 72% of H10/W2 signatures fit 100,000 (`6d28d66`).
  - **[MC]** `FS_Safe_B_PL_Small` holds with the proof limit out of `D` (small bounds, no reorgs);
    `FS_Bug_B_SenderLimitOut` and `FS_Bug_B_NoCap_PL` break `Authentic` (`9f46d05`,
    `tla/README.md` §8.1).

**What `D` must cover [SPEC + INSP]:**
- `chain_id` (via `CHAINID`), `sender`, `nonce`.
- For **every** frame: `mode`, `flags`, `target`, both `limits`, `value` and `data`.
  - Leaving out the `SENDER` frames' gas limits lets a relayer starve them. The transaction is
    included, execution fails, the nonce is consumed and fees are charged.
  - Leaving out `VERIFY`/`pay` frames lets a relayer change who pays, and in what order.
- The atomic-batch flags.
- `blob_versioned_hashes`.
- The other signature entries and their schemes.
- `max_priority_fee_per_gas` may be left out. It only splits a total already bounded by
  `max_fee`.

**Costs of B:**
- **Gas.** Computing `D` in `VERIFY` means reading every frame (`FRAMEPARAM`, `FRAMEDATACOPY`)
  and hashing it. **[TEST]** EELS: about +1,300 gas over A for two frames, +340 per extra frame,
  about 0.36 per byte of frame data. The 32-byte cap adds 2,048 gas where the calldata floor
  binds.
- **Encoding risk.** `D` is a new, hand-written serialisation, and any omission is an
  authorisation bug: the "unchecked fields" class the EIP warns about.
- **v1 limits.** Only `ARBITRARY` signature entries are accepted. An empty target and an
  explicit sender target hash the same, and so do an empty `msg` and an all-zero `msg`. No
  on-chain reader can tell those pairs apart (`frame/STRATEGY_B.md`).
- **Who can bump the fee.** Anyone holding the signature can submit at any fee up to the cap.

**Recommendation.**
- **Strategy A by default**, with `K` sized for the wallet's fee policy (§6, liveness). It adds
  no encoding of its own.
- **Strategy B where fee bumps must not cost leaves.** It now has the three things this section
  required:
  - a published field list (`frame/STRATEGY_B.md`);
  - differential tests;
  - measured gas.

  One change to the requirement: `D` cannot equal `compute_sig_hash` with the fees masked,
  because raw targets and signers are not readable on chain. The differential tests are
  therefore Yul against Python against Rust, plus mutation tests on EELS.
- Strategy B is still unaudited. Treat it as a candidate design, not a recommendation for
  production.

## 8. Cross-client evidence

**[TEST] EELS, `frame/eels_run.py --negative-only`** (`frame/results/eels-negative.csv`). H5/W2,
account nonce 2, admissible leaves `[8, 12)`:

| Case | Result | How |
|---|---|---|
| lower boundary `q = 8` | included | |
| upper boundary `q = 11` | included | |
| `q = 7`, `q = 12` | rejected | `VERIFY` frame failed |
| signature for nonce 2 replayed at account nonce 3 | rejected | `NONCE_MISMATCH_TOO_LOW` (protocol) |
| flipped bit in a chain value, the randomiser, or the auth path | rejected | `VERIFY` |
| one trailing byte (committed length +1) | rejected | `VERIFY` (exact-length check) |
| one byte truncated | rejected | `VERIFY` |
| wrong tree root in storage | rejected | `VERIFY` |
| valid signature from another tree with the same parameters | rejected | `VERIFY` |
| signed for chain 2, run on chain 1 | rejected | `INVALID_CHAINID` (protocol) |
| account A's signature bytes reused by account B with the same key | rejected | `VERIFY` (the sender is in the hash) |
| `VERIFY` limit 50,000 | rejected | out of gas in `VERIFY` |
| the account named as payer for another sender with the same key (M1) | rejected (included before the fix) | `VERIFY` (sender check) |

**Nethermind** (`master-71667a0`; `frame/results/nethermind/`):
- Pool admission and block inclusion for 10 valid transactions, all identical to EELS.
- Pool refusal for an over-budget `VERIFY`.
- **Every EELS case above, and the 33 strategy-B cases, give the same outcome on Nethermind**
  (`nethermind_run.py negatives`; 49 cases, each from its own account with the EELS pre-state).
  The 18 included have identical gas. The 31 rejected are refused by the pool. Nethermind does
  not report which check reverted, so the cause of each refusal comes from EELS and, for
  strategy B, from the re-signed controls. Inclusion by a builder that skips the pool is not
  tested.

**Rotation** (`PqaaFrameAccountR`, `frame/ROTATION.md`): 43 cases on EELS, several
transactions each in one block, and the same 43 on Nethermind with identical outcomes, gas,
events and final storage (§9, M2).

**Not tested on any client:**
- concurrent signing, crash during signing, exhausted allocation or tree, and reorgs.

Those are signer-side or need a multi-block harness. They are covered only by the model and,
for the Rust key store, by its own tests (`rust/tests/keystore_crash.rs`,
`rust/tests/frame_keystore.rs`, `rust/tests/frame_rotation.rs`).

## 9. Audit of the existing implementation

| ID | Finding | Status |
|---|---|---|
| H1 | The Rust signer has no frame-transaction path. `reserve()` allocates sequentially, with no per-nonce window. `sync_with_chain` assumes leaf = nonce (`rust/src/keystore.rs:788`), which is true for `PQAuthorityAccount.sol` (`q == nonce`, line 356) but not for frames (`q ∈ [4n, 4n+4)`). `frame/lms.py` called the Rust crate "production signing" for frames; corrected. | [INSP] confirmed. **Fixed:** frame keys in `rust/src/keystore.rs` (`frame_sign`, `frame_sync`, `--frame-k`) and the EIP-8141 signature hash in `rust/src/frame.rs`. [TEST] hash = EELS on 11 vectors; [TEST] `rust/tests/frame_keystore.rs`, including 280 crash runs; [TEST] EELS includes transactions `pqaa frame-sign` signed (`frame/rust_signer_e2e.py`); [MC] `tla/KeyStoreFrame.tla`: `KSF_AMONO_Small` holds (39.5M distinct states after the Phase 3 retry repair; 34.6M at B) and the negative controls fail. The larger `KSF_AMONO` is INCOMPLETE: 121M distinct states in its 30-minute budget with no violation (an earlier 92-minute run, before that repair, reached 393M; see `tla/README.md` §9) |
| H2 | Rollback detection needs a witness replica on independent media. The spec says MUST (`protocol-spec.md` §7.2), but the key store defaults to none (`keystore.rs:442`) and checks independence by path only. With no witness, restoring a snapshot re-issues leaves: `KS_ALL`. | [INSP] confirmed |
| M1 | `PqaaFrameAccount.yul` approves without checking `TXPARAM(0x02) == ADDRESS`. Used as a paymaster (`APPROVE_PAYMENT` does not require `resolved_target == tx.sender` [SPEC]), its range is keyed to other senders' nonces, so senders at the same nonce share its `K` leaves. Fix: require `TXPARAM(0x02) == ADDRESS()`, or a separate key namespace per sponsored sender. | [SPEC + INSP] **Fixed:** the account now requires `TXPARAM(0x02) == ADDRESS()` (+23 gas per `VERIFY`). [TEST] EELS: before the fix, a sponsored transaction naming the account as payer for another sender holding the same key was **included**; after it, rejected. Nethermind `master-71667a0`: rejected after the fix (`VERIFY` reverted). Before the fix, the pool refused it only by mempool policy (`SLOAD outside tx.sender storage`), which a builder need not apply |
| M2 | The measured account has a fixed key (storage slots 0 and 1): no rotation, and exhaustion after `2^h / K` nonces (8 at H5). | [INSP] confirmed. **Addressed by a variant:** `frame/yul/PqaaFrameAccountR.yul` adds a recovery tree that installs a new operational tree (`frame/ROTATION.md`). A recovery signature authorises a rotation and nothing else (frame 0, then `rotate` as the last frame, with at most a sponsor's VERIFY between); recovery leaves are admitted from a floor that each rotation raises, so an attacker holding the operational key and racing rotations can delay recovery but not lock it out; a drained account recovers through a sponsor; retired trees cannot return; the new tree starts at the next nonce. Three adversarial reviews found the lockout, the over-broad approval, the drain and an unchecked `rotate` value; all are fixed. The third, of the sponsor slot, found no break but mempool liveness limits: Nethermind holds one pending transaction per contract paymaster, so an open contract sponsor can be blocked by anyone (shown on Nethermind by `nethermind_run.py sponsor-cap`), and a contract sponsor that reads its own storage, balance, the block number or the timestamp is refused by the pool (`sponsor-state`); a contract sponsor that checks its authoriser's secp256k1 signature (`frame/yul/SigSponsor.yul`) is admitted and included, and a third party cannot occupy its pending slot (`sponsor-sig`, `sponsor-cap`); an EOA sponsor is not capped, and a drained account's EOA-sponsored rotation is included on EELS and Nethermind. [TEST] EELS 43 cases; Nethermind the same 43, identical; Rust recovery keys (`--recovery`, `frame-sign --recovery-floor`) and end to end. Costs +2,214 gas per operational `VERIFY`. `PqaaFrameAccount` itself is unchanged and still has a fixed key. The recovery tree cannot be rotated, so it bounds the number of rotations |
| M3 | The ERC-1271 path (leaf = nonce) and the frame path (`[4n, 4n+4)`) map the same leaves to different operations. One tree serving both guarantees reuse unless one store allocates for both. Use one tree per `(chain, account, purpose)`. | [INSP]; [MC] by analogy with `FS_Bug_TwoChains_SeparateStores` |
| M4 | NIST SP 800-208 §8 expects key generation and signing in a hardware module, with no export or cloning of private state. The software key store (plaintext seed file, restorable backups) does not meet it. The repo cites SP 800-208 for the scheme and the encoding; no document should be read as claiming conformance. | [INSP]; SP 800-208 not re-read here |

## 10. Separation from ERC-1271, ERC-8001 and ERC-8107

| Layer | Authority | Key namespace |
|---|---|---|
| EIP-8141 | transaction authentication (`VERIFY`) | tree per `(chainId, sender)`, nonce-derived range |
| ERC-1271 / PQAA account | contract signatures, grants | tree per account, leaf = account nonce, on-chain used-bitmap |
| ERC-8001 | coordination intents, acceptances | signs through ERC-1271; same namespace as the account's 1271 path |
| ERC-8107 | trust and participation | no signing key of its own |

One LMS tree must not serve two of these allocation rules. The rules are independent functions
from different counters to leaves, so one tree serving two of them reuses leaves by
construction. Separate trees cost only key generation and a second root in storage. The
domain-separated digests (EIP-712 domain, frame signature hash) already prevent cross-protocol
*message* confusion. They do not prevent *leaf* reuse, which is the property that matters for
one-time keys. No change to ERC-8001 or ERC-8107 is needed.

## 11. Proposed EIP-8141 Security Considerations text

> **Stateful signature schemes.** Some `ARBITRARY` schemes, such as LMS and XMSS (NIST SP
> 800-208), use one-time keys: two signatures on different messages from one key can let an
> attacker forge others. A `VERIFY` frame cannot record that a key was used, and a chain
> reorganisation can make a consumed nonce, and every signature released for it, valid again.
> The signer's durable record of used keys is therefore the only protection against reuse. A
> key is used when a signature is first produced, before it is released, and it does not become
> unused when the transaction is replaced, evicted, dropped or reorganised out. Retransmitting
> an already-signed transaction does not use another key. Every other change, including a fee
> bump, changes the signature hash and needs a new key. A verifier can limit the damage of a
> signer failure by admitting only keys from a range derived from the transaction nonce
> (`TXPARAM(0x01)`). A key whose nonce is final then authorises nothing, and a range of `K`
> keys allows `K − 1` replacements per nonce. One set of keys should not serve more than one
> sender, chain or nonce sequence. Accounts should provide a rotation or recovery path that does
> not depend on the exhausted keys, and should treat a rotation as effective only once it is
> final.

This text proposes no consensus change, no `VERIFY` writes and no LMS-specific structure. It
uses no MUST about wallets, which the protocol cannot enforce.

## 12. Limitations and open questions

- The durable frame signer (H1, fixed) has been run on EELS and, since Phase 5, on Nethermind
  through direct block validation (`frame/nethermind_engine.py rust-signer`). Its
  model check holds only at small bounds (`KSF_AMONO_Small`: N = 3, ≤ 1 crash, no outage). The
  larger `KSF_AMONO` (N = 4, ≤ 2 crashes, ≤ 1 outage) did not finish. The
  frame gas results still use `frame/lms.py`, which signs the same bytes.
- Strategy B is implemented and measured, but not audited. It supports only `ARBITRARY`
  signature entries, and same-nonce fee replacement was not exercised on Nethermind.
- Nethermind has run every EELS negative case and every rotation case, and, since Phase 5, reorgs by direct block validation (`frame/nethermind_engine.py reorg`).
- The model's bounds (§6). Liveness assumes strong fairness on inclusion and that fees fall
  back. Neither is guaranteed in a real fee market.
- HSS (`L > 1`) to extend capacity is not supported by the account or the frame verifier.
- Rotation (M2) exists in a variant, `PqaaFrameAccountR`, which is not audited, and with
  strategy B on its operational path in `PqaaFrameAccountRB` (42 cases on EELS and Nethermind,
  identical; one independent review of the combination, no Critical, High or Medium issue).
  Strategy B's digest is at v2, which admits protocol-validated sponsor entries (one
  independent review, no Critical, High or Medium issue). Its recovery
  tree cannot itself be rotated, and its recovery leaves are not in the TLA+ model (which
  assumes the recovery key is safe, C3). M1 is fixed by the sender check. Sponsorship of a PQAA account by a *PQAA* payer
  would need a per-sender key namespace, which is not built.
- SP 800-208 conformance (M4) is not claimed and not met.
