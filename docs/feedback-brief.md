# PQAA: a brief for the EIP-8141 authors

**What we ask of you:** read §1–§4 (about fifteen minutes), then answer whichever questions in
§7 you can. Short answers help. "This is wrong because…" helps most.

## 1. What this is

PQAA is a research prototype of post-quantum transaction authority for Ethereum accounts,
built on LMS (RFC 8554), a stateful hash-based signature scheme. It has three parts:

- **A key store** (`rust/`, `pqaa`). It signs with LMS one-time keys and is built so that no
  one-time key signs two different messages, through crashes, restores from backup, concurrent
  requests and operator procedures, provided no witness replica is ever rolled back (A-MONO,
  §5.1). This is the part with the most evidence, and it does not
  depend on EIP-8141.
- **EIP-8141 frame accounts** (`frame/`), in three generations. §2 gives the revision and client of each.
  - The full accounts (rotation, recovery, strategy B) verify an LMS signature in a `VERIFY` frame. They
    target an earlier revision of EIP-8141, with signature entries.
  - Two accounts for the first proof frames: `PqaaProofAccount` (strategy A) and `PqaaProofAccountB`
    (strategy B), with the contract verifier `LmsProofVerifier`.
  - Claim accounts for the claim format now on master: `PqaaClaimAccountZ`, with the contract verifiers
    `LmsClaimVerifierA` and `LmsClaimVerifierD` (strategy A). Question 3 (§7) is about these.

  The Yul accounts are research artifacts and have not been audited.
- **An ERC-1271 account** (`contracts/`) with scoped, revocable delegation: the original v0.1
  design (`docs/protocol-spec.md`). It is not needed for anything below.

None of the frame accounts is deployed to a public network. The v0.1 ERC-1271 account is
deployed on Sepolia, a testnet, and is not audited (`results/2026-12-29-sepolia-de21100/`).

## 2. Which EIP-8141 we tested

**On master (`b02c5f5f`, read 2026-12-30), LMS as measured here (32-byte hashes) has no advantage over leanSPHINCS on price
and public admission together.** The deciding reason is now admission:
- **Admission.** #12991, merged on 2026-12-21 as `992090a6`, lets the public mempool carry only proofs for protocol verifiers.
  Transactions that use a contract verifier, ours included, are valid in a block but not publicly propagated, at any
  `MAX_VERIFY_GAS` [SPEC].
- **Price.** LMS is cheaper. #12932 (`4f04861d`) made the leanSPHINCS signature longer, and a transfer now costs 352,744 gas
  [TEST, §3]. LMS costs 314,408 at H5/W2 and 324,648 at H10/W2, 11% and 8% less [ARITH]. H10/W4 is 1.34× cheaper at its
  99.99th-percentile declared limit, 262,443 gas under strategy A [ARITH on TEST], but its prefix never fits `MAX_VERIFY_GAS` =
  100,000 [ARITH on TEST costs].

At `cb3cde07` (2026-12-19) it was the other way round for W2: leanSPHINCS cost 289,800 [TEST], less than LMS W2
([proof-floor-12919-report.md](proof-floor-12919-report.md) §5). The LMS costs were measured there. Since then
one rule that prices those transactions has changed: from `b02c5f5f` (#12845) the floor counts 70 bytes per frame plus its
data, not the frame's RLP bytes [SPEC]. That adds 8,064 gas to each LMS floor and 8,128 to the leanSPHINCS one [ARITH]. The
execution side is unchanged, and it sets H10/W4's price. No client was run at `b02c5f5f` itself.

Some terms. Under strategy A the LMS key signs the canonical signature hash. Under strategy B it signs a digest
computed by the account, which leaves out the fees and the proof frame's declared limit. The *prefix* is the declared
gas that a pool counts against `MAX_VERIFY_GAS`. *Design A* and *design D* are two forms of the claim key, both under
strategy A: a hash of the public key and the nonce window, or the plain bytes of both (§7, question 3).

Each result was checked at one revision. Appendix A lists what changed between them.

| Result | EIP-8141 revision | Clients | Evidence |
|---|---|---|---|
| Full accounts: `VERIFY` gas, rotation, recovery, strategy B version 2 (§5.2) | `dc5d5fa6` | EELS `52ca492`, Nethermind `master-71667a0` | [TEST] |
| The central claim (§4) | `dc5d5fa6` | none: specification and models | [SPEC], [MC] |
| Proof frames, strategy A: gas and prefixes (§5.5) | `d44d2fd4`, and with the `4ac9c0fd` floor | EELS `forks/bogota`, Nethermind `bogota-devnet-3`, geth `hegota-devnet-0` @ `94a7e8fa45` | [TEST] |
| Proof frames, strategy B version 3 (§5.5) | `2a8d5a46` | EELS `forks/bogota` @ `ab54779a2`, geth `hegota-devnet-0` @ `94a7e8fa45` | [TEST]; shares that fit [ARITH] |
| A leanSPHINCS transaction (§3) | `2a8d5a46` | EELS PR #4175 | [TEST] |
| Claim accounts, strategy A: gas, negative cases (§7, question 3) | `d2bd6d42` | EELS PR #4209 with our patches for #12958 and #12966, Nethermind PR #17051 @ `a24e8a9956` (intrinsic cost still 12,000) | [TEST]; shares that fit [ARITH] |
| LMS and leanSPHINCS costs at the 48-gas floor (§3) | `cb3cde07` | Nethermind `888e47a1` merged with PR #17051 | [TEST]; ranges [ARITH] |

What we found about `MAX_VERIFY_GAS`, which is 100,000 at every revision so far. W4 never fits it [ARITH on TEST costs]. These
results are about the gas limit alone: since #12991, fitting it no longer gets a contract verifier's proof into the public mempool.
- **Under strategy A, no LMS set fits at a fixed declared limit.** A wallet that counts chain hashes before signing
  gets most W2 signatures under the limit, at `d2bd6d42`: 99.4–99.9% with the key in code; with the key in storage, 89.1–93.9%
  (design A) or 61.0–89.1% (design D) [ARITH on TEST costs] ([phase9-measurements.md](phase9-measurements.md) §2).
- **Under strategy B, most W2 signatures fit:** an estimated 89% at H5/W2 and 72% at H10/W2, at `2a8d5a46` [ARITH]
  (`frame/STRATEGY_B.md`, "Version 3").
- geth `hegota-devnet-0` enforces the 100,000, with no flag to raise it [TEST, INSP] (`frame/results/geth-proof/`).
  Nethermind's pool default is 300,000 (master `9c9ec3a26b`, checked 2026-12-13) [INSP]; §5.5 has an exception.
- Before proof frames, at `dc5d5fa6`, one `VERIFY` frame used 87k–97k gas at W2, 97k–106k at W1 and 148k–176k at W4,
  minimum to maximum over H5 and H10 [TEST, EELS] (`frame/README.md`).

## 3. Relation to leanSPHINCS

EIP-8141 at `7188434f` gives the reason for a stateless scheme in its own words:

> It is stateless: unlike a stateful hash-based scheme, its signer keeps no index whose reuse
> would break the key, so one key can sign from several devices and be restored from a backup.

That is the problem PQAA's key store exists to solve.

On cost, proof bytes are priced as well as execution, so the comparison depends on the calldata floor. All LMS costs
in this section are under strategy A.

**On master (`b02c5f5f`)**, the floor prices a protocol verifier's proof bytes at 48 gas and a contract verifier's at 64
(#12919). The leanSPHINCS signature is 6,772 bytes since #12932. Since #12845 the floor also counts 70 bytes per
frame plus its data. A leanSPHINCS transfer costs **352,744 gas** [TEST: charged by a Nethermind build of #12845,
`results/treehash-devnet-1-a33d1465/`], and a call with 68 bytes of data 357,096 [ARITH:
`results/nethermind-proof-floor-1d62dd5e/`]. Before #12845 (`9d3f9505` to `0bdafbfe`) they were 344,616 and 349,096 [ARITH:
`frame/phase9_floor_12919.py`]. Against the transfer:
- LMS W2 is cheaper: 314,408 at H5/W2 and 324,648 at H10/W2, 11% and 8% less [ARITH: `9,000 + 64 × (3 × 70 + data)`, with
  4,562 and 4,722 bytes of data]. Before #12845 they were 306,344 and 316,584 [TEST].
- H10/W4 at the 99.99th-percentile limit is **1.34× cheaper**: 262,443 [ARITH on TEST]. Its execution side sets this price, not the floor.
- H10/W4 with the exact limit is 1.48–1.68× cheaper: 210,041–238,903, for a wallet that counts chain hashes before
  signing [ARITH on TEST]. This is the range of our EELS samples, over design A with the key in storage and design D
  with the key in code. Four samples on Nethermind cost 200,245–207,119 [TEST]
  (`frame/results/nethermind-proof-floor-12919/`).

**At `cb3cde07`**, with the 5,646-byte signature, the leanSPHINCS transfer cost 289,800 and the call 294,280. We calculated both
[ARITH], and a Nethermind build with #12919 then charged the same [TEST]. LMS W2 was dearer than that, and H10/W4 at the
99.99th-percentile limit 1.10× cheaper. No EELS revision we have runs #12919.

The last range is not the strategy B range for W4 in §5.5 (219k–244k). That one is at `2a8d5a46`, where the intrinsic
cost was 12,000 and not 9,000. It also covers H5 as well as H10, and strategy B's larger `VERIFY` frame.

See [proof-floor-12919-report.md](proof-floor-12919-report.md), which also covers sponsored recovery.

At `2a8d5a46` the leanSPHINCS protocol verifier takes a constant 21,200 gas of
execution for a 5,682-byte proof (a 36-byte public key and a 5,646-byte signature) [SPEC]. Our LMS
verification runs as EVM code and takes 84k–177k gas, in a `VERIFY` frame at `dc5d5fa6` or in a
contract verifier's proof frame at `d44d2fd4` (§5.2, §5.5) [TEST]. Per transaction the picture
changes, because proof bytes are priced too. An LMS H10/W4 signature is 2,512 bytes, a little
under half a leanSPHINCS signature (2,512 against 5,646; with the public keys the proofs are 2,576
against 5,682 bytes, 45%). It was a third before `2a8d5a46`.

With the `4ac9c0fd` floor (`FRAME_TX_INTRINSIC_COST` 12,000 plus 64 gas per byte of every encoded
frame), the floor sets the price of a leanSPHINCS transaction. We measured one on EELS PR #4175
(open; it implements `2a8d5a46` on a base that includes the `4ac9c0fd` floor): with a proof frame,
a `VERIFY` frame and one `SENDER` frame, the frames encode to 5,829 bytes for an ETH transfer and
5,899 for a call with 68 bytes of data, and the transaction costs **385,056 and 389,536 gas**,
exactly the floor [TEST, EELS] (`frame/results/eels-leansphincs-4175/`). At `1f9cc159` the same
frames came to about 7,890–7,950 bytes, a floor of about 517k–521k [ARITH]. The proof frame's data
shrinks by 2,058 bytes, not 2,090: the claim still carries a 32-byte key, now `keccak256(pk)`. The
proof frame also needs a declared limit of 21,300, not 21,200: the warm access to the verifier is
paid from the frame's limit [TEST, INSP].

Before #12966 and #12919, our H10/W4 transactions cost 265k on proof frames at the 99.99th-percentile declared
limit, with or without the `4ac9c0fd` floor, against 322k–324k for H10/W2 [TEST, EELS]; the proof frame
charges its declared limit, not the gas used (`frame/README.md`). At `dc5d5fa6` they cost 184k–236k [TEST]. So
H10/W4 was about 1.45× cheaper than a leanSPHINCS transfer (385,056 / 265,443) [ARITH from TEST]; against the
`1f9cc159` floor of about 517k–521k it was about 2×.

On master, the price advantage holds only in transactions sent privately to a builder. The public mempool refuses a contract
verifier's proof whatever its gas (§2), and H10/W4's prefix (about 203k at p99.99) would not fit `MAX_VERIFY_GAS` = 100,000 either.
A leanSPHINCS prefix (27,300 in our run at `2a8d5a46`) fits. Cost aside, statelessness
is the property that decides it: for an account that can use leanSPHINCS, we do not claim LMS is the better
choice.

Two points from this work may still be useful to you:
- **Signers have to count.** The EIP's "leanSPHINCS Signature Limit" section already puts a
  count on the signer: "The protocol does not count signatures: a high-volume signer … must
  count its own and move to a new key before reaching the limit." At `2a8d5a46` the limit is
  340,000 signatures for a standard-profile key and 32,610,000 for an automated-profile key
  [SPEC]. One LMS H10 tree signs 1,024 messages, or 256 transactions at `K = 4`. An agent that
  signs often can stay on one automated-profile leanSPHINCS key for tens of millions of
  signatures, keeping only a count, and the EIP describes passing the count as weakening the
  key signature by signature, not breaking it at once (below). That weakens the case for LMS for high-volume agent signers, which this work was aimed at. The
  difference is in what goes wrong:
  - For leanSPHINCS, the EIP says each further signature from a reused FORS instance weakens
    it.
  - For LMS, one reused one-time key can be enough: two signatures on one LM-OTS key let an
    attacker "potentially generate a forged signature of a third message" (RFC 8554 §5.4.1).

  The evidence in §5.1 is about keeping that state correct.
- **Stateful schemes as contract verifiers.** Our LMS verifier hashes only through the SHA-256 precompile, and
  runs as a contract verifier in a proof frame (§5.5). The account cannot read the leaf index there, so the
  range check (§4, requirement 3) moves into the claim key, which binds `floor(q / K)`. Question 3 asks about
  that design. As a contract verifier, it is valid. Under strategy A its transactions do not fit a 100,000
  prefix at a fixed declared limit, and under strategy B most W2 ones do (§2).

**E-SHRINCS.** A separate Ethereum Magicians thread, "E-SHRINCS: Ephemeral-Key Post-Quantum
Accounts for Ethereum" (topic 30740, jcp, 2026-12-12), proposes a design that sits between the two
schemes above. We have read the post and its replies. We have not read its full specification (a
linked gist) or run its proof-of-concept patches, so the figures below are the author's, not ours.
- **Design.** The account's address is a hash of a leanSPHINCS public key. The first spend, and
  any recovery, is signed with leanSPHINCS. After that, each spend is signed with a WOTS+C one-time
  key (w=16: 546 bytes on L1) and commits the next key. The account keeps no on-chain index. The
  wallet makes each next key from fresh randomness and deletes the used key before broadcasting.
  When a key's state is in doubt (a restore, a reorg, a new device), the wallet falls back to one
  stateless leanSPHINCS transaction. This avoids a signer counter, but our requirement 1 (§4)
  still applies to the deletion step. Duplication through a full backup restore or a snapshot
  rollback was raised in the thread, and the author called it rare.
- **Cost, as posted.** The proposal uses a native transaction type `0x07` under Amsterdam
  pricing, not frames: 55,624 gas for an ephemeral spend on L1 and 516,808 for a leanSPHINCS
  spend. That second figure is close to our `1f9cc159` floor estimate of about 517k–521k above,
  which used the older signature size of about 7.7 KB. We have not checked how it was
  computed. The post also says that inside EIP-8141 the PROOF-frame features need an upgrade to
  the account's `0xef07` default code.

## 4. The central claim

From `docs/stateful-signer-security.md` §1:

> Can Ethereum support stateful post-quantum transaction authority without the protocol
> managing signing state? Yes, for safety. But the property that matters, that no one-time key
> signs twice, is enforced entirely by the signer, and nothing in Ethereum can check it.

The protocol and the account can bind each signature to one `(chain, sender, nonce, frames,
fees)` and consume each nonce once per chain history [SPEC]. A verifier that admits only leaves
in a range derived from the nonce confines each leaf to one nonce. (BlazePhoenix posted the same
nonce-as-leaf-index construction in this thread, #192, 2026-12-05, with a note at
DOI 10.5281/zenodo.24808846; we reached it independently, as #194 says.) Once that nonce is consumed
on every fork the adversary can still produce (in practice, once it is final), a double-signed
leaf authorises no further transaction, even if its two signatures let an attacker forge more
[MC]. This holds within one `(chain, sender)` key namespace (requirement 2). Nothing on chain
stops a signer from signing twice, or a reorg from un-consuming a nonce.

Five requirements follow (same document, §1). For each, the document shows a counterexample
or a failed test when it is missing:
1. durable, rollback-resistant signer state, updated before a signature is released;
2. one key namespace per `(chain, sender, purpose)`;
3. a range check in the verifier;
4. rotation that counts only after finality;
5. a recovery path that does not depend on the exhausted keys.

[SPEC] here means EIP-8141 at `dc5d5fa6`.

## 5. What we found

Every result carries an evidence class (`docs/assurance-ledger.md`):

| Class | Meaning here |
|---|---|
| [SPEC] | stated by a normative specification, cited by revision |
| [MC] | TLC model checking: small, fixed bounds and idealised cryptography. "Holds" means no counterexample within the bounds. A run stopped by its 30-minute budget is reported as INCOMPLETE, not [MC] |
| [TEST] | executed tests, fuzzing and measurements |
| [PAPER] | a written argument, not machine-checked |
| [INSP] | inspection |
| [ASSUMED] | unverified assumptions, listed in `docs/threat-model.md` §3 |

No claim here is a machine-checked proof. Every positive model result is bounded, and several
of the larger ones stopped at the time budget without a violation (§5.4). Every positive model
result has negative controls, though some planned controls for AP3 and AP4 were not built
(§5.4). Each control removes one rule and must produce a counterexample. All of the controls
built so far do (`tla/README.md`).

### 5.1 Key store (independent of EIP-8141)

The store keeps a primary and one or more witness replicas. Each durable write reaches every
replica before it returns, and an open merges every replica (`docs/protocol-spec.md` §7).
Safety rests on **A-MONO**: no witness is ever rolled back, though one may be lost
(`docs/authority-properties.md` §2, as amended in Phase 8).

- **Crashes [TEST]:** crash injection at 168 fault points under 6 power-loss models (1,008
  runs), plus 4,704 double-crash runs. Real-process `SIGKILL` at all 12 signing boundaries
  gives byte-identical signatures when the request is repeated (`docs/assurance-ledger.md` §1,
  §6).
- **Operator procedures:** a Phase 5 review found that documented procedures could break
  one-time use even with honest code:
  - G2: repairing a lost witness from a rolled-back primary;
  - G3: retiring a replica that still exists, after copying the store.

  Both are fixed in Phase 8. For G3, a replica that cannot be reached can no longer be retired:
  the store refuses, unless the operator states that its medium is destroyed, which is safe only
  if no copy survives (A-ONESTORE). An empty directory at the retired path, such as the mount
  point an unmounted disk leaves, is not accepted as the replica. Each fix is a rule in the store, covered by tests and
  by a model in which the replica set can change (`tla/KeyStoreReconfig.tla`: no violation in
  up to 52.0M states, every run completed; five controls each break the property)
  (`docs/assurance-ledger.md` §5, §7).
- **Rollback that goes unseen:** a request binds leaf 0 on the primary and crashes before the
  witness is written. The primary is then restored from a backup that agrees with the witness,
  in which leaf 0 is only reserved. Every replica present agrees, so the open cannot tell, and
  leaf 0 is bound to a second message. When the primary's earlier backup returns, the store
  holds two bindings for one leaf: Equivocation. It then refuses to sign: it fails closed, and
  nothing is signed twice. An opt-in open burns the leaf on every replica, durably, and the
  store signs again. Writing the witness before the primary removes this case in the
  model (one witness, small bounds). That change is not implemented (`tla/README.md` §14–§15).

### 5.2 EIP-8141 frame accounts (at `dc5d5fa6`)

- **Gas [TEST, EELS]:** averaged per LMS parameter set, a `VERIFY` frame costs 91k–160k gas; individual frames
  range from 87k to 176k (§2). W1 needs fewer hash steps than W2 (about 133 against 200 on average) but has
  twice as many chains (265 against 133); by our estimate from the per-hash fit, the per-chain work, not
  copying the signature, is what pushes it to the edge of 100,000. At W1–W2 the calldata floor sets the price.
  Under Amsterdam pricing, H10/W4 (184k–236k per transaction) costs less than H10/W2 (315k). H5/W8 exceeds the
  290,000 execution limit that each `VERIFY` frame declared (`frame/README.md`). §2 compares these with
  `MAX_VERIFY_GAS`.
- **Two digest strategies** (`docs/stateful-signer-security.md` §7):
  - Strategy A signs the canonical signature hash, so every fee bump costs a new one-time
    leaf. Up to `K` variants per nonce.
  - Strategy B has the account compute a digest that leaves the fees out and enforce a signed
    fee cap, so one leaf serves every fee variant. In the model it holds with the frames bound
    in the digest and the cap checked; removing either gives a counterexample [MC]. Its digest
    (v2) also binds sponsors' signature entries, so EOA, secp256k1 and P256 sponsors can each
    re-sign a fee variant (`frame/STRATEGY_B.md`). It is implemented and tested on EELS and
    Nethermind, but not audited. Version 3, for proof frames (`2a8d5a46`), is implemented and
    tested on EELS and geth (§5.5, question 4).
- **Rotation and recovery** (`frame/ROTATION.md`): a recovery tree installs a new operational
  tree, with strategy A or, in `PqaaFrameAccountRB`, strategy B. The recovery signature covers a
  digest without the nonce or the fees (`Drec`), bound to the operational key it retires and to a
  signed fee cap, so one recovery signature lands at whatever nonce is free. Before using a leaf,
  the recovery signer refuses a rotation the account would reject for any reason it can see, and
  the new key takes its starting nonce from the `Rotated` event of the rotation that installed it. A rotation costs about 0.4
  Mgas, plus one storage slot that is never freed (`docs/assurance-ledger.md` §8). Retired
  trees cannot return [TEST]. In the model, a retired tree stays excluded once its rotation is
  final [MC]; before that, a reorg that orphans the rotation made the retired tree operational
  again on EELS and Nethermind [TEST].
- **Agreement between implementations [TEST]:** blocks were imported into Nethermind through
  the Engine API and computed independently by EELS. The two agreed on every case run,
  including a 2-block reorg that orphans a rotation. Only one execution client besides EELS
  was available then (`docs/assurance-ledger.md` §6). Nethermind's pool admitted these transactions
  at its default budget of 300,000, which is Nethermind's choice; the EIP says 100,000, and
  other clients enforce it (§2, §5.5).

### 5.3 Cost of the signer

The figures below are from `docs/assurance-ledger.md` §8.
- Each replica adds about 8 ms of durable writes per signature on the measured machine.
- The state file keeps every binding and is rewritten in full on every signature. With a
  full history, an H20 key at K = 1 takes about 0.9 s per signature.
- A crash costs at most one leaf.

### 5.4 Known gaps, and what Phase 8 closed

From `docs/assurance-ledger.md` §6, §7 and §9. G-numbered findings come from our Phase 5 review,
R-numbered ones from an independent review in Phase 8. Fixed in Phase 8, each with its reproduction
flipped and negative controls (`docs/assurance-ledger.md` §7):
- **G5 (medium):** an attacker who held the operational key could race recovery rotations, each
  lost race costing a recovery leaf, and exhaust recovery. Now one recovery signature (`Drec`,
  §5.2) is valid at any nonce, so racing costs no recovery leaf [TEST, MC].
- **G1 (medium):** Equivocation in a recovery store lost recovery. Now an opt-in burn (§5.1).
- **G4 (low), R3 (medium):** a rotation that landed at another nonce, or a wrong starting nonce
  given by hand, left the new key unusable. Now the key takes it from the `Rotated` event.
- **R1 (medium):** the signer spent recovery leaves on rotations the account always rejects.
  Now refused before a leaf is used [TEST, on EELS].

Still open, or out of scope:
- **G3 (boundary):** a clone of the whole host, or a replica wrongly stated as destroyed, gives
  two live stores of one seed. Nothing local can detect it (A-ONESTORE).
- **R4 (out of scope):** under EIP-7702 delegation, `rotate` needs 26 gas more than the
  recovery check allows. The frame accounts are deployed as contracts only.
- **Unfinished model runs:** several larger positive configurations reached the 30-minute
  budget with no violation. That is bounded evidence, not a completed check.
- **Not built:** two planned AP3 controls (off-by-one window, wrapping subtraction), and for
  AP4 a two-namespace configuration and a cross-allocator control.
- **Built since, as research code:** rotation and recovery on proof frames. Two accounts let any sender submit a rotation signed by
  the recovery key, so a drained account can recover through a sponsor. In both, that key is a leanSPHINCS key.
  - `PqaaClaimAccountR` has an LMS operational key ([results](../frame/results/claim-account-r/README.md)), and `PqaaLeanAccount` a
    leanSPHINCS one ([results](../frame/results/lean-account/README.md)).
  - EELS and Nethermind PR builds each gave 111 of 111 expected results for each account, at `c1f411a6` [TEST]. go-ethereum
    #36447's pool, which applies #12991's rules, was run with test-only variants of both, for its older claim format [TEST].
  - Neither account is audited or independently reviewed, and their signers are for test keys only
    ([claim-recovery-signer.md](claim-recovery-signer.md), [claim-operational-signer.md](claim-operational-signer.md),
    [lean-recovery-signer.md](lean-recovery-signer.md)). No signer for `PqaaLeanAccount`'s own transactions is built.
  - `PqaaClaimAccountR`'s ordinary transactions use a contract verifier, so they are not publicly propagated (§2). Its rotation is.
- **Not done at all:**
  - audits;
  - a second client executing full blocks on proof frames: geth `hegota-devnet-0` was run, but its
    pool refuses every LMS set at a signed p99.99 limit (strategy A). Under strategy A only four H5/W2
    transactions at a 100,000 prefix were included (signatures picked by test-only grinding of the
    priority fee, `frame/results/geth-proof/`); under strategy B, 12 transactions declared
    exactly, with no grinding (`frame/results/geth-proof-b/`). Each matched EELS's gas [TEST];
  - side channels;
  - encryption of the seed at rest.

### 5.5 Proof-frame accounts and `MAX_VERIFY_GAS`

The detail behind §2. The accounts here are `PqaaProofAccount` (strategy A) and `PqaaProofAccountB`
(strategy B). They use the claim format before `17e50434`, so they do not run on master as written.

**Strategy A, at `d44d2fd4`** (`frame/README.md`, "LMS under proof frames"). `LmsProofVerifier` checks the
LMS signature as a contract verifier in a `PROOF` frame, and `PqaaProofAccount` tests the claim in
`VERIFY`. It is measured on EELS `forks/bogota` (EIP-8141 `d44d2fd4`, and with the `4ac9c0fd` floor) and
on Nethermind `bogota-devnet-3`, with three negative cases and a control [TEST]. That Nethermind branch
follows an earlier proof-frame revision, with two encoding differences. The account has no rotation and
no review.

A proof frame is charged its full declared limit, the pool counts declared limits, and the limit is covered by
the signature hash, so the wallet fixes it before signing. A signature that needs more than its limit, or
whose transaction a pool refuses, has burnt its leaf: signing again with another limit would sign a second
message with the same leaf. That holds only for a signer that signs without counting first. Post #206's PR
#12644 comment points out that the chain steps, and so the gas, follow from the message hash, which is fixed
before the one-time signature is computed: a wallet can count them, raise the limit or change the message (the
fee by one wei), and only then sign, so a miss costs a hash. That applies to our signer too, though it does
not do it [INSP; not built] (`docs/post-204-notes.md` §6). At the 99.99th-percentile limit, the prefix (proof
limit plus 6,000 for `VERIFY`) is 106,715–114,721 at W1 and W2 and 200,318–202,645 at W4. A wallet that
declares a 100k prefix gets 89% of H5/W2 and 72% of H10/W2 signatures through (strategy A, `d44d2fd4`, key
hash in storage; the design A shares in §2 are higher because they count `VERIFY` at its measured
4,852 gas, not at 6,000); each one that does not fit costs a leaf, unless the wallet counts before signing
(above). geth enforces the 100k: ethereum-magicians #204 (2026-12-13) reports an LMS H10/W4 proof-frame
transaction refused by geth `hegota-devnet-0` at `eth_sendRawTransaction`, "frame validation prefix exceeds
gas limit". We reproduced it on geth `hegota-devnet-0` @ `94a7e8fa45` in dev mode, with our accounts, verifier
and limits: under strategy A, every W1, W2, W4 and W8 transaction is refused at both the p99.99 and the
worst-case limit, a prefix of exactly 100,000 is admitted and 100,001 is refused, and geth's budget is a
constant with no flag to raise it (`frame/results/geth-proof/`) [TEST, INSP].

**With strategy B on proof frames, W2 mostly fits** (EIP-8141 `2a8d5a46`; `frame/STRATEGY_B.md`, "Version 3";
EELS `forks/bogota` @ `ab54779a2`, geth `hegota-devnet-0` @ `94a7e8fa45`; source commits `3506d51`–`a17e78f`).
The account's digest `D` leaves out the fees and the proof frame's declared limit, so the wallet signs first,
measures the gas its signature needs, and declares just that. The prefix is then that gas plus 6,298 for
`VERIFY`: 90,161–98,972 for the H5/W2 samples and 90,799–99,595 for H10/W2 [TEST, EELS]. An estimated 89% of
H5/W2 and 72% of H10/W2 signatures fit 100,000 [ARITH, a fit over 200,000 sampled digests]; W1 under 2%, W4
never (from 156,613). That is the share a signed 94,000 limit already gets under strategy A; what changes is
the cost of a miss. A signature that does not fit stays valid at any higher limit, a limit that is too low
makes the transaction invalid without spending the leaf, and a fee bump reuses the signature up to a signed
cap. On geth, signatures declared exactly are admitted and included at H5/W2 (6 of 7) and H10/W2 (4 of 8),
with EELS's gas, and one signature is refused at a prefix of 100,001 and included at exactly 100,000, with the
same bytes [TEST]. W2 pays for it: 313k–324k gas per transaction, against 219k–244k for W4 declared exactly
(strategy B at `2a8d5a46`, H5 and H10, intrinsic cost 12,000; §3 has the strategy A range on master, and why
they differ). Strategy B is not yet ported to master's claim format ([phase9-report.md](phase9-report.md) §1).

EELS has no mempool. On it, each `VERIFY` frame of the `dc5d5fa6` accounts declared an execution limit of
290,000 (`frame/README.md`, "What runs"). **Nethermind admitted our transactions at its own default budget of
300,000**, not at the EIP's limit: `TxPoolConfig.DefaultFrameTxMaxVerifyGas` is 300,000 (still so on master
`9c9ec3a26b`, checked 2026-12-13) [INSP]. Nethermind PR #15762, which would have set that default to 100,000,
was closed unmerged on 2026-11-10. Its description says that with the 300k default "the node admitted and
gossiped prefixes up to 300k that Geth, Reth and Ethrex refuse". EIPs PR #12644 (300,000) is still open.
Thread post #206 (2026-12-14) reports that the `ethpandaops/nethermind:hegota-devnet-0` image (`21bb37f`)
defaults the pool budget to 100,000 and refuses LMS H10/W4 sends, as geth does; with the budget set to 300,000
they are included at 291,378 gas. We have not checked that image; our 300k came from `bogota-devnet-3`, and
#207 accepted the correction. That Nethermind image also bounds prefix simulation by time (250 ms by default):
the first LMS send on two of three freshly started nodes was refused as timed out and accepted when the same
bytes were resent. A stateful wallet must resend, never re-sign (`docs/post-204-notes.md` §6).

## 6. Where to look

Paths are in the PQAA repository.

| To check | Read |
|---|---|
| Every property and all its evidence | `docs/assurance-ledger.md` |
| Property statements and arguments | `docs/authority-properties.md` |
| Assumptions and attacker model | `docs/threat-model.md` |
| EIP-8141 analysis (at `dc5d5fa6`) | `docs/stateful-signer-security.md` |
| Frame accounts, gas, reproduction | `frame/README.md`, `frame/ROTATION.md`, `frame/STRATEGY_B.md` |
| Models and every TLC result | `tla/README.md`, `tla/results/` |
| Build and run everything | `README.md` ("Build and test", "Reproduce") |

## 7. Questions

1. **Is a stateful scheme still of interest?** With leanSPHINCS native, do you see a role for stateful schemes
   such as LMS in frame accounts? Or should work like this target leanSPHINCS accounts, where the signer only
   has to count? The automated profile (32,610,000 signatures a key, `2a8d5a46`) covers most high-volume
   signers we had in mind, and a leanSPHINCS prefix fits 100,000. LMS fits it mostly at W2, for most
   signatures but not all, and only if the wallet counts before signing (strategy A) or declares the limit
   after signing (strategy B) (§2, §5.5). Post #206 puts the case for W4 at 300k: W4 is the cheapest LMS
   setting, its sends cost about 25% less gas than a leanSPHINCS send, whose calldata floor sets its price,
   and it never fits 100,000. What decides it now is #12991, merged on 2026-12-21: no contract verifier's proof is publicly
   propagated, whatever the limit. On price LMS is still cheaper (§3): #12919 cut the leanSPHINCS floor, and #12932's longer
   signature took back about 60% of that cut.
2. **Signer responsibility.** Two kinds of reuse differ here. The protocol prevents repeated
   on-chain authorisation: each nonce is consumed once, and the range check confines a leaf to
   its nonce (§4). Is it right that nothing in the protocol can prevent cryptographic reuse, a
   one-time key signing two messages, so that this protection lives entirely in the signer? Is
   there a mechanism we missed? Would a sentence on stateful schemes, next to "leanSPHINCS
   Signature Limit", be useful in Security Considerations?
3. **The range check under proof frames.** With the signature list, our account read the leaf
   index `q` and admitted only leaves in `[K·nonce, K·nonce + K)`. Under proof frames, only the
   verifier receives the proof. The account can only test whether a claim `k || m || key || msg` holds for a verifier.
   - **What we built** (measurement only, not reviewed; [phase9-measurements.md](phase9-measurements.md),
     `frame/yul/PqaaClaimAccountZ.yul`): the claim's `key` carries the window, not `q`. The verifier, a
     contract in a proof frame, checks that the signature verifies over `msg` and that its leaf `q` is in
     the window `floor(q / K)` named by `key`. The account builds the same `key` from its own public key
     and nonce (`TXPARAM(0x01)`) and tests one claim with `HASCLAIM`, so a claim holds only for a leaf
     in its window. One window, not one leaf, per claim means one `HASCLAIM` instead of `K`. There are two
     forms of the key (`specs/lms-direct-key-claim.md`):
     - *Design D* (`LmsClaimVerifierD`): 64 bytes,
       `u32 lmsType || u32 otsType || I (16) || T1 (32) || u64 window`. The first 56 are the LMS public
       key, so no hash binds the key and the proof is the bare signature.
     - *Design A* (`LmsClaimVerifierA`): 32 bytes, `keccak256(pkHash || window)`, where
       `pkHash = keccak256(k0 || T1)` commits to the public key, which the proof supplies with the signature.
   - **The message.** The account writes `msg` as 32 or 40 zero bytes, which `HASCLAIM` resolves to the
     signature hash. It never reads the hash, since `TXPARAM` no longer returns it.
   - **Tests.** EELS and Nethermind reject a leaf from another window, a valid claim for another
     nonce, a corrupted signature and a claim under another key, and admit the controls, for both
     designs [TEST]. EELS is PR #4209 with our patch for #12958, and Nethermind is PR #17051. geth's frame
     branch does not have this claim format.
   - The `d44d2fd4` version (`PqaaProofAccount`, `LmsProofVerifier`) used design A's key in a fixed 32-byte
     claim and read the signature hash with `TXPARAM(0x08)`.
   - (`msg` cannot carry `q` together with the signature hash: the signature hash commits to
     every claim's encoded `key` and `msg`, and a zero `msg` of 32 or 40 bytes stands for the hash only
     because zero is what is encoded.)
   - **Under keyed nonces.** In both designs the window comes from `TXPARAM(0x01)`, so it assumes each nonce
     value is consumed once per chain history. Suppose a later fork allows non-empty `nonce_keys` (EIP-8250).
     Then transactions with different key sets "may all be included with the same `TXPARAM(0x01)` value"
     ("Nonce Introspection"), and one leaf could authorise more than one included transaction. A strategy B
     signature could also be included again under another key set (question 4). `D` commits the nonce but not
     `nonce_keys`, which is the case your "Nonce Introspection" section warns about. Strategy A, which the
     claim accounts use, is not affected by that second case: the canonical signature hash covers
     `nonce_keys`. Our plan is for the account to refuse non-empty `nonce_keys` (`TXPARAM(0x0D) == 0`, as
     EIP-8250 allows), which closes both. The alternative is to key the window and `D` by key set. Neither is
     built. The refusal can only be written for EIP-8250, since `TXPARAM(0x0D)` is undefined in EIP-8141 and
     halts there; until then your required-empty `nonce_keys` covers it. Our accounts cannot be upgraded, so a
     strategy B account deployed before EIP-8250 would become replayable at activation and would have to be
     retired first. Strategy A accounts are not exposed to that replay. The open EIPs PR #12855 says the same
     of immutable code in general (`docs/stateful-signer-security.md` §2.1, `docs/threat-model.md` T16).
   - **Keyed by nonce key instead.** Post #204 proposes one EIP-8250 nonce key per one-time
     key. That is incompatible with the window above and with refusing `nonce_keys`; the binding
     it would need, and what it costs, are in `docs/post-204-notes.md` §2 (not built). That note
     predates `17e50434`: on master the account would test a zero `msg`, not `TXPARAM(0x08)`.
   - **The question:** is binding the window in the claim key, as plain bytes (D) or through a hash (A), the
     pattern you would expect, or is there a better way to bind something the proof contains to account state?
     And is refusing non-empty `nonce_keys` what you would expect of an account whose authorisation is tied to
     the nonce?
4. **Strategy B under proof frames.** We built it (`frame/STRATEGY_B.md`, "Version 3"; research code, not
   reviewed). The account computes `D` in `VERIFY` and tests the claim `(verifier, keccak256(pkHash || nonce),
   D)`, in the claim format before `17e50434`; it is not yet ported to master's. `D` leaves out the fees, and
   each proof frame's claim and declared execution limit; it commits the proof's length, and every other frame
   field. Because `D` cannot commit another proof frame's claim, the account refuses any proof frame to a
   contract verifier other than its own; protocol verifiers are allowed. On EELS and geth, fee bumps and a
   too-low declared limit cost no leaf, and most W2 signatures fit 100,000 (§2, §5.5) [TEST, ARITH]. In the
   model, leaving the proof limit out of `D` lets no one include what the signer did not mean, at small bounds
   [MC]. **The questions:** do you expect accounts to sign a digest of their own with a signed fee cap, or is
   there a reason to keep them on the canonical signature hash? Is refusing other contract verifiers the right
   way to stop a claim swap, or does the EIP intend accounts to rely on something else? And is leaving a proof
   frame's declared limit unsigned something you see a problem with?
5. **Recovery races (G5).** We stopped a race from costing recovery leaves by signing a
   digest without the nonce or the fees (§5.2). The race itself remains: the holder of the old
   key can still delay a rotation by taking nonces first. Is there an expected way for a
   recovery transaction to avoid that, other than sending it privately to a builder? One way, tested later on a
   test-only account: the sponsor is the sender, so the account's nonce is not used ([results](../frame/results/sponsor-sender/README.md)).
6. **Sponsors.** At `dc5d5fa6`, Nethermind's pool refused contract sponsors that read their
   own state, and held one pending transaction per contract paymaster (`frame/ROTATION.md`,
   "Choosing a sponsor"). #12991, merged on 2026-12-21, sets the policy: publicly, no sponsor that is not the sender. Our first
   accounts must be the sender, so once drained they have no public way to rotate their key. An account that lets a sponsor's
   transaction call its rotation does: go-ethereum #36447, which applies #12991's rules, admits one [TEST]
   ([results](../frame/results/sponsor-sender/README.md)), and `PqaaClaimAccountR` and `PqaaLeanAccount` are built that way (§5.4).
   We asked for an exception on #12991 before finding this ([phase9-upstream-feedback.md](phase9-upstream-feedback.md) §5). Is a
   sponsor as sender the recovery path you expect accounts to use?

## Appendix A: EIP-8141 revisions and open PRs

The full frame accounts were built and measured against EIP-8141 at ethereum/EIPs `dc5d5fa6`
(2026-11-01), the revision EELS `52ca492` implements (branch `eips/bogota/eip-8141`).

**Merged since then.** `7188434f` (EIPs PR #12714, merged 2026-12-05), among other changes:
- **Proof frames replace the signature list.** A `PROOF` frame asserts a claim
  `(verifier, key, msg)`, checked by a protocol verifier or by a contract verifier run in a pure
  context. Other frames test claims with `HASCLAIM`. "No frame can read the `data` of a proof
  frame: only its verifier receives the proof." `SIGDATACOPY` and `SIGPARAM` are gone.
- **A protocol verifier for leanSPHINCS**, a stateless hash-based scheme (§3).

`PROOF_COMMIT_FLAG` was added there and removed on 2026-12-07 by `6eb8de50` (EIPs PR #12848). The canonical
signature hash commits only to each proof's length.

Also merged on 2026-12-07:
- `d44d2fd4` (EIPs PR #12852) reserves a `nonce_keys` list before `nonce` in the payload, required
  to be empty, for EIP-8250 keyed nonces. Transactions behave as before, but the encoding and
  both hashes change.

On 2026-12-09, `1f9cc159` (EIPs PR #12826) specified leanSPHINCS by the `lean_sphincs` crate of
leanEthereum/leanVM, with the same 32-byte key, 7,740-byte signature and 13,200 gas. EIPs PR #12867
(verifier-defined claims, a claim/witness split) was merged the same day and reverted pending
review (`8f987970`).

Two more changes since then:
- `4ac9c0fd` (EIPs PR #12559, merged 2026-12-10) prices every byte of every frame at the EIP-7976
  floor: `FRAME_TX_INTRINSIC_COST` (12,000) plus 64 gas per byte of the RLP encoding of all frames.
- `2a8d5a46` (EIPs PR #12912, merged 2026-12-11) specifies leanSPHINCS by `formal/Scheme/Spec.lean`
  of ethereum/lean-sphincs (`e03316df`). The claim's `key` becomes `keccak256(pk)`; the proof
  becomes `pk (36 bytes) || signature (5,646 bytes)`, 5,682 bytes; the verifier costs **21,200 gas**
  (830 Keccak-f[1600] permutations), up from 13,200. The "leanSPHINCS Signature Limit" section
  now defines two profiles, fixed at key generation: **340,000 signatures** per key for the
  standard profile and **32,610,000** for the automated profile (it said 2^30 before). The same
  commit removes the P-256 protocol verifier. §3 uses these figures.

**Update, 2026-12-19.** Master is `cb3cde07`. Since `2a8d5a46`:
- `17e50434` (#12931): the signature hash is 40 bytes, and a claim is `k || m || key || msg` with a
  key and a message of 32 to 64 bytes each. The leanSPHINCS claim key is the 36-byte public key
  itself, no longer its Keccak-256 hash. `HASCLAIM` reads the claim from memory.
- `c97a3d15` (#12954): the signature hash is SHAKE256 with a 40-byte output.
- `e20631d9` (#12958): `TXPARAM` no longer returns the signature hash. A zero `msg` of 32 or 40 bytes
  in a claim stands for it.
- `cd68a8f7` (#12966): `FRAME_TX_INTRINSIC_COST` is 9,000. Every transaction cost in this brief that was
  taken at 12,000 falls by 3,000 on master [TEST for our claim accounts, 720 of 720 rows; ARITH for
  the rest].
- `d2bd6d42` (#12617): frame-data cost is stated to be outside `MAX_VERIFY_GAS`, which is how we
  already counted it. `c1574728` (#12946) bans `SELFDESTRUCT`.
- `cb3cde07` (#12919): the calldata floor prices a protocol verifier's proof bytes at 48 gas, not 64. A contract
  verifier's proof, such as ours, stays at 64. This narrows LMS's cost advantage over leanSPHINCS (§3).

**Update, 2026-12-21.** Master is `9d3f9505`. `4f04861d` (#12932) moves leanSPHINCS to lean-sphincs `27c690a`:
a 40-byte public key and message, a **6,772-byte signature** and **23,500 gas**, with limits of 130,687 signing
requests per standard key and 33,981,680 per automated key [SPEC]. §3's leanSPHINCS figures (5,646 bytes,
21,200 gas, and the costs measured with them) are those of `2a8d5a46` unless it says otherwise. They have not been
re-measured; §3 calculates the cost with the longer signature. Master also adds keyed accounts (#12975), limits public propagation to self-paying senders (#12991) and caps fees at
2**128 (#12863) ([research-baseline.md](research-baseline.md) §7).

**Update, 2026-12-21 (later).** EIP-8141 is at `19ca3abf`. #13001 reverts `c1574728` (#12946): `SELFDESTRUCT` is
allowed in frame transactions again, pending EIP-4758 (`SENDALL`), which is only Considered for Hegotá. Until then
a sender created in its own frame transaction can self-destruct, lose its nonce and replay `tx.nonce == 0` [SPEC].
None of our accounts can: none is created in its own transaction, and none can execute `SELFDESTRUCT`
([threat-model.md](threat-model.md) T16) [INSP].

**Update, 2026-12-24.** [ACDC #194](https://ethereum-magicians.org/t/all-core-devs-consensus-acdc-194-december-22-2026/30736)
scheduled EIP-4758 for Hegotá on 2026-12-22; EIP-8081 does not list the change yet. If it ships with EIP-8141,
that replay closes [SPEC].

**Update, 2026-12-29.** Notes from [ACDE #252](https://github.com/ethereum/pm/issues/2353) say [#13016](https://github.com/ethereum/EIPs/pull/13016)
was chosen instead of EIP-4758: it keeps `tx.sender` after `SELFDESTRUCT`, which closes the same replay [SPEC]. They also say frame
transactions will use SSZ tree hashes (#12845). Both PRs are open, and we have not checked the notes against a recording.

**Update, 2026-12-30.** Both PRs are merged, and EIP-8141 is at `b02c5f5f`, the revision §2 and §3 compare at [SPEC]:
- #13016 (`0bdafbfe`) closes the self-destruct replay, in the form described above ([threat-model.md](threat-model.md) T16).
- #12845 (`b02c5f5f`) computes the signature hash, the transaction hash and the trie entries from an SSZ tree. Transactions stay RLP on the
  wire. Every frame needs an explicit target, and the floor counts 70 bytes per frame plus its data. Our hash code matches the
  merged vectors ([research-baseline.md](research-baseline.md) §7) [TEST]. A signature over the old hash is not valid under these
  rules, and `pqaa claim-sign` still makes one by default ([claim-operational-signer.md](claim-operational-signer.md) §1).

EIP-8141 was at `ab15ef23` on 2026-12-24. Since `19ca3abf` it had two changes [SPEC]:
- #12984 (`3c628d52`) adds a "Forward Compatibility" section, a list of what a later fork may change. It changes no rule
  ([threat-model.md](threat-model.md) T16).
- #13028 (`ab15ef23`) lets the public mempool carry a transaction that deploys its own sender, if the sender pays
  ([research-baseline.md](research-baseline.md) §7). It changes nothing for sponsors or contract verifiers. Our accounts do
  not fit its state-gas limit as built.

`PqaaProofAccount` and `LmsProofVerifier` (§5.5) do not run on `17e50434` or later as written. New
claim accounts do (§7, question 3), and were measured on EELS and Nethermind PR builds
([phase9-measurements.md](phase9-measurements.md)). The conclusion on `MAX_VERIFY_GAS` is unchanged: no LMS
parameter set fits 100,000 at a fixed declared limit [ARITH on TEST costs]. §2 gives the shares for a wallet that counts
before signing.

**Merged since we first listed them as open:**
- #12991 (`992090a6`, 2026-12-21) limits the public mempool to transactions whose sender approves execution and payment in one frame,
  with proofs only for protocol verifiers. Two parts of this work are valid in a block but not publicly propagated: LMS checked by a
  contract verifier, at any `MAX_VERIFY_GAS`, and a sponsored rotation with the account as sender, which is how our first drained
  accounts recover (§7, question 6). With the sponsor as sender, a rotation is still propagated. It also barred deployment in the
  validation prefix, which #13028 (`ab15ef23`, 2026-12-24) allows again for a sender that pays for itself.
- #12882 (`c1f411a6`, 2026-12-19), which began as #12867 resubmitted and was rewritten: claims stay as they were, and the transaction
  hash no longer depends on proof bytes. It bears on transaction identity, not on question 3 (§7)
  ([phase9-proof-replacement.md](phase9-proof-replacement.md)). #12974, a draft on the same subject, was closed without merging.
- #12845 (`b02c5f5f`, 2026-12-30), which hashes the transaction and its receipt as SSZ trees. What follows is its history
  before the merge; the update of 2026-12-30 above gives the merged rules. It used SHA-256 tree hashes when we
  first read it and uses SHAKE256/320 at head `28729d6a` (2026-12-19). The signature hash becomes the EIP-6493
  SSZ signature hash of the payload, and the transaction hash covers the roots of the payload and of a
  separate list of proofs. A proof frame becomes its own frame type: it names its verifier, carries no `value`
  or `data`, and holds its claim and its proof's length as fields. Gas pricing is unchanged (checked at PR
  head `2e99e895`): the claim's 64 bytes are still priced at the weighted rate and the proof uniformly, with
  the same constants and `MAX_VERIFY_GAS`. Our design in question 3 (§7) already assumes a separately named
  verifier, so it is not affected. At `2e99e895` the binding of a transaction rested on SHA-256 collision
  resistance, which a 32-byte output bounds at 128 bits. We asked on the PR (2026-12-10) how it expects to
  move to a hash wider than 32 bytes. The author answered on 2026-12-17
  ([comment](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7812119178)): the target is now 160-bit
  collision resistance, so 40-byte hashes, and #12845 would be updated once EIPs PR #12937 was ready; it since
  has been. #12937 (merged 2026-12-18 as `d80f23fc`) rewrites EIP-8526 to define `Hasher.shake256_320`, FIPS
  202 SHAKE256 with a 40-byte output, as an SSZ hasher with 40-byte chunks and nodes and a 40-byte `Root`. So
  a wider hash does change the commitment, as we expected, and the signature hash no longer fits one EVM word,
  as on master since `17e50434` ([threat-model.md](threat-model.md) §3.1). The author lists what remains:
  EIP-7807 (everything but the state trie to SSZ), a future EIP moving the consensus layer to SSZ, the state
  trie, and capacities such as an account's storage-slot space. **At head `0bbcebe8` (2026-12-19) much of this
  changed.** Transactions stay RLP on the wire, and SSZ is used only for hashing. A proof frame is an ordinary
  frame again, with its proof's length after the claim in `data`. The transaction hash covers the payload and
  not the proofs, so swapping a proof does not change it. The floor counts 70 bytes per frame plus its data.
  Our code matches its vectors, 97/97 (`frame/results/phase9-identity-12845-0bbcebe8/`).

**In EELS.** Its default branch, `forks/bogota`, implements proof frames: the signature list was replaced
on 2026-12-04 (`d62ed50`, execution-specs PR #4123, with the three protocol verifiers), and
`PROOF` became mode 3 on 2026-12-07 (`46827ec`). The `4ac9c0fd` floor was merged into it on
2026-12-11 (`8e378e1ca`, execution-specs PR #4167). Our proof-frame measurements run on it (§5.5).

The full frame accounts read signature-list entries, so they do not run on `7188434f` or later as
written. That covers the `ARBITRARY` entry, `SIGDATACOPY`, and the strategy B digest, which binds
signature entries. The key store, the central claim (§4) and the model results do not depend on
the signature list.

## Appendix B: questions for key-management readers

These are outside EIP-8141. Answer them only if they are in your area.

- **A-MONO.** Is "no witness is ever rolled back, though one may be lost" an assumption
  operators can actually meet? What would you put in place of it?
- **Witness-first.** Is writing the witnesses before the primary worth the change to the
  implementation, given it helps only while A-MONO holds (`tla/README.md` §15)?
- **State growth.** The state file grows with every signature (§5.3). What bounded-state
  designs have you seen work for LMS or XMSS signers? EIP-8310 (Draft, "Post-Quantum Keystore
  for Stateful Keys", at `104f9902`) keeps a high-water mark, makes commit-before-sign normative
  (our requirement 1), and offers disjoint reserved leaf ranges and a counter mode with a
  dedicated store. It is written for validator keys, not accounts. PQAA's store adds witness
  replicas under A-MONO, detection of Equivocation with an opt-in burn, and the fixes from our
  G1–G5 review findings (§5.1, §5.4). Is a high-water mark plus reserved ranges what you would
  expect an account signer to adopt?
