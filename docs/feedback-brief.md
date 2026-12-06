# PQAA: a brief for the EIP-8141 authors

**What we ask of you:** read §1–§4 (about fifteen minutes), then answer whichever questions in
§7 you can. Short answers help. "This is wrong because…" helps most.

## 1. What this is

PQAA is a research prototype of post-quantum transaction authority for Ethereum accounts,
built on LMS (RFC 8554), a stateful hash-based signature scheme. It has three parts:

- **A key store** (`rust/`, `pqaa`). It signs with LMS one-time keys and is built so that no
  one-time key signs two different messages, through crashes, restores from backup, concurrent
  requests and operator procedures. This is the part with the most evidence, and it does not
  depend on EIP-8141.
- **EIP-8141 frame accounts** (`frame/`). They verify an LMS signature in a `VERIFY` frame,
  and run on EELS (`eips/bogota/eip-8141` @ `52ca492`) and on Nethermind (`master-71667a0`).
  They target an earlier revision of EIP-8141 (§2). The Yul accounts are research artifacts
  and have not been audited.
- **An ERC-1271 account** (`contracts/`). It has scoped, revocable delegation, uses ERC-8001
  and ERC-8107 without modifying either, and is the original v0.1 design (`docs/protocol-spec.md`).

Nothing here has been deployed to a public network.

## 2. Which EIP-8141 we tested

The frame accounts were built and measured against EIP-8141 at ethereum/EIPs `dc5d5fa6`
(2026-11-01), the revision EELS `52ca492` implements. EELS's `eips/bogota/eip-8141` branch was
still at `52ca492` on 2026-12-06.

EIP-8141 changed after that, at `7188434f` (EIPs PR #12714, merged 2026-12-05). Among the
changes:
- **Proof frames replace the signature list.** A `PROOF` frame asserts a claim
  `(verifier, key, msg)`, checked by a protocol verifier or by a contract verifier run in a pure
  context. Other frames test claims with `HASCLAIM`. "No frame can read the `data` of a proof
  frame: only its verifier receives the proof." `SIGDATACOPY` and `SIGPARAM` are gone.
- **A protocol verifier for leanSPHINCS**, a stateless hash-based scheme (§3).

Our frame accounts read signature-list entries, so they do not run on `7188434f` as written.
That covers the `ARBITRARY` entry, `SIGDATACOPY`, and the strategy B digest, which binds
signature entries. The key store, the central claim (§4) and the model results do not depend
on the signature list. We have not re-implemented the accounts on proof frames; questions 2
and 3 ask how you would expect that to look.

One limit is the same at both revisions: `MAX_VERIFY_GAS` is 100,000. We ran at 290,000, and
Nethermind at 300,000, following EIPs PR #12644, which is still open. At 100,000:
- W2 `VERIFY` frames fit (87k–97k gas);
- W1 is at the edge (97k–106k);
- W4 does not fit (148k–176k), although it is the cheapest per transaction (§5.2).

## 3. Relation to leanSPHINCS

EIP-8141 at `7188434f` gives the reason for a stateless scheme in its own words:

> It is stateless: unlike a stateful hash-based scheme, its signer keeps no index whose reuse
> would break the key, so one key can sign from several devices and be restored from a backup.

That is the problem PQAA's key store exists to solve. A native leanSPHINCS verifier takes a
constant 13,200 gas for a 7,740-byte signature. Our LMS verification runs as EVM code in a
`VERIFY` frame and costs 87k–176k gas (§5.2). So for an account that can use leanSPHINCS, we do
not claim LMS is the better choice.

Two points from this work may still be useful to you:
- **Signers have to count.** The EIP's "leanSPHINCS Signature Limit" section already puts a
  count on the signer: "The protocol does not count signatures: a high-volume signer … must
  count its own and move to a new key before reaching the limit." The difference is in what
  goes wrong:
  - For leanSPHINCS, the EIP says each further signature from a reused FORS instance weakens
    it.
  - For LMS, one reused one-time key can be enough: two signatures on one LM-OTS key let an
    attacker "potentially generate a forged signature of a third message" (RFC 8554 §5.2).
  The evidence in §5.1 is about keeping that state correct.
- **Stateful schemes as contract verifiers.** Our LMS verifier hashes only through the SHA-256
  precompile, so it could run as a contract verifier in a proof frame. What it would lose is the range
  check (§4, requirement 3), because the account can no longer read the leaf index.
  Question 2 asks about that.

## 4. The central claim

From `docs/stateful-signer-security.md` §1:

> Can Ethereum support stateful post-quantum transaction authority without the protocol
> managing signing state? Yes, for safety. But the property that matters, that no one-time key
> signs twice, is enforced entirely by the signer, and nothing in Ethereum can check it.

The protocol and the account can bind each signature to one `(chain, sender, nonce, frames,
fees)` and consume each nonce once per chain history [SPEC]. A verifier that admits only leaves
in a range derived from the nonce makes a double-signed leaf harmless once its nonce is final
[MC]. Nothing on chain stops a signer from signing twice, or a reorg from un-consuming a nonce.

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
of the larger ones stopped at the time budget without a violation (§5.4). Each positive model
result comes with negative controls. Each control removes one rule and must produce a
counterexample. All of them do (`tla/README.md`).

### 5.1 Key store (independent of EIP-8141)

The store keeps a primary and one or more witness replicas. Each durable write reaches every
replica before it returns, and an open merges every replica (`docs/protocol-spec.md` §7).
Safety rests on **A-MONO**: every witness is never rolled back, though one may be lost
(`docs/authority-properties.md` §2, as amended in Phase 8).

- **Crashes [TEST]:** crash injection at 168 fault points under 6 power-loss models (1,008
  runs), plus 4,704 double-crash runs; 4 of 4 mutants caught. Real-process `SIGKILL` at all
  12 signing boundaries gives byte-identical signatures when the request is repeated
  (`docs/assurance-ledger.md` §1, §6).
- **Operator procedures:** a Phase 5 review found that documented procedures could break
  one-time use even with honest code:
  - G2: repairing a lost witness from a rolled-back primary;
  - G3: retiring a replica that still exists, after copying the store.

  Both are fixed in Phase 8 (G3 where the originals can still be reached). Each fix is a rule
  in the store, covered by tests and by a model in which the replica set can change
  (`tla/KeyStoreReconfig.tla`: up to 52.0M states hold; five controls each break the property)
  (`docs/assurance-ledger.md` §5, §7).
- **Rollback that goes unseen:** when a primary is restored to a backup that agrees with the
  witness, the store can end in Equivocation. It then refuses to sign: it fails closed, and
  nothing is signed twice. Writing the witness before the primary removes this case in the
  model (one witness, small bounds). That change is not implemented (`tla/README.md` §14–§15).

### 5.2 EIP-8141 frame accounts (at `dc5d5fa6`)

- **Gas [TEST, EELS]:** a `VERIFY` frame costs 91k–160k gas on average, depending on the LMS
  parameters. At W1–W2 the calldata floor sets the price. Under Amsterdam pricing, H10/W4
  (184k–236k per transaction) costs less than H10/W2 (315k). H5/W8 exceeds the 290k execution
  limit used (`frame/README.md`). §2 compares these with `MAX_VERIFY_GAS`.
- **Two digest strategies** (`docs/stateful-signer-security.md` §7):
  - Strategy A signs the canonical signature hash, so every fee bump costs a new one-time
    leaf. Up to `K` variants per nonce.
  - Strategy B has the account compute a digest that leaves the fees out and enforce a signed
    fee cap, so one leaf serves every fee variant. In the model, leaving out the frames or the
    cap check breaks it [MC]. Its digest (v2) also binds sponsors' signature entries, so EOA,
    secp256k1 and P256 sponsors can each re-sign a fee variant (`frame/STRATEGY_B.md`). It is
    implemented and tested on EELS and Nethermind, but not audited.
- **Rotation and recovery** (`frame/ROTATION.md`): a recovery tree installs a new operational
  tree, with strategy A or, in `PqaaFrameAccountRB`, strategy B. A rotation costs about 0.4
  Mgas, plus one storage slot that is never freed (`docs/assurance-ledger.md` §8). Retired
  trees cannot return [TEST]. In the model, they are excluded only after finality [MC].
- **Agreement between implementations [TEST]:** blocks were imported into Nethermind through
  the Engine API and computed independently by EELS. The two agreed on every case run,
  including a 2-block reorg that orphans a rotation. Only one execution client besides EELS
  was available (`docs/assurance-ledger.md` §6).

### 5.3 Cost of the signer

The figures below are from `docs/assurance-ledger.md` §8.
- Each replica adds about 8 ms of durable writes per signature on the measured machine.
- The state file keeps every binding and is rewritten in full on every signature. With a
  full history, an H20 key at K = 1 takes about 0.9 s per signature.
- A crash costs at most one leaf.

### 5.4 Known gaps (open, not hidden)

From `docs/assurance-ledger.md` §6, §7 and §9:
- **G5 (medium):** an attacker who holds the operational key can race recovery rotations,
  and each lost race costs one recovery leaf. With more operational nonces than recovery
  leaves, the attacker can exhaust recovery. Nothing enforces the safe sizing yet.
- **G1 (medium):** Equivocation in a recovery store refuses every operation, so recovery is
  lost.
- **G4 (low):** a rotation that lands at another nonce leaves the new key unusable.
- **Unfinished model runs:** several larger positive configurations reached the 30-minute
  budget with no violation. That is bounded evidence, not a completed check.
- **Not built:** some model controls for nonce confinement (AP3) and namespace isolation (AP4).
- **Not done at all:**
  - the frame accounts on proof frames (§2);
  - audits;
  - a second independent execution client;
  - side channels;
  - encryption of the seed at rest.

## 6. Where to look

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

1. **Signer responsibility.** Is it right that nothing in the protocol can record that a
   one-time key was used, so that reuse protection lives entirely in the signer (§4)? Is
   there a mechanism we missed? Would a sentence on stateful schemes, next to "leanSPHINCS
   Signature Limit", be useful in Security Considerations?
2. **The range check under proof frames.** With the signature list, our account reads the leaf
   index `q` and admits only leaves in `[K·nonce, K·nonce + K)`. Under proof frames, the
   account sees only `(verifier, key, msg)`.
   - **Our sketch** (not built or tested): carry `q` in the claim's `key`, as
     `keccak256(keyId || q)`, with `msg` left as the canonical signature hash. The contract
     verifier checks that the signature's leaf is `q`. The account tests `HASCLAIM` for each of
     the `K` values of `q` in its window. (`msg` cannot carry `q` together with the signature
     hash, because the signature hash commits to every claim.)
   - **The question:** is that the pattern you would expect, or is there a better way to bind
     something the proof contains to account state?
3. **Strategy B under proof frames.** Under proof frames, the account could compute its
   fee-agnostic digest `D` in `VERIFY` and test for a claim with `msg = D`. `D` would then have
   to leave out the claim that carries it. Do you expect
   accounts to use a fee-agnostic digest with a signed fee cap? Or is there a reason to keep
   them on the canonical signature hash?
4. **Is a stateful scheme still of interest?** With leanSPHINCS native, do you see a role for
   stateful schemes such as LMS in frame accounts? Or should work like this target leanSPHINCS
   accounts, where the signer only has to count?
5. **Recovery races (G5).** Racing a recovery rotation is a mempool-ordering problem. Is
   there an expected way for a recovery transaction to avoid that race, other than sending it
   privately to a builder?
6. **Sponsors.** At `dc5d5fa6`, Nethermind's pool refused contract sponsors that read their
   own state, and held one pending transaction per contract paymaster (`frame/ROTATION.md`,
   "Choosing a sponsor"). Is that the intended policy across clients?

## Appendix: questions for key-management readers

These are outside EIP-8141. Answer them only if they are in your area.

- **A-MONO.** Is "every witness is never rolled back, though it may be lost" an assumption
  operators can actually meet? What would you put in place of it?
- **Witness-first.** Is writing the witnesses before the primary worth the change to the
  implementation, given it helps only while A-MONO holds (`tla/README.md` §15)?
- **State growth.** The state file grows with every signature (§5.3). What bounded-state
  designs have you seen work for LMS or XMSS signers?
