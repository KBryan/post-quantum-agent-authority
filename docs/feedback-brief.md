# PQAA: a brief for reviewers

**Status:** draft for the repository owner. It has not been sent to anyone. It describes `main`
as of the merge of PR #35. Every claim below is copied from a document in this repository,
which is cited, and carries that document's evidence class.

**What we ask of you:** read §1–§3 (about ten minutes), then answer whichever questions in §5
fall in your area. Short answers help. "This is wrong because…" helps most.

## 1. What this is

PQAA is a research prototype of post-quantum transaction authority for Ethereum accounts,
built on LMS (RFC 8554), a stateful hash-based signature scheme. It has three parts:

- **A key store** (`rust/`, `pqaa`). It signs with LMS one-time keys and is built so that no
  one-time key signs two different messages, through crashes, restores from backup, concurrent
  requests and operator procedures. This is the part with the most evidence, and it does not
  depend on EIP-8141.
- **EIP-8141 frame accounts** (`frame/`). They verify an LMS signature in a `VERIFY` frame,
  and run on EELS (`eips/bogota/eip-8141` @ `52ca492`) and on Nethermind (`master-71667a0`).
  The Yul accounts are research artifacts and have not been audited.
- **An ERC-1271 account** (`contracts/`). It has scoped, revocable delegation, uses ERC-8001
  and ERC-8107 without modifying either, and is the original v0.1 design (`docs/protocol-spec.md`).

Nothing here has been deployed to a public network.

## 2. The central claim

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

## 3. How much to trust each result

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
of the larger ones stopped at the time budget without a violation (§4.4).

Each positive model result comes with negative controls. Each control removes one rule and
must produce a counterexample. All of them do (`tla/README.md`).

## 4. What we found

### 4.1 Key store (independent of EIP-8141)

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

### 4.2 EIP-8141 frame accounts

- **Gas [TEST, EELS]:** a `VERIFY` frame costs 91k–160k gas on average, depending on the LMS
  parameters. At W1–W2 the calldata floor sets the price. Under Amsterdam pricing, H10/W4
  (184k–236k per transaction) costs less than H10/W2 (315k). H5/W8 exceeds the 290k execution
  limit used (`frame/README.md`).
- **Two digest strategies** (`docs/stateful-signer-security.md` §7):
  - Strategy A signs the canonical signature hash, so every fee bump costs a new one-time
    leaf. Up to `K` variants per nonce.
  - Strategy B has the account compute a digest that leaves the fees out and enforce a signed
    fee cap, so one leaf serves every fee variant. In the model, leaving out the frames or the
    cap check breaks it [MC]. It is implemented and tested on EELS and Nethermind, but not
    audited.
- **Rotation and recovery** (`frame/ROTATION.md`): a recovery tree installs a new operational
  tree. A rotation costs about 0.4 Mgas, plus one storage slot that is never freed
  (`docs/assurance-ledger.md` §8). Retired trees cannot return [TEST]. In the model, they are
  excluded only after finality [MC].
- **Agreement between implementations [TEST]:** blocks were imported into Nethermind through
  the Engine API and computed independently by EELS. The two agreed on every case run,
  including a 2-block reorg that orphans a rotation. Only one execution client besides EELS
  was available (`docs/assurance-ledger.md` §6).

### 4.3 Cost of the signer

The figures below are from `docs/assurance-ledger.md` §8.
- Each replica adds about 8 ms of durable writes per signature on the measured machine.
- The state file keeps every binding and is rewritten in full on every signature. With a
  full history, an H20 key at K = 1 takes about 0.9 s per signature.
- A crash costs at most one leaf.

### 4.4 Known gaps (open, not hidden)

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
- **Not done at all:** audits, a second independent execution client, side channels, and
  encryption of the seed at rest.

## 5. Questions

### For EIP-8141 authors and client developers

1. **Signer responsibility.** Is it right that nothing in the protocol can record that a
   one-time key was used, so that reuse protection lives entirely in the signer (§2)? Is
   there a mechanism we missed?
2. **Strategy B.** Is a fee-agnostic digest computed in `VERIFY`, with a signed fee cap
   (§4.2), a pattern you expect accounts to use? Or is there a reason to keep accounts on the
   canonical signature hash?
3. **Recovery races (G5).** Racing a recovery rotation is a mempool-ordering problem. Is
   there an expected way for a recovery transaction to avoid that race, other than sending it
   privately to a builder?
4. **Sponsors.** Nethermind's pool refused contract sponsors that read their own state, and
   held one pending transaction per contract paymaster (`frame/ROTATION.md`, "Choosing a
   sponsor"). Is that the intended policy across clients?
5. **Security Considerations.** Would a short note on stateful signature schemes in EIP-8141's
   Security Considerations be useful? (A draft exists in
   `docs/stateful-signer-security.md` §11; it is not approved for submission.)
6. **Spec drift.** We reviewed EIP-8141 at `dc5d5fa6` (2026-11-01). Does anything since then
   change §4.2?

### For key-management and post-quantum readers

7. **A-MONO.** Is "every witness is never rolled back, though it may be lost" an assumption
   operators can actually meet? What would you put in place of it?
8. **Witness-first.** Is writing the witnesses before the primary worth the change to the
   implementation, given it helps only while A-MONO holds (`tla/README.md` §15)?
9. **State growth.** The state file grows with every signature (§4.3). What bounded-state
   designs have you seen work for LMS or XMSS signers?

## 6. Where to look

| To check | Read |
|---|---|
| Every property and all its evidence | `docs/assurance-ledger.md` |
| Property statements and arguments | `docs/authority-properties.md` |
| Assumptions and attacker model | `docs/threat-model.md` |
| EIP-8141 analysis | `docs/stateful-signer-security.md` |
| Frame accounts, gas, reproduction | `frame/README.md`, `frame/ROTATION.md`, `frame/STRATEGY_B.md` |
| Models and every TLC result | `tla/README.md`, `tla/results/` |
| Build and run everything | `README.md` ("Build and test", "Reproduce") |
