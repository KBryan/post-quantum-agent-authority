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
- **EIP-8141 frame accounts** (`frame/`). They verify an LMS signature in a `VERIFY` frame,
  and run on EELS (`eips/bogota/eip-8141` @ `52ca492`) and on Nethermind (`master-71667a0`).
  They target an earlier revision of EIP-8141 (§2). The Yul accounts are research artifacts
  and have not been audited.
- **An ERC-1271 account** (`contracts/`) with scoped, revocable delegation: the original v0.1
  design (`docs/protocol-spec.md`). It is not needed for anything below.

Nothing here has been deployed to a public network.

## 2. Which EIP-8141 we tested

The frame accounts were built and measured against EIP-8141 at ethereum/EIPs `dc5d5fa6`
(2026-11-01), the revision EELS `52ca492` implements (branch `eips/bogota/eip-8141`).

EIP-8141 changed after that, at `7188434f` (EIPs PR #12714, merged 2026-12-05). Among the
changes:
- **Proof frames replace the signature list.** A `PROOF` frame asserts a claim
  `(verifier, key, msg)`, checked by a protocol verifier or by a contract verifier run in a pure
  context. Other frames test claims with `HASCLAIM`. "No frame can read the `data` of a proof
  frame: only its verifier receives the proof." `SIGDATACOPY` and `SIGPARAM` are gone.
- **A protocol verifier for leanSPHINCS**, a stateless hash-based scheme (§3).
- **`PROOF_COMMIT_FLAG`**: a proof frame may have the canonical signature hash commit to its
  proof's keccak256 digest, not only to its length. It has since been removed (below).

Two more changes were merged on 2026-12-07:
- `6eb8de50` (EIPs PR #12848) removes `PROOF_COMMIT_FLAG`. The canonical signature hash again
  commits only to each proof's length.
- `d44d2fd4` (EIPs PR #12852) reserves a `nonce_keys` list before `nonce` in the payload, required
  to be empty, for EIP-8250 keyed nonces. Transactions behave as before, but the encoding and
  both hashes change.

On 2026-12-09, `1f9cc159` (EIPs PR #12826) specified leanSPHINCS by the `lean_sphincs` crate of
leanEthereum/leanVM. The key, the 7,740-byte signature and the 13,200 gas are unchanged, so the
figures in §3 stand. EIPs PR #12867 (verifier-defined claims, a claim/witness split) was merged the
same day and reverted pending review (`8f987970`, the latest change as of 2026-12-09).

Everything in this brief that cites the EIP cites `dc5d5fa6` or `7188434f`, and none of the later
changes alters what we say about those revisions. Open EIPs pull requests would change parts of
it, among them:
- #12882, which resubmits #12867. It may change how a claim carries the leaf index, which is what
  our question 2 (§7) asks about;
- #12845, which moves the transaction and its receipt to standard SSZ with SHA-256 tree hashes. The
  signature hash becomes the EIP-6493 SSZ signature hash of the payload, and the transaction hash
  covers the roots of the payload and of a separate list of proofs. A proof frame becomes its own
  frame type: it names its verifier, carries no `value` or `data`, and holds its claim and its
  proof's length as fields. Gas pricing is unchanged (checked at PR head `2e99e895`): the claim's
  64 bytes are still priced at the weighted rate and the proof uniformly, with the same constants
  and `MAX_VERIFY_GAS`. Our question 2 sketch (§7) already assumes a separately named verifier,
  so it is not affected.
  Under #12845 the binding of a transaction rests on SHA-256 collision resistance, which a 32-byte
  output bounds at 128 bits. If the proposed 2027–28 move to SHA3-384 for blocks, receipts and
  state happens, we read the SHA-256 hasher as transitional. EIP-6493 takes the hasher as a
  parameter, but both hashers it defines return `Hash32`, and SSZ merkleizes 32-byte chunks.
  A 48-byte hash would change the commitment, not only the choice of hasher
  ([threat-model.md](threat-model.md) §3.1). Would #12845 say how it expects to move to a
  hash wider than 32 bytes?

EELS's default branch, `forks/bogota`, implements proof frames: the signature list was replaced
on 2026-12-04 (`d62ed50`, execution-specs PR #4123, with the three protocol verifiers), and
`PROOF` became mode 3 on 2026-12-07 (`46827ec`). We have not run anything on it.

Our frame accounts read signature-list entries, so they do not run on `7188434f` as written.
That covers the `ARBITRARY` entry, `SIGDATACOPY`, and the strategy B digest, which binds
signature entries. The key store, the central claim (§4) and the model results do not depend
on the signature list. We have not re-implemented the accounts on proof frames, although EELS
now makes that possible; questions 2 and 3 ask how you would expect it to look before we do.

One limit is the same at both revisions: `MAX_VERIFY_GAS` is 100,000. We ran at 290,000, and
Nethermind at 300,000, following EIPs PR #12644, which is still open. At 100,000 (ranges are
the minimum and maximum execution gas of one `VERIFY` frame, over H5 and H10, which give
similar ranges):
- W2 `VERIFY` frames fit (87k–97k gas);
- W1 is at the edge (97k–106k). W1 needs fewer hash steps than W2 (about 133 against 200 on
  average) but has twice as many chains (265 against 133); by our estimate from the per-hash
  fit, the per-chain work, not copying the signature, is what pushes it to the edge;
- W4 does not fit (148k–176k), although it is the cheapest per transaction (§5.2).

## 3. Relation to leanSPHINCS

EIP-8141 at `7188434f` gives the reason for a stateless scheme in its own words:

> It is stateless: unlike a stateful hash-based scheme, its signer keeps no index whose reuse
> would break the key, so one key can sign from several devices and be restored from a backup.

That is the problem PQAA's key store exists to solve.

On cost: a native leanSPHINCS verifier takes a constant 13,200 gas of execution for a
7,740-byte signature. Our LMS verification runs as EVM code in a `VERIFY` frame and takes
87k–176k gas of execution (§2, §5.2). Per transaction the picture changes, because signature
bytes are priced too: an LMS H10/W4 signature is about 2.5 KB, a third the size of a
leanSPHINCS signature. At `7188434f` a proof is priced by its length as non-zero calldata, so
the EIP-7976 floor charges 64 gas per proof byte. By our arithmetic from the EIP's formulas,
that puts a leanSPHINCS transaction at about 0.51 Mgas, set by the floor. At `4ac9c0fd`
(2026-12-10) the floor prices every byte of every frame at 64 gas, plus
`FRAME_TX_INTRINSIC_COST` (12,000). For a proof frame, a `VERIFY` frame and one `SENDER`
frame (an ETH transfer, or a call with 68 bytes of data), the frames encode to about
7,890–7,950 bytes, so the floor is about 517k–521k, or
roughly 0.52 Mgas. Our H10/W4
transactions cost 184k–236k at `dc5d5fa6` [TEST]. On proof frames (EELS, `d44d2fd4`) they cost
265k at the 99.99th-percentile declared limit, against 324k for H10/W2 [TEST]: the proof frame
charges its declared limit, not the gas used (`frame/README.md`). With the `4ac9c0fd` floor
(EELS PR #4167, not yet merged) H10/W2 drops to 322k and W4 is unchanged. Cost aside, statelessness is the property that decides it:
for an account that can use leanSPHINCS, we do not claim LMS is the better choice.

Two points from this work may still be useful to you:
- **Signers have to count.** The EIP's "leanSPHINCS Signature Limit" section already puts a
  count on the signer: "The protocol does not count signatures: a high-volume signer … must
  count its own and move to a new key before reaching the limit." The difference is in what
  goes wrong:
  - For leanSPHINCS, the EIP says each further signature from a reused FORS instance weakens
    it.
  - For LMS, one reused one-time key can be enough: two signatures on one LM-OTS key let an
    attacker "potentially generate a forged signature of a third message" (RFC 8554 §5.4.1).

  The evidence in §5.1 is about keeping that state correct.
- **Stateful schemes as contract verifiers.** Our LMS verifier hashes only through the SHA-256
  precompile, so it could run as a contract verifier in a proof frame. It would lose the range
  check (§4, requirement 3), because the account can no longer read the leaf index, unless the
  leaf index is carried in the claim. Question 2 sketches how.

## 4. The central claim

From `docs/stateful-signer-security.md` §1:

> Can Ethereum support stateful post-quantum transaction authority without the protocol
> managing signing state? Yes, for safety. But the property that matters, that no one-time key
> signs twice, is enforced entirely by the signer, and nothing in Ethereum can check it.

The protocol and the account can bind each signature to one `(chain, sender, nonce, frames,
fees)` and consume each nonce once per chain history [SPEC]. A verifier that admits only leaves
in a range derived from the nonce confines each leaf to one nonce. Once that nonce is consumed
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

- **Gas [TEST, EELS]:** averaged per LMS parameter set, a `VERIFY` frame costs 91k–160k gas;
  individual frames range from 87k to 176k (§2). At W1–W2 the calldata floor sets the price.
  Under Amsterdam pricing, H10/W4 (184k–236k per transaction) costs less than H10/W2 (315k).
  H5/W8 exceeds the 290k execution limit used (`frame/README.md`). §2 compares these with
  `MAX_VERIFY_GAS`.
- **Two digest strategies** (`docs/stateful-signer-security.md` §7):
  - Strategy A signs the canonical signature hash, so every fee bump costs a new one-time
    leaf. Up to `K` variants per nonce.
  - Strategy B has the account compute a digest that leaves the fees out and enforce a signed
    fee cap, so one leaf serves every fee variant. In the model it holds with the frames bound
    in the digest and the cap checked; removing either gives a counterexample [MC]. Its digest
    (v2) also binds sponsors' signature entries, so EOA, secp256k1 and P256 sponsors can each
    re-sign a fee variant (`frame/STRATEGY_B.md`). It is implemented and tested on EELS and
    Nethermind, but not audited.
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
  was available (`docs/assurance-ledger.md` §6).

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
- **Not done at all:**
  - the frame accounts on proof frames (§2);
  - audits;
  - a second independent execution client;
  - side channels;
  - encryption of the seed at rest.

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

1. **Signer responsibility.** Two kinds of reuse differ here. The protocol prevents repeated
   on-chain authorisation: each nonce is consumed once, and the range check confines a leaf to
   its nonce (§4). Is it right that nothing in the protocol can prevent cryptographic reuse, a
   one-time key signing two messages, so that this protection lives entirely in the signer? Is
   there a mechanism we missed? Would a sentence on stateful schemes, next to "leanSPHINCS
   Signature Limit", be useful in Security Considerations?
2. **The range check under proof frames.** With the signature list, our account reads the leaf
   index `q` and admits only leaves in `[K·nonce, K·nonce + K)`. Under proof frames, the
   account sees only `(verifier, key, msg)`.
   - **Our sketch** (not built or tested): carry `q` in the claim's `key`, as
     `keccak256(keyId || q)`, where `keyId` commits to the LMS public key. `msg` stays the
     canonical signature hash. The proof supplies the LMS public key, `q` and the signature;
     the verifier derives `keyId` from the public key, checks that `keccak256(keyId || q)`
     equals the claim's `key`, that the signature's leaf is `q`, and that it verifies. The
     account, which stores `keyId`, tests `HASCLAIM` for each of the `K` values of `q` in its
     window.
   - (`msg` cannot carry `q` together with the signature hash: the signature hash commits to
     every claim's encoded `key` and `msg`, and a zero `msg` stands for the hash only because
     zero is what is encoded.)
   - **Under keyed nonces.** The window comes from `TXPARAM(0x01)`, so it assumes each nonce
     value is consumed once per chain history. Suppose a later fork allows non-empty
     `nonce_keys` (EIP-8250). Then transactions with different key sets "may all be included
     with the same `TXPARAM(0x01)` value" ("Nonce Introspection"), and one leaf could authorise
     more than one included transaction. A strategy B signature could also be included again
     under another key set. `D` commits the nonce but not `nonce_keys`, which is the case your
     "Nonce Introspection" section warns about. Strategy A is not affected: the canonical
     signature hash covers `nonce_keys`. Our plan is for the account to refuse non-empty
     `nonce_keys` (`TXPARAM(0x0D) == 0`, as EIP-8250 allows), which closes both. The
     alternative is to key the window and `D` by key set. Neither is built. The refusal can
     only be written for EIP-8250, since `TXPARAM(0x0D)` is undefined in EIP-8141 and halts
     there; until then your required-empty `nonce_keys` covers it. Our accounts cannot be
     upgraded, so a strategy B account deployed before EIP-8250 would become replayable at
     activation and would have to be retired first. Strategy A accounts are not exposed.
     The open EIPs PR #12855 says the same of immutable code in general
     (`docs/stateful-signer-security.md` §2.1, `docs/threat-model.md` T16).
   - **The question:** is that the pattern you would expect, or is there a better way to bind
     something the proof contains to account state? And is refusing non-empty `nonce_keys` what
     you would expect of an account whose authorisation is tied to the nonce?
3. **Strategy B under proof frames.** Under proof frames, the account could compute its
   fee-agnostic digest `D` in `VERIFY` and test for a claim with `msg = D`. `D` would then have
   to leave out the claim that carries it. Do you expect accounts to use a fee-agnostic digest
   with a signed fee cap? Or is there a reason to keep them on the canonical signature hash?
4. **Is a stateful scheme still of interest?** With leanSPHINCS native, do you see a role for
   stateful schemes such as LMS in frame accounts? Or should work like this target leanSPHINCS
   accounts, where the signer only has to count?
5. **Recovery races (G5).** We stopped a race from costing recovery leaves by signing a
   digest without the nonce or the fees (§5.2). The race itself remains: the holder of the old
   key can still delay a rotation by taking nonces first. Is there an expected way for a
   recovery transaction to avoid that, other than sending it privately to a builder?
6. **Sponsors.** At `dc5d5fa6`, Nethermind's pool refused contract sponsors that read their
   own state, and held one pending transaction per contract paymaster (`frame/ROTATION.md`,
   "Choosing a sponsor"). Is that the intended policy across clients?

## Appendix: questions for key-management readers

These are outside EIP-8141. Answer them only if they are in your area.

- **A-MONO.** Is "no witness is ever rolled back, though one may be lost" an assumption
  operators can actually meet? What would you put in place of it?
- **Witness-first.** Is writing the witnesses before the primary worth the change to the
  implementation, given it helps only while A-MONO holds (`tla/README.md` §15)?
- **State growth.** The state file grows with every signature (§5.3). What bounded-state
  designs have you seen work for LMS or XMSS signers?
