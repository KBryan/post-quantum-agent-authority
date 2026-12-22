# Findings

ERC-8547 at `eeee9afd`, ERC-8373 at `5b768841`, ERC-8001 at `110d5c24`, ERC-8107 at `831b1c15` (2026-12-21). All evidence is local: synthetic
keys, Anvil, no public network. Commands run from this directory after `./run.sh`; `pytest` means `.cache/venv/bin/python -m pytest`.
The classes are *ambiguity*, *interoperability*, *stale asset*, *observed divergence*, *consumer guidance* and *optional extension*. None is an
exploitable defect in a deployed contract.

**Update, 2026-12-22.** F1, F3 and F4 were raised with the author ([post 49](https://ethereum-magicians.org/t/30655/49)), who answered all three
([post 53](https://ethereum-magicians.org/t/30655/53)) and revised the draft at `303b7d12`. F3 is repaired. F4 no longer fails the day, but
leaves a dependence on the validator's token list. F1 was answered for a rotation, not for a sale. Dated notes below; everything else, and all
recorded evidence, is about `eeee9afd`.

## Ranked summary

| ID | Finding | Class | Confidence |
|---|---|---|---|
| F1 | A seller's future `activated_at` keeps the buyer from having any key in force | interoperability, 8373 and 8547 | High on the text; not run in another implementation |
| F4 | A relayed ERC-8001 execution that moves no listed token gets `response` 0 | optional extension | High |
| F3 | Receipt vector P4 predates the token-list rule | stale asset | High |
| F2 | A block number is not enough to name a past trust state | consumer guidance, 8107 | High |
| F5 | Two rules answer "current authority" for a sold agent | ambiguity | High |
| F6 | Which fields name a chain outside `eip155` is undefined | ambiguity | High |
| F8 | Same-block order against timestamp activation | ambiguity, narrow | Medium |
| F9 | Action-time authority with no cited action is undefined | ambiguity | Medium |
| F7 | Letter case of `agentRegistry` is undefined, but signed | ambiguity | High |
| F10 | SDK 0.15.0 signs a pre-draft format | observed divergence, disclosed | High |

## F1. The seller's activation time binds the buyer

- **Question:** does a new owner's key take effect from its own activation boundary?
- **Revision and section:** ERC-8373 *Resolution*: a successor's "`B` is not earlier than its predecessor's", else the chain is malformed and
  artifacts are "unverifiable". Against it, ERC-8373 *Succession of ownership*: "Once admitted, `b` is the tip and governs from its activation
  boundary", and the previous owner "has no say over the new owner's binding". The admission steps do not check B.
- **Fixture:** `test_sellers_activation_time_binds_the_buyer`. K bound at 1000 with `activated_at` 2000, sale at 1500, buyer binds N at 1600.
- **Expected:** N in force from 1600, as the succession text says.
- **Observed:** B = 1600 precedes 2000, so the chain is malformed and N is `unknown`, still so after 2000. We found no repair in the text once
  such a binding is anchored. A buyer who first waits, or sets `activated_at` ≥ 2000, has no key in force until then. No upper limit on
  `activated_at` is given, so a seller can choose a date decades away.
- **Profile:** the rule applies under both. Under `pq_key_binding.v2` it takes effect from the buyer's anchor (1600), which is what we
  evaluated. Under v1, earlier artifacts of the identity become unverifiable too.
- **Reproduce:** `pytest -q tests/test_controls.py -k sellers`
- **Evidence:** real ML-DSA signatures over constructed chain evidence. The control without `activated_at` gives `true`.
- **Author's answer, 2026-12-22 ([post 53](https://ethereum-magicians.org/t/30655/53)):** intended. The predecessor governs until a delayed successor activates, a gap needs a
  revocation, and a successor that would activate first malforms the chain. That describes a rotation. Our question did not mention the sale, and
  there it does not hold: the delayed binding is the seller's own, first one, so nothing governs before it, no revocation is involved, and the
  buyer cannot choose an earlier B. ERC-8373's text on this is unchanged at `b2998577` (2026-12-22). Still open.
- **Limitations:** our reading of the text, in our verifier. The published succession vectors (32 cases) contain no `activated_at`. A buyer can
  see the seller's binding before buying.
- **Confidence:** high that the two passages conflict; the authors may intend another reading.
- **Earlier work:** TMerlini's case `transfer-pre-activation-new-owner-key` has this timeline and says K2 is in force from 1600, following
  ERC-8547 alone. It asserts results only for the old key, so the conflict does not show there.
- **Possible repair:** compare B only between bindings of the same owner.

## F2. Position, not block, for past trust

- **Question:** what reference identifies the trust state an execution relied on?
- **Revision and section:** ERC-8107 *Registration continuity*: order "by block number, transaction index and log index, not by block
  timestamp". The text says this of trust and registration events; applying it to revocation and execution is our extension.
- **Fixtures:** C10a (revoked later in the execution's block), C10b (earlier in it), C10c (order unknown).
- **Expected and observed:** trust `true`, `false`, `unknown`.
- **Also observed:** an archive node answers "admitted" at block N−1 and "not admitted" at N in both C10a and C10b, though the right answers are
  opposite. In C06 and C09b the registry view still admits a name after its re-registration; ERC-8107 documents this and leaves the check to
  the coordinator.
- **Reproduce:** `pytest -q tests/test_corpus.py -k "archive or C10"`
- **Evidence:** `evidence/results.json`; `stateReads` in `evidence/chain/C10*.json.gz`.
- **Limitations:** local chain; same-block cases are rare in practice.
- **Confidence:** high. This is guidance for consumers, not a defect in ERC-8107.

## F3. Receipt vector P4 predates the token-list rule

- **Question:** do the published receipt vectors match the text?
- **Revision and section:** ERC-8547 *Validation*, step 4: a `Transfer` alone links a transaction "only when its contract is on a token list the
  validator publishes" (`6a03ef95`, 2026-12-21). `receipt-vectors.json` last changed in `e653d514`, 2026-12-20.
- **Fixture:** P4, a named token's `Transfer` in a transaction the wallets neither sent nor received.
- **Expected by the vector:** pass. The file names no token list, and its notes describe the earlier rule.
- **Observed:** pass with the token on the list, fail without. All other cases match either way.
- **Reproduce:** `pytest -q tests/test_upstream.py -k "token_list or named_token"`
- **Evidence:** `vectors/upstream/receipt-vectors.json`, `tests/test_upstream.py`.
- **Limitations:** none known.
- **Confidence:** high.
- **Possible repair:** add the list to the vector file, and a second case without it.
- **Repaired at `303b7d12`, 2026-12-22:** the file now has `tokens`, and a case F11 whose token is not on it. The unchanged verifier agrees with
  every case, F11 and O3 included: `pytest -q tests/test_upstream_303b7d12.py`.

## F4. A relayed ERC-8001 execution that moves no listed token fails step 4

- **Question:** does a truthful log of a relayed coordination validate?
- **Revision and section:** ERC-8547 *Daily action log*: an entry for an on-chain transaction MUST end with its hash. *Validation*, step 4: "an
  address-typed indexed topic alone is not enough". ERC-8001: anyone may call `executeCoordination`.
- **Fixtures:** D02 (token on the list), D02b (not on the list), D02c (no token moves).
- **Expected and observed:** `response` 100, 0, 0. In all three the execution is authorised by every predicate and the log is truthful.
- **Reproduce:** `pytest -q tests/test_corpus.py -k D02`
- **Evidence:** `evidence/results.json`, reason `not-involved`.
- **Limitations:** the spec behaves as written, and vector F5 fixes the generic rule. The reason for that rule (anyone can emit events) is sound.
- **Confidence:** high.
- **Earlier work:** the same gap for smart accounts was closed with a list of recognised EntryPoints, after review on the pull request.
- **Possible extension:** a list of recognised coordinators ([optional-profile.md](optional-profile.md)).
- **Changed at `303b7d12`, 2026-12-22:** the entry of an execution that involves none of the wallets now ends without a hash and carries it in an
  earlier field. It counts in `uncitedEntries`, and the core makes no claim about it. With the logs of D02b and D02c rewritten that way and
  signed again, `response` is 100. `historicalAttribution` and `actionTimeAuthority` go from `true` to `unknown`, since no action is cited.
- **What remains:** "involves" is defined by step 4, so the right form depends on the validator's token list, which the agent may not know when it
  signs. D02 and D02b are one execution under two lists:

  | Entry | Token listed | Token not listed |
  |---|---|---|
  | Ends with the hash | `response` 100, completeness `true` | `response` **0**, completeness `true` |
  | Hash in an earlier field | `response` 100, completeness **`false`** | `response` 100, completeness `true` |

  Completeness is `false` because the listed token's `Transfer` leaves a wallet and no entry cites its transaction. This applies only where a
  listed or listable token moves; D02c, where none does, has one right form. Reproduce: `pytest -q tests/test_upstream_303b7d12.py -k f4`.

## F5. Current authority after a sale

- **Question:** is a sold agent's old key current while the registration file still lists it?
- **Revision and section:** ERC-8547 *Verification results*: decided by "the current registration file"; and "from the transfer on, that key is
  `false`, not `unknown`".
- **Fixtures:** B07 (sold), B08 (sold and bought back without a new binding); TMerlini's `transfer-pre-activation-after-transfer`.
- **Expected:** B07 `false`, by the second rule. B08 not asserted.
- **Observed:** B07 `false`. TMerlini's published expectation for the same situation is `true`, by the first rule.
- **Reproduce:** `pytest -q tests/test_controls.py -k after-transfer`
- **Evidence:** `evidence/results.json`; the disagreement is asserted in the test, not hidden.
- **Limitations:** two readings of one text. Neither implementation is shown to be wrong.
- **Confidence:** high that both sentences apply.

## F6. What names a foreign chain

- **Question:** which entries are outside step 4?
- **Revision and section:** ERC-8547 *Daily action log*: an entry on a chain "outside the `eip155` namespace (naming, e.g., a `solana:` CAIP-2 id)".
- **Fixture:** `test_09_only_a_foreign_chain_leaves_step4`: a non-existent transaction with a field `order:123`.
- **Expected:** `response` 0.
- **Observed:** read by shape, `order:123` is a valid CAIP-2 id, the entry leaves step 4 and `response` is 100. Our first version did this. With a
  list of known namespaces the result is 0. A list has its own cost: a real chain missing from it is read as the home chain and fails.
- **Reproduce:** `pytest -q tests/test_review.py -k test_09`
- **Evidence:** `verifier/core.py`, `FOREIGN`.
- **Limitations:** such an entry still counts in `uncitedEntries`, and an agent can always name a real foreign chain. The risk is two validators
  disagreeing, not a bypass.
- **Confidence:** high.

## F7. Letter case of `agentRegistry`

- **Question:** do two implementations build the same message?
- **Revision and section:** ERC-8547 *Signed message*. Other addresses are said to be lowercase; this one is not mentioned.
- **Fixture:** `test_registry_letter_case_changes_the_signed_bytes`.
- **Expected:** one canonical form.
- **Observed:** the vectors use mixed case and SDK 0.15.0 lowercase. Integrity is `false` if a verifier rebuilds the message in the other case.
- **Reproduce:** `pytest -q tests/test_upstream.py -k letter_case`
- **Evidence:** `vectors/upstream/test-vectors.json`.
- **Limitations:** no effect when the verifier takes the string from the attestation.
- **Confidence:** high.

## F8. Order inside a block

- **Question:** does a binding cover an action earlier in its own block?
- **Revision and section:** ERC-8547 *Verification results*: "an action in a block whose timestamp equals the activation time is covered".
- **Fixtures:** B10b (action, then binding), B10c (action by A, sale to C, binding by C, in one block).
- **Expected:** B10b `true`; B10c not asserted.
- **Observed:** B10b `true`, as written. In B10c the timestamp rule covers A's action with C's key, while the owner-at-the-time rule does not. We
  report `unknown`.
- **Reproduce:** `pytest -q tests/test_corpus.py -k B10`
- **Evidence:** `evidence/results.json`.
- **Limitations:** needs a sale and a binding in the action's own block.
- **Confidence:** medium; the owner rule probably prevails.
- **Earlier work:** the timestamp comparison settled TMerlini's OQ3.

## F9. Days without a cited action

- **Question:** what is action-time authority when no entry cites a transaction?
- **Revision and section:** ERC-8547 *Verification results*: "when each action happened".
- **Fixtures:** E01, E04, E05 (refusals only), C03g (reverted).
- **Expected:** not asserted. **Observed:** we report `unknown`; `true` ("for every action") is equally defensible.
- **Reproduce:** `pytest -q tests/test_corpus.py -k "E01 or E04 or E05"`
- **Evidence:** `evidence/results.json`.
- **Limitations:** no wrong conclusion follows, but two validators would commit different `responseHash` values.
- **Confidence:** medium.

## F10. The published SDK signs an earlier format

- **Question:** does the reference SDK produce the draft's bytes?
- **Revision and section:** ERC-8547 *Signed message*, *Hashing*; SDK 0.15.0 at `c9a70610`.
- **Fixture:** the published test vectors. **Expected:** equal.
- **Observed:** 7 of 10 items agree. The empty root, the canonical message and `agentId` above 2^53 differ.
- **Reproduce:** `node compare_sdk.mjs`. **Evidence:** `evidence/sdk-comparison.json`.
- **Limitations:** the ERC itself says that the deployment predates the draft, so this is a measurement.
- **Confidence:** high.

## Hypotheses

- **H1, supported.** The answer is a composition. ERC-8547's `response` is 100 in all 14 fixtures where a transfer was cited but not
  authorised (A02–A08, B07, C02, C03, C06, C08b, C09b, C10b), as designed.
- **H2, supported with one correction.** Events and their order suffice for consent and trust, but the ERC-8001 events omit participants and
  expiry. Those come from the proposal's calldata.
- **H3, supported.** No new signed field was needed. The planned reason for an intentHash field was mostly disproved: withholding it changed no
  authorisation result.

## Already resolved by others

| Topic | By |
|---|---|
| Transfer, rebinding and buy-back; 17 authority cases; report vectors | TMerlini (Echo-Merlini/independent-runs) |
| Conformance corpus, evidence audits | pipavlo82 (erc8373-independent-review) |
| `Transfer` spoofing, request slots, contract-wallet completeness | Zealynx |
| Refusal entries and profile | Eras256 / Nirium, pipavlo82 |
| `uncitedEntries` | alextitonis, TMerlini |
| Smart-account identities have no binding route | ERC-8547 text |
