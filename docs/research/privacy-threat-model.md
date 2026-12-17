# Privacy threat model for a Chaumian PQAA extension (research)

Phase 3 of the Chaumian privacy track ([README](README.md)). Base `R0 = ac3a0f4`.

This document **extends** the research threat model. It does not change `docs/threat-model.md`:

- every adversary, assumption and threat there (ADV-Q … ADV-X, A-HASH … A-NONCE, T1–T16) applies
  unchanged;
- the identifiers here use new prefixes (`PADV-`, `PA-`, `CP`) so they cannot collide.

The candidate properties CP1–CP7 are **candidates**:

- none is established;
- §8 gives the status of each after Phases 4–5.

## 1. System model

| Entity | Role |
|---|---|
| Principal `P` | Holds a PQAA account or an ENS identity; wants its agents to act without revealing `P` |
| Agent `a` | Software acting for `P`; holds pseudonym keys |
| Pseudonym `ψ` | A public key, and the address of the account it controls, under which `a` acts |
| Issuer `I` | Decides eligibility, admits pseudonyms to a roster for epoch `e`, and attests them (architecture B) |
| Mixes `M₁ … Mₙ` | A cascade: processing order 1 … n, independent operators, per-epoch keys |
| Relayer / sponsor | Submits transactions and pays gas (ADV-R, ADV-B) |
| Verifiers | The PQAA account, ERC-8001 coordination contracts and ERC-8107 registry: public code on a public chain |
| Counterparty | Another participant in a coordination |

A **roster** `Roster(I, e)` is the multiset of pseudonyms output by the cascade's final mix in issuer
`I`'s batch for epoch `e`. It is a set when pseudonyms are distinct, which keys from a CSPRNG give
with overwhelming probability.

## 2. Adversaries

| ID | Adversary | Capabilities | Not assumed |
|---|---|---|---|
| PADV-CHAIN | Public-chain observer | Reads every transaction, calldata, storage slot and log on every chain history, forever | — |
| PADV-NET | Global passive network observer | Sees every packet between participants, mixes, relayers and RPC endpoints: sizes, timing, endpoints | Cannot read AEAD-protected contents without keys |
| PADV-LINK | Correlator | Combines PADV-CHAIN and PADV-NET observations across epochs; intersection and long-term statistical disclosure | — |
| PADV-MIX(k) | Mix controller | Controls `k` of `n` mixes: reads their keys and state, reorders, drops, delays, duplicates and injects items | Controls fewer than `n` mixes for any property that needs an honest mix |
| PADV-COL | Colluder | The issuer, relayers, sponsors, counterparties or mixes share their views | The colluding set is stated for each claim |
| PADV-ENS | ENS and trust observer | Reads ENS registrations, resolvers and every ERC-8107 edge, denial and gate | — |
| PADV-ROT | Lifecycle exploiter | Watches key rotations, roster epochs, pseudonym exhaustion and revocations; correlates their timing | — |
| PADV-Q | Quantum adversary (= ADV-Q) | Breaks every discrete-log or factoring primitive, **including on traffic recorded earlier** ("harvest now, deanonymise later") | Cannot break SHA-256, Keccak, ML-KEM or AEAD beyond generic bounds (PA-PQ) |
| PADV-SEL | Selective-failure adversary | Drops, delays or blocks chosen items or participants, or floods a batch with its own items (the n − 1 attack), to shrink the anonymity set | — |

## 3. Observations and leakage

Fix an execution `σ`. The adversary's **view** is the tuple

```
View_A(σ) = ( Obs_chain(σ), Obs_net(σ), Obs_mix(σ, Corrupt), Obs_col(σ, Coll) )
```

- **`Obs_chain`**: the full chain history.
- **`Obs_net`**: per link, the sequence of `(time, size, src, dst)`.
- **`Obs_mix`**: for each corrupted mix, its full input, output, key material and the mapping
  between them.
- **`Obs_col`**: the internal state of every colluding non-mix party.

A **leakage function** `L` names what the design concedes. A privacy claim has the form:

> For any two executions `σ₀`, `σ₁` that differ only in the secret being protected and have
> `L(σ₀) = L(σ₁)`, the views `View_A(σ₀)` and `View_A(σ₁)` are indistinguishable.

"Indistinguishable" has two readings, and only the first is used in [MC]:

- **(symbolic)** The views are equal as terms, treating each ciphertext under a key the adversary
  lacks as an opaque atom of the right size.
- **(computational)** No probabilistic polynomial-time adversary distinguishes them with
  non-negligible advantage.

This track establishes neither in general. Symbolic equality at small bounds is the most [MC] can
give (§8).

## 4. Candidate properties

Each property gives:

- the claim;
- the experiment, or invariant;
- the leakage `L`;
- the failure conditions;
- whether it is a safety property (checkable on one execution) or a relational one (needing two).

### CP1 — Identity unlinkability (relational)

**Claim.** An observer cannot link a pseudonym `ψ` to its principal `P` beyond `L₁`.

**Experiment `Exp-CP1_b`.**

1. The adversary chooses two principals `P₀` and `P₁`. Both must be eligible, non-revoked and
   admitted to the **same** roster batch `(I, e)`.

   *Amended 2026-12-15 (`privacy-epochs-study.md` §3).* This experiment assumes the roster batch
   is also a **single mix batch at every mix**. If a mix processes one epoch's registrations in
   several batches, the anonymity set is the mix batch: `P₀` and `P₁` are hidden from each other
   only if they share one. Counterexample: TLA+ `PE_Bug_SplitBatch`.
2. The challenger runs registration for both.
3. The challenger makes `P_b`'s pseudonym perform an action the adversary chose, and `P_{1−b}`'s
   pseudonym perform the same action, in the same batch.
4. The adversary sees `View_A` and outputs `b'`. It wins if `b' = b`.

The swap keeps the multiset of actions the same and changes only *who* performed *which*.

**Leakage `L₁`:**

- the issuer and epoch;
- the roster;
- the number of principals per batch;
- each pseudonym's public actions, their times and their fee payer;
- the size of the anonymity set (the number of honest applicants in the batch).

**Failure conditions:**

- every mix corrupted (PADV-MIX(n));
- fewer than 2 honest applicants in the batch (n − 1, PADV-SEL);
- the issuer colludes **and** sees the roster position of an applicant, for example by marking its
  letter or by accepting it alone;
- the fee payer of `ψ`'s first transaction is linked to `P`;
- `ψ` reuses a key, `I` or LMS tree that `P` used elsewhere;
- a classical KEM was used in any layer and PADV-Q opens recorded traffic;
- targeted revocation (§6.2).

### CP2 — Coordination unlinkability (relational)

**Claim.** Transport metadata alone does not reveal which participant submitted which coordination
message.

**Experiment `Exp-CP2_b`.**

1. Two senders `s₀` and `s₁` each submit one fixed-size item to the same batch of the first mix.
2. The challenger swaps their messages if `b = 1`.
3. The adversary sees `Obs_net` and the corrupted mixes' views, and guesses `b`.

**Leakage `L₂`:**

- the number of items each sender submitted per batch;
- batch boundaries and timing;
- the item size (constant);
- the multiset of final outputs, including their **contents once they land on chain**.

**Failure conditions:**

- every mix corrupted;
- variable item size;
- in-order forwarding (no batch);
- replay of an item, so one input is seen twice;
- n − 1 flooding;
- an output whose on-chain content names its sender (§6.1).

### CP3 — Authority soundness (safety)

**Claim.** No action is accepted for a pseudonym unless authority was explicitly established for it,
and no privacy component can create or alter authority.

**Invariant (stated in `tla/privacy/PrivateAuthority.tla` as `Sound`):** For every accepted action
`(ψ, e, act)`, both of the following hold:

1. **Roster membership.** `ψ ∈ Roster(I, e)`, and `ψ` was admitted from an application of a
   principal that was eligible and not revoked when the epoch was issued.
2. **Integrity.** `act` is exactly what the pseudonym's key signed. No mix, relayer or issuer action
   changed it.

**Failure conditions (broken controls):**

- a self-created pseudonym is accepted;
- a mix rewrites an action;
- the verifier skips the roster check;
- rotation to a new pseudonym without the issuer.

*Amended 2026-12-15 (`cover-check-study.md`).* On the registration path, condition 1 also depends on
sender inclusion checks. A registration letter carries a pseudonym key that nobody has signed, so a
corrupt mix can replace one letter's key with its own and keep the issuer's count (S21, S22). The
issuer then signs a roster containing that key.

`PA_Safe` does not see this, because its `Admit(p, k)` abstracts the cascade out of registration.
`PrivacyRoster.tla` models the path. CP3 holds there (bound in the study) only under all three of
these conditions:

- every sender checks its own final item: PA-REG-CHECK for real letters, PA-COVER-CHECK for dummies;
- the check window stays open until every sender has checked;
- the roster is installed only after the window closes with no receipt.

Further failure conditions:

- a sender of either kind does not check;
- the window closes before every sender has checked;
- the roster is installed before the window closes (S23).

A corrupt mix can still force a roster to be discarded and the epoch re-run. That costs liveness,
not authority, which is consistent with R-SEP.

### CP4 — Revocation correctness (safety, with stated latency)

**Claim.** After a principal `P` is revoked at epoch `e`, no pseudonym of `P` has an action accepted
under any epoch `e' > e`. That includes pseudonyms created by rotation after the revocation.

**What CP4 deliberately does not claim** [PAPER, §6.2]. Under architecture B, pseudonyms that `P`
already holds for epoch `e` stay valid until `e` ends. The revocation latency is one epoch. This is
**weaker than `P5`**, which takes effect when `Revoke(g)` is included. Making it immediate without
linking needs a new construction:

- a zero-knowledge proof of non-revocation; or
- an issuer-wide emergency epoch rotation that re-registers every non-revoked principal.

**Failure conditions (broken controls):**

- revocation keyed by principal, with no epoch change, while the verifier checks only the pseudonym;
- self-rotation that carries authority into the next epoch.

### CP5 — Replay resistance (safety)

**Claim.** Each of the following is accepted at most once in its scope:

| Object | Scope | Mechanism |
|---|---|---|
| Mix input item | Per mix key epoch | Replay cache of the item's hash; keys rotate per epoch (M79/9 countermeasures 1–2) |
| Return address | Per mix key epoch | The address part's hash in the same cache |
| Pseudonym action | Per pseudonym key and nonce | The account bitmap (`P2`) for PQAA operations, or a consumed set in the research verifier |
| Roster pseudonym | Per epoch | A pseudonym admitted twice is refused |

**Failure conditions:**

- a cache keyed by the *output* rather than the input;
- no cache;
- acceptance without a consumed set.

### CP6 — Accountability (safety; option 1 of `private-agent-authority.md` §3.7)

**Claim.**

- **Mixes.** A mix that drops an accepted item can be proven to have done so: a signed receipt over
  the input's hash, plus the mix's signed output batch without the corresponding output.
- **Pseudonyms.** A pseudonym's signed actions are attributable to the pseudonym.

**Not claimed.** Identification of the principal behind a misbehaving pseudonym, or any form of
universal deanonymisation. Options 2 (bonds) and 3 (escrow) are open.

**Failure conditions:**

- receipts that a mix can repudiate (unsigned, or signed with a key that is not bound to the mix's
  published epoch key);
- batches that are not signed.

### CP7 — Post-quantum security (assessment, not a game)

Every primitive and commitment in a candidate design needs a quantum-security assessment. For the
Phase 4 prototype:

| Primitive | Used for | Hardness | Quantum status | Evidence |
|---|---|---|---|---|
| ML-KEM-768 (FIPS 203), RustCrypto `ml-kem` | Per-layer key encapsulation | Module-LWE | Designed for PQ security; IND-CCA2 per FIPS 203 | [ASSUMED] PA-PQ; implementation not audited by us |
| HKDF-SHA-256 | Derive layer keys from the KEM shared secret | Hash / PRF | Generic (Grover) bound | [ASSUMED] |
| ChaCha20-Poly1305 | Authenticated encryption of each layer | 256-bit key | Grover: about 2¹²⁸ | [ASSUMED] |
| SHA-256 | Replay tags, receipt digests | Preimage, second preimage | Generic | [ASSUMED] A-HASH |
| LMS SHA-256/M32 (`pqaa_signer::lms`) | Pseudonym signatures, mix receipts and batch signatures | Hash-based | Ledger's A-HASH | [TEST] RFC 8554 vectors (ledger §3); statefulness unchanged |
| **KEM–DEM composition per layer** | One layer = (ML-KEM ciphertext, AEAD ciphertext) | Standard hybrid-encryption composition | **Not assessed here** | No proof in this repository. The composition is the usual KEM–DEM pattern, not a new primitive, but its security in the nested cascade setting is [ASSUMED] |
| Nested layering against tagging | Unlinkability under active mixes | — | **Not assessed** | Tests cover specific tagging cases only |
| ENS names, ERC-8107 controllers | Architecture B identities | ECDSA if any controller is an EOA | **Broken by PADV-Q** | `docs/quantum-dependencies.md` §1: the issuer's and pseudonyms' names must be controlled by PQ accounts |
| Relayer and sponsor keys, transport TLS | Delivery | Usually classical | Liveness only for authority; **privacy-relevant** if transport confidentiality protects metadata | [INSP] |

**Harvest now, deanonymise later.** Every layer of a recorded mix item must be PQ when it is sent. A
later migration does not protect traffic already recorded. The prototype uses ML-KEM only; a
deployment should consider a hybrid KEM.

The prototype is **not** claimed to be post-quantum secure: the last three rows are unassessed.

## 5. Epochs, rotation and revocation

| Event | Rule (architecture B) | Property |
|---|---|---|
| Epoch `e` begins | Mixes publish new keys signed by the previous ones. The issuer opens applications for `e` | CP5 (old items die with old keys) |
| Registration | A principal applies with an un-mailed letter containing a fresh pseudonym. The issuer accepts per policy and mails the accepted letters as one batch. The final output is `Roster(I, e)` | CP1, CP3 |
| Pseudonym rotation | Only by registering in a later epoch. A pseudonym cannot hand authority to a key the issuer did not admit | CP3, CP4 |
| Revocation of `P` | The issuer refuses `P`'s applications from epoch `e + 1` onward. `P`'s epoch-`e` pseudonyms expire with `e` | CP4 with a one-epoch latency |
| Emergency revocation | The issuer ends epoch `e` early and re-registers every principal except `P` | CP4 immediate; costs a full re-registration, and the timing reveals that a revocation happened |

## 6. Is privacy incompatible with public Ethereum execution?

### 6.1 Participation is always public

ERC-8001 stores `participants` and emits each participant's acceptance (README §Phase 0).

- **Any CP2 claim stops at the chain**: transport privacy cannot hide that `ψ` accepted intent `h`
  at time `t`.
- **CP2 adds nothing beyond CP1 for on-chain actions.** If `ψ` is linkable to `P`, mixing the
  submission hides nothing that matters. If it is not, the mixing protects the network endpoint.
- **Verdict** [PAPER]: hiding *participation itself* is **incompatible** with ERC-8001 as specified.
  Only hiding *who is behind the participant* is possible.

### 6.2 Targeted revocation versus unlinkability

**Claim** [PAPER]. Suppose that, without a zero-knowledge mechanism:

- an issuer can publicly invalidate exactly the pseudonyms of principal `P` before the epoch ends;
  and
- the fact that `P` was revoked is known to the observer, as it is when revocation is public policy
  or visible to a counterparty.

Then the observer links `P` to those pseudonyms, and CP1 fails for `P`.

**Argument.**

1. The invalidation is a public on-chain write naming the pseudonyms. That is the only way a public
   verifier can learn of it.
2. The observer knows that `P` was revoked.
3. So the newly invalid pseudonyms belong to `P`, up to other revocations in the same window.

**Ways out:**

- (a) revoke only by epoch, with one-epoch latency (§5);
- (b) emergency re-registration of everyone (§5);
- (c) hide which pseudonym a revocation affects, which needs a zero-knowledge non-revocation proof on
  every use (architecture C).

Under (a) and (b), CP4 is weaker than `P5`. This is a **fundamental trade-off** for any
public-verifier design without zero knowledge.

**Scope of the claim.** It does not apply to a revoked principal whose revocation is itself secret.
In that case the observer learns that *some* principal in the batch was revoked.

### 6.3 Fee payment

A transaction has a public payer.

- If `ψ` pays from funds sent by `P`, CP1 fails.
- A sponsor serving many pseudonyms is a PADV-COL candidate that sees all of them.
- **Verdict** [PAPER]: CP1 for on-chain actions needs a fee path unlinkable to `P`. That is outside
  Chaum's constructions and outside this track. It is a precondition stated as **PA-FEE**.

### 6.4 Timing and volume

Inclusion times are public. A pseudonym whose activity pattern matches its principal's known
schedule is linkable (PADV-LINK).

- Batching on the mix side does not batch block inclusion.
- **Verdict:** CP1's leakage `L₁` must include action timing. No protection is claimed against
  long-term intersection.

### 6.5 Trust-graph exposure

ERC-8107 paths are public (`private-agent-authority.md` §4). Under architecture B:

- the path shows `issuer → ψ`;
- the issuer's own edges show who the issuer is trusted by.

If an issuer serves a single principal, the batch has size 1 and CP1 is void. **Precondition
PA-BATCH:** each roster batch contains at least two honest principals, and preferably many.

### 6.6 Summary

| Property | Compatible with public execution? |
|---|---|
| CP1 | **Partly.** Pseudonymity within a roster batch, given PA-FEE, PA-BATCH and the leakage `L₁` |
| CP2 | Only for transport metadata. Participation is public |
| CP3 | Yes. It is ordinary public safety |
| CP4 | Yes, with one-epoch latency. Immediate targeted revocation conflicts with CP1 (§6.2) |
| CP5 | Yes |
| CP6 | Yes, in its pseudonym-level form only |
| CP7 | Depends on every primitive, including ENS controllers and fee paths |

## 7. Attack scenarios and where they are exercised

| # | Scenario | Property | Exercised by |
|---|---|---|---|
| S1 | Every mix in the cascade colludes | CP1, CP2 | Rust `all_mixes_corrupt_link_everything`; TLA+ `PCU_Bug_AllCorrupt` |
| S2 | n − 1 flooding of the honest mix | CP1, CP2 | Rust `n_minus_one_flooding_isolates_target`; TLA+ `PCU_Bug_NMinusOne` |
| S3 | In-order forwarding (no batch) | CP2 | TLA+ `PCU_Bug_FIFO` |
| S4 | Variable item size | CP2 | Rust `items_have_fixed_size`, `oversize_message_is_refused` |
| S5 | Replay of an input item to a mix | CP2, CP5 | Rust `replayed_item_is_refused`; TLA+ `PCU_Bug_NoReplayCache` |
| S6 | Reused return address | CP5, CP1 | Rust `return_address_is_single_use` |
| S7 | Tagging: a corrupt mix modifies an item | CP2, CP3 | Rust `tampered_layer_is_rejected` |
| S8 | A mix drops an item | CP6 | Rust `dropped_item_is_provable_with_receipt` |
| S9 | Self-created pseudonym | CP3 | Rust `unregistered_pseudonym_is_refused`; TLA+ `PA_Bug_NoRosterCheck` |
| S10 | A mix rewrites an action | CP3 | Rust `mix_cannot_alter_signed_action`; TLA+ `PA_Bug_MixAlters` |
| S11 | Revocation without an epoch change | CP4 | TLA+ `PA_Bug_RevokeByPrincipal` |
| S12 | Self-rotation past revocation | CP3, CP4 | TLA+ `PA_Bug_SelfRotate` |
| S13 | Replay of an accepted action | CP5 | Rust `action_replay_is_refused`; TLA+ `PA_Bug_NoConsumed` |
| S14 | LMS tree as pseudonym links its uses | CP1 | Rust `lms_tree_links_uses`, `lms_leaf_index_leaks_use_count` |
| S15 | Targeted revocation links principal to pseudonyms | CP1 | §6.2 [PAPER]; TLA+ `PCU_Bug_TargetedRevoke` |
| S16 | Funding link | CP1 | TLA+ `PCU_Bug_FeeLink` (symbolic: the payer is observed); no fee mechanism is modelled |
| S17 | Harvest now, deanonymise later | CP7, CP1 | Stated; the prototype has no classical layer |
| S18 | A replay of the target's own item fills the batch threshold | CP1, CP2 | Found by TLA+ `PCU_Bug_NMinusOne` (shortest trace `Submit`, `Replay`, `Fire`): a threshold must count distinct accepted items. The Rust mix processes whatever batch it is given and has no threshold, so this is not tested there |
| S19 | A mix splits one epoch's registrations across several batches, so the challenge pair sit in different batches | CP1 | TLA+ `PE_Bug_SplitBatch`, `PE_Bug_SplitBatch_NoneCorrupt` (found 2026-12-15). The rule is one batch per mix per epoch |
| S20 | A mix empties its replay cache at the epoch boundary without changing its key, so an earlier epoch's item is replayed and its old pseudonym re-emerges | CP1, CP5 | TLA+ `PE_Bug_ResetWithoutRotate`, which also violates with every mix honest. The prototype empties the cache only in `Mix::rotate`, and binds the epoch into each layer's associated data ([TEST] `old_epoch_item_does_not_open_after_rotation`) |
| S21 | A corrupt mix replaces a **dummy** letter's final item with its own pseudonym key. The count `entries + dummies = accepted` still holds, and the issuer signs the Sybil | CP3 | Rust `replaced_dummy_passes_the_count_but_its_sender_proves_it` (attack succeeds against the issuer; the receipt proves it). TLA+ `PR_Bug_NoCoverCheck`. Defence: PA-COVER-CHECK; Rust `window::last_mix_swaps_dummy_and_window_discards` (2026-12-15: the check window discards; the unchecked install admits) |
| S22 | A corrupt mix replaces a **real** registration letter's key with its own. This is not specific to cover and was not modelled before 2026-12-15 | CP3 | TLA+ `PR_Bug_NoRealCheck`. Defence: PA-REG-CHECK; Rust `window::last_mix_swaps_real_letter_and_window_discards`, and for a middle mix `window::middle_mix_swap_is_located_and_proven` (2026-12-15) |
| S23 | The verifier installs a roster before the check window closes, or the window closes before every sender has checked | CP3 | TLA+ `PR_Bug_InstallEarly` (the Sybil acts before the receipt), `PR_Bug_ShortWindow`; Rust `window::window_waits_for_every_sender`, and the unchecked `RosterVerifier::install` in the swap tests (2026-12-15) |
| S24 | Fail-open deadline: the last mix, which sees final items in plaintext, swaps the dummy of a cover sender who is absent for the window. The roster installs with the Sybil | CP3 | Rust `window::fail_open_admits_a_sybil_through_an_absent_dummy`; TLA+ `PR_Open_RosterSound` (2026-12-16). Defence: fail closed (PA-DEADLINE). Its denial-of-service cost is `PR_Can_Expire` |
| S25 | Under fail closed with exclusion of non-checkers, an adversary keeps a target offline during check windows, forcing its exclusion. Under dummy cover, each exclusion is an observed absence, so a recurring behaviour of the target's pseudonyms identifies it | CP1 | Python `intersection.py xh9`: about 10 forced epochs at `N = 40` with a perfect signal (2026-12-16, `non-checker-exclusion-study.md`). The same observation is available by denying the target's application, so P1 adds no stronger observation; P2 multiplies each denial by `k + 1` |
| S26 | Under exclusion of non-checkers (PA-EXCLUDE), each exclusion reveals the excluded principal's real-or-cover status (E2). Over many epochs these samples reveal each principal's registration rate, its activity level, which dummy cover otherwise hides | CP1 | Python `unequal.py uh4`: at a 10% exclusion rate, 89% of principals' rate groups known by 50 epochs and all by 200 (2026-12-16, `unequal-cover-rates-study.md`). Mitigation: keep exclusions rare; none found that removes it |
| S27 | Under exclusion of non-checkers, a provider outage (accidental or forced) that outlasts the deadline excludes the provider's whole group. Repeated group exclusions reveal which provider group a recurring behaviour belongs to, and each one shrinks the installed roster's anonymity set for everyone | CP1 | Python `outages.py oh4`, `oh5` (2026-12-16, `correlated-outages-study.md`): at 90% provider-caused offline time, the target's group found in a median of 32.5 epochs, the target itself in 474; 2.7% of epochs exclude 10% or more at `D = 4` |
| S28 | *Added 2026-12-16 (`exclusion-alternatives-study.md`).* Under H-b (fail open up to `b` unchecked, P1 above it), an adversary forces the exclusion of a target by denying it and `b` fresh decoys in every check window; or `b + 1` corrupt principals never check, so every epoch falls back. Within the bound, each unchecked letter is a Sybil slot that a blind swap fills unnoticed with probability about the absent share | CP1, CP3 | Python `alternatives.py` (2026-12-16): denial of `b + 1` identifies in 20–70 epochs, as single-target denial does under P1; `b + 1` corrupt non-checkers restore the first-run leak (2,545–6,440 epochs); about `N·a(D)` unchecked letters per installed roster. Rust `exclusion::hybrid_keeps_an_absentee_within_the_bound` |
| S29 | *Added 2026-12-16 (`sybil-swap-denial-study.md`).* A corrupt last mix that is caught by a receipt keeps its place, because no policy acts on a CP6 proof. Under fail open or H-b it can repeat blind swaps, combined with denial of service, until one lands on an absent sender. Each failure discards the roster and forces a re-run | CP3, liveness | Python `swap.py` (2026-12-16): per attempt, about `(m + N·a)/N` under fail open (0.50 at half the senders denied) and at most 1.4–1.7% under H-20, at 59–68 discarded rosters per Sybil. Mitigation: remove a mix proven by a receipt; with that, under 0.02 expected Sybils per mix at `b = 20` |
| S30 | *Added 2026-12-16 (`mix-removal-study.md`).* Under removal of proven mixes (PA-REMOVE): a corrupt sender, alone or with a corrupt upstream mix, presents drop evidence against an honest mix to remove it; or a corrupt mix rotates its key to escape earlier evidence; or a corrupt mix withholds its signed lists, so no receipt exists | CP3, CP6, liveness | Rust `removal::sender_cannot_frame_an_honest_mix`, `upstream_collusion_cannot_frame_and_blames_itself` (framing refused; a garbage-forwarding colluder proves its own drop), `rotation_does_not_escape_removal` (the registry keeps announcements). Withholding lists is **not** addressed: argued from the code, no defence in this study |
| S31 | *Added 2026-12-16 (`withheld-lists-study.md`).* A corrupt mix refuses a valid input (it never enters the accepted list), stalling registration with no drop receipt; or stays silent past its publication deadline. If a deadline blame removes the mix (T-remove), an adversary that can deny service to honest mixes removes them one at a time until its own mixes fill the cascade | CP1, CP3, liveness | Rust `withheld::false_refusal_is_proven_and_removed`, `honest_refusals_cannot_be_turned_into_accusations` (refusal proven, legitimate refusals not), `deadline_blames_the_first_silent_hop`. Python `capture.py`: under T-remove, capture after a mean of 24.5 forced removals (`M = 100`, `c = 10`); under T-stall, none by denial but silence stalls indefinitely. No rule for silence found that avoids both |
| S32 | *Added 2026-12-17 (`silent-mix-policy-study.md`).* A policy acts on deadline blames for silence. Under any rule that removes the blamed mix permanently (T-remove, a cap per epoch, removal after repeated blames), sequential denial of honest mixes, or honest outages alone, accumulates removals until corrupt mixes fill the cascade. Under suspension with a priority order, an adversary that keeps every honest mix ahead of the third corrupt mix offline at once holds a fully corrupt cascade for as long as it does so | CP1, liveness | Python `silence.py`: removal rules captured in every trial (Cap(1) mean 24.4 epochs; T-remove under outages alone at `q = 0.02`, mean 783 epochs). Suspend: leak share equals `P(H3 ≤ D)` (1.3% at `D = 3`, 57% at `D = 25`) and no stall against a staller; redrawing the order each epoch raises the chance of any leak in 52 epochs from 1% to 48% at `D = 3`. Not addressed: influence over the order, correlated outages, combined adversaries |
| S33 | *Added 2026-12-17 (`suspension-correlated-outages-study.md`).* Under suspension (PA-SUSPEND), honest mixes share hosting providers. An adversary takes down whole providers, so that one action suspends every honest mix the provider hosts; or providers fail on their own, together | CP1, liveness | Python `providers.py`: passive provider outages raise the leak from 0.071% to at most 0.109% of epochs (`π = 0.1`, `ρ = 0.9`). A capturer with 3 providers leaks in 1.9% (equal hosting) or 3.2% (concentrated) of deployments, with 5 providers in 6.5% or 15.1%, against 1.26% and 3.1% for 3 and 5 mixes. Diverse selection (PA-DIVERSE): none with one adversary provider identity, a third to under half of plain selection with three. Not addressed: how provider identity is bound to a mix |

## 8. Status of the candidate properties

Filled in after Phases 4–5 (2026-12-15). The authoritative table is in
[chaum-pqaa-research-brief.md](chaum-pqaa-research-brief.md) §4.

## 9. Assumptions introduced by this track

All are [ASSUMED].

| ID | Assumption |
|---|---|
| PA-HONEST-MIX | At least one mix in the cascade is honest in every batch |
| PA-BATCH | Every batch of the honest mix, and every roster batch, contains at least two honest items or principals. *Amended 2026-12-15:* each mix processes an epoch's registrations as **one** batch, and the anonymity set for CP1 is the honest items of that batch (S19) |
| PA-SIZE | Every item at a given hop has the same size |
| PA-ISSUER | The issuer mails exactly the letters of accepted applications, with no additions, no marking and no selective treatment |
| PA-ELIG | The issuer's eligibility policy admits at most one pseudonym per principal per epoch, if one-per-principal is required. This is policy, not cryptography (`chaum-1979-analysis.md` U9) |
| PA-FEE | The pseudonym's fee path is unlinkable to its principal |
| PA-PQ | ML-KEM-768 is IND-CCA2, ChaCha20-Poly1305 is a secure AEAD, and HKDF-SHA-256 is a secure KDF, against a quantum adversary |
| PA-NOLEAK-NET | The principal's own network behaviour (timing, endpoints, RPC queries) does not link it to its pseudonym |
| PA-REG-CHECK | *Added 2026-12-15 (S22).* Every principal that registers a real pseudonym checks, within the roster's check window, that its key is in the last mix's signed output list, and publishes a receipt (`proves_drop`) if it is not |
| PA-COVER-CHECK | *Added 2026-12-15 (S21).* Every principal that sends a dummy letter checks, within the check window, that its own final item is in the last mix's signed output list, and publishes a receipt if it is not. A dummy's sender has nothing on the roster to look for, so this check is the only way a replaced dummy is detected. Publishing a receipt reveals that the sender was a cover sender in that epoch. The roster is discarded anyway, so the leak is confined to that discarded epoch |
| PA-WINDOW | *Added 2026-12-15 (S23).* The verifier installs a roster only after a check window that stays open until every sender has checked, and only if no valid receipt was published. A sender that is offline for the whole window counts as not checking |
| PA-DEADLINE | *Added 2026-12-16 (`window-deadline-study.md`).* If the window has a deadline, an applicant still unchecked at the deadline **expires** the roster (fail closed). Under fail open, an installed roster may hold one Sybil per unchecked letter, and the last mix can aim at dummies (S24). Every applicant can therefore block a fail-closed epoch, and handling non-checkers is policy that has not been studied |
| PA-EXCLUDE | *Added 2026-12-16 (`non-checker-exclusion-study.md`).* An expired window's non-checkers are excluded from that epoch's remaining runs only (P1), and every run uses fresh pseudonym keys and dummy nonces. An excluded principal has no cover in that epoch, and the re-run's counts reveal whether it was a real or a cover sender (E2). A discarded window excludes nobody |
| PA-REMOVE | *Added 2026-12-16 (`mix-removal-study.md`), research proposal only.* A registry removes an active mix when presented with that mix's signed lists for one batch and drop evidence that `proves_drop` accepts under the mix's key for the lists' epoch, taken from verified key announcements. The next standby mix takes the position; with none left, the cascade halts. Deterrence requires that a removed mix cannot return under a new identity, which mix admission must provide |
| PA-BOARD | *Added 2026-12-16 (`withheld-lists-study.md`), research proposal only.* Mixes post their signed lists and output items on a public board that records them, refuses items that do not hash to the signed list, and does not censor or delay an honest mix's posting past its deadline. The refusal proof needs the board's record of accepted lists; deadline blame needs its timeliness |
| PA-SUSPEND | *Added 2026-12-17 (`silent-mix-policy-study.md`), research proposal only.* Every mix has a fixed place in a public random priority order that no party can influence. The cascade is the first 3 mixes in that order that are not suspended. A mix blamed by the board deadline (PA-BOARD) is suspended for the rest of the epoch and returns at the next epoch; it is never removed for silence. Removal on proof (PA-REMOVE) is unchanged. Safety needs the adversary to be unable to keep `H3` honest mixes offline at once |
| PA-DIVERSE | *Added 2026-12-17 (`suspension-correlated-outages-study.md`), research proposal only.* Under PA-SUSPEND, the cascade takes at most one mix per hosting provider: the walk of the priority order skips a mix whose provider already has a mix in the cascade. Each mix's provider is recorded in a way that can be checked, and provider identities are costly to obtain. Its benefit is bounded by how many provider identities the adversary holds |
