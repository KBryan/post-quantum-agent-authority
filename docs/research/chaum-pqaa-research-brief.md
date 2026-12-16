# Research brief: Chaumian privacy for post-quantum agent authority

Phase 7 of the track indexed in [README.md](README.md).

| Item | Value |
|---|---|
| Date | 2026-12-15 |
| Branch | `research/chaum-privacy`, from `R0 = ac3a0f4` |
| Evidence head | `5f7e3c0` (Rust and TLA+). Raw output in `results/2026-12-15-5f7e3c0/chaum-privacy/` |
| Standards | ethereum/ERCs `d4ede02` (vendored, not re-fetched). EIP-8141 is not relied on |
| Primary source | D. L. Chaum, *Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms*, UCB/ERL M79/9, 22 February 1979. Supplied PDF, sha256 `211d2ce6…9979` (8 pages) |

Labels follow the repository's ledger:

| Label | Meaning |
|---|---|
| [SPEC] | Specification text |
| [PAPER] | Our own written argument |
| [MC] | Bounded TLC run |
| [TEST] | Executed test |
| [INSP] | Inspection of code or text |
| [ASSUMED] | Assumption |

There is **no [PROOF] anywhere in this track.**

## 1. Research question

> Can post-quantum autonomous agent authority be made privacy-preserving while retaining explicit
> authorisation, bounded execution, revocation, replay resistance and independently verifiable
> trust?

**Short answer: partly, and only with stated leakage.**

**What holds.** Pseudonymous authority can keep every safety property, given an honest mix,
two-plus honest items per batch and an unlinkable fee path:

- explicit authorisation;
- replay resistance;
- independently verifiable trust;
- revocation with a one-epoch delay.

These hold as bounded models and tests over existing ERC-8107 fields, with no standards change.

**What it provides.** Pseudonymity within an issuer's batch, not anonymity.

**What does not hold.** Three things stay public, and are not removed by any Chaumian construction:

- participation;
- timing;
- the trust graph down to the issuer.

Immediate revocation without linkage needs a construction outside Chaum's memo, and this track has
not established one (§6).

## 2. What the 1979 paper does and does not establish

From `chaum-1979-analysis.md`, read from the supplied original:

**What the memo gives:**

- sealing, the mix transform and cascades (eqs. 1–4);
- lexicographic batches of uniform size;
- signed receipts;
- untraceable return addresses (eqs. 5–8);
- three replay countermeasures for return addresses;
- digital pseudonyms by roster;
- registered letters, elections and organisational pseudonyms.

**Its security argument** is that a mix's input–output correspondence is hidden if at least one mix
in the cascade is honest. It is informal, possibilistic and stated for a well-behaved batch.

**What it does not establish:**

- a padding rule;
- a forward-item replay rule;
- resistance to n − 1 flooding or intersection;
- any proof.

It also assumes a textbook-RSA-style commuting permutation, which is malleable (Pfitzmann &
Pfitzmann 1989, [NOT REVIEWED in full]).

**Two reading findings:**

- equation (6) as printed has a message part inconsistent with (5), (7) and (8). We read it as
  `Rₐ(M)`;
- equations (3)–(4) index mixes in reverse processing order, while (6)–(8) index forward.

**Unsafe or obsolete assumptions U1–U10** are listed in §8 of the analysis. Among them:

- malleable encryption;
- no padding;
- one honest mix against an active flooder;
- quantum "harvest now, deanonymise later";
- Sybil resistance by policy only.

## 3. What the current PQAA and ERC stack already guarantees, and what it reveals

**Guarantees.** P1–P9 and AP1–AP8 are unchanged ([INSP] `docs/assurance-ledger.md`). The ledger
holds no [PROOF].

**Privacy.** It is absent or out of scope in every component (`README.md` Phase 0 table;
`docs/threat-model.md` §7, "Privacy of coordination data", is out of scope). The following are all
public ([INSP], `privacy-architecture-assessment.md` §1):

- ERC-8001 participants, proposers, acceptances and per-agent nonces;
- every ERC-8107 trust edge and gate;
- every verified path;
- every PQAA `Authorised` and `GrantCreated` event.

## 4. Candidate properties: status

Status values:

| Status | Meaning |
|---|---|
| **Supported** | Evidence exists at the stated scope |
| **Partly** | Only in a weaker form, or only some of it is checked |
| **Unsupported** | No evidence |
| **Violated as expected** | The broken controls fail |

| CP | Statement (short) | Status | Evidence | Scope and limits |
|---|---|---|---|---|
| CP1 | Pseudonym unlinkable to principal beyond `L₁` | **Partly** | [MC] `PCU_Safe_*` (registration through 2–3 mixes, one honest, two principals). [TEST] `two_honest_items_leave_two_candidates`. Controls: `PCU_Bug_AllCorrupt`, `PCU_Bug_NMinusOne`, `PCU_Bug_TargetedRevoke`, `PCU_Bug_FeeLink` violate. [TEST] `all_mixes_corrupt_link_everything`, `n_minus_one_flooding_isolates_target`, `lms_tree_links_uses` | Symbolic, possibilistic and bounded. Two principals, one epoch. No computational or probabilistic claim. Depends on PA-FEE, which is unsolved, and on PA-BATCH, which a mix cannot check |
| CP2 | Transport metadata hides sender | **Partly** | [MC] `PCU_Safe_*`. Controls `PCU_Bug_FIFO` and `PCU_Bug_NoReplayCache` violate. [TEST] `items_have_fixed_size`, `output_order_is_independent_of_arrival`, `replayed_item_is_refused`, `tampered_layer_is_rejected` | Transport only: on-chain content is public by §6.1. Specific tagging cases are tested; no general non-malleability argument for the nested layering |
| CP3 | Authority only from an explicit roster; no privacy component can create or alter it | **Supported (bounded)** | [MC] `PA_Safe`: `Sound`, `MixCannotAlter` and `EligibleOnly` hold over 5,390,171 states, depth 17, with the adversary delivering any message. Controls `PA_Bug_NoRosterCheck`, `PA_Bug_MixAlters` and `PA_Bug_SelfRotate` violate. [TEST] `unregistered_pseudonym_is_refused`, `mix_cannot_alter_signed_action`, `roster_signed_by_another_issuer_is_refused`; mutants M8, M11 and M12 killed | Idealised signatures (AP2 assumed). 3 principals, 3 keys, 2 epochs. The research verifier is not the PQAA account |
| CP4 | No acceptance for a revoked principal after its revocation epoch | **Supported (bounded), with one-epoch latency** | [MC] `PA_Safe` holds `RevokedExcluded`. `PA_Can_RevokedWithinEpoch` shows the latency is real. Controls `PA_Bug_RevokeByPrincipal` and `PA_Bug_SelfRotate` violate. [TEST] `revocation_takes_effect_at_next_epoch`, `old_roster_cannot_be_reinstalled`; mutants M5 and M7 killed | **Weaker than P5.** Immediate unlinkable revocation is **unsupported** (§6.2 of the threat model) |
| CP5 | Each item, return address and (key, nonce) accepted at most once in scope | **Supported (bounded)** | [MC] `PA_Safe` holds `NoReplay`; control `PA_Bug_NoConsumed` violates. [TEST] `replayed_item_is_refused`, `return_address_is_single_use`, `action_replay_is_refused`, `leaf_reuse_for_another_nonce_is_refused`, `old_epoch_item_does_not_open_after_rotation`; mutants M1, M4, M9 and M10 killed | Replay caches are per mix key epoch, held in memory in the prototype |
| CP6 | A dropped item is provable; actions are attributable to pseudonyms | **Partly** | [TEST] `dropped_item_is_provable_with_receipt`, `forged_drop_evidence_is_refused`; mutant M3 killed | Pseudonym-level only. Identifying the principal behind a misbehaving pseudonym is **unsupported by design** (option 1) |
| CP7 | Post-quantum security of every component | **Unsupported** | The primitive table in threat model §4 | ML-KEM, LMS and the symmetric primitives are standard. The KEM–DEM composition in the cascade, the layering against tagging, and ENS or relayer key control are **not assessed**. No PQ-security claim is made |

The safety properties CP3–CP5 have the strongest evidence. The privacy properties CP1 and CP2 are
supported only in a symbolic, two-principal, possibilistic sense.

## 5. Attacks and counterexamples found

Every scenario S1–S18 is mapped in threat model §7. The informative ones:

| Finding | Evidence | Consequence |
|---|---|---|
| Transport mixing does not hide on-chain authority (H1) | [INSP] §1 of the assessment; [PAPER] | Architecture A alone protects nothing that lands on chain |
| An LMS tree used as a pseudonym links every use through `I`, and `q` counts the uses (H3) | [TEST] `lms_tree_links_uses`, `lms_leaf_index_leaks_use_count` | One tree per pseudonym per epoch, each with its own AP1/AP2 state |
| One leaf could authorise any nonce if the verifier did not bind `q` to the nonce | Found by mutation planning; [TEST] `leaf_reuse_for_another_nonce_is_refused` | The verifier must check `q == nonce` (the PQAA account already binds `nonce` to `q`: [SPEC] `docs/protocol-spec.md` lines 196–199) |
| **A replay of the target's own item fills a mix's batch threshold** (S18) | [MC] `PCU_Bug_NMinusOne`, trace `Submit(s1)`, `Replay(s1)`, `Fire(1)` | Thresholds must count *distinct accepted* items. A count of received items lets one honest item through alone |
| Targeted revocation links principal and pseudonym | [MC] `PCU_Bug_TargetedRevoke`; [PAPER] §6.2 | Revocation must be by epoch, unless a non-revocation proof exists |
| The fee payer links | [MC] `PCU_Bug_FeeLink` | PA-FEE is the main open blocker |
| Unlinkability needs two-plus honest items and one honest mix (H4) | [MC] `PCU_Bug_AllCorrupt`, `PCU_Bug_NMinusOne`, `PCU_Bug_FIFO`; [TEST] matching cases | These are preconditions, not guarantees |

## 6. Rust and TLA+ results

### Rust (`rust/chaum-privacy-research/`, `results/…/rust-test.txt`)

Results: `cargo fmt --check` clean; `cargo clippy --all-targets -- -D warnings` clean; **33 tests
pass** (14 cascade, 4 reply, 15 roster).

Dependencies, all maintained RustCrypto crates, with no primitive implemented by us:

- `ml-kem =0.3.8` (`hazmat`);
- `chacha20poly1305 =0.11.0`;
- `hkdf =0.13.0`;
- `sha2`;
- `getrandom`.

LMS comes from this repository's `pqaa-signer`, used read-only. The crate is standalone; the
production crate's metadata does not include it.

Mutation check: 12 hand-written mutants of the checks the tests claim to cover. All 12 compile, and
all 12 are killed ([TEST] `results/…/rust-mutants.txt`). Mutant M10 initially survived, which led to
a new test.

### TLA+ (`tla/privacy/`, `results/…/tlc/`)

Run with TLC 2026.12.06 (rev 5073dc5) on OpenJDK 17.0.21.1, with 2 workers. Every run finished well
inside its budget (10 minutes for expected violations, 30 for positive runs).

| Model | Holds | Violates as expected |
|---|---|---|
| `PrivateAuthority` | `PA_Safe` (5,390,171 distinct states, depth 17) | 5 bug controls; 2 reachability canaries |
| `PrivacyCascade` (self-composition) | `PCU_Safe_NoneCorrupt`, `_FirstCorrupt`, `_LastCorrupt` (1,122,286 states each, depth 11); `PCU_Safe3_MiddleHonest` (2,773,596 states, depth 12) | 6 bug controls; 1 reachability canary |

The full table, and why each control's trace is a real distinguisher rather than an artefact of the
fixed coupling, are in `tla/privacy/README.md`.

**This is not an anonymity proof.** It is a bounded, symbolic, possibilistic check of observation
equality between two coupled executions.

## 7. Quantum dependencies

The authority path is as quantum-safe as PQAA's own (LMS, A-HASH), **provided** that:

- every ENS name in the trust path, the issuer's included, is controlled by a PQ account
  (`docs/quantum-dependencies.md` §1);
- ENS governance is accepted as a systemic ECDSA dependency.

The privacy path adds two dependencies:

- **Every mix layer must be PQ at the time of sending.** Recorded traffic is opened by a later
  quantum adversary; this is S17.
- **Relayer, sponsor and transport keys.** They are classical today. For authority they matter only
  to liveness, but they matter to privacy if they protect metadata.

## 8. Open questions

1. **PA-FEE.** How does a pseudonym pay gas without linking to its principal? Candidates: sponsors
   or paymasters (what does the sponsor learn?), or funding through a mix of value. This needs
   construction beyond Chaum's memo.
2. **Immediate, unlinkable revocation.** It needs non-revocation proofs, an accumulator, or
   issuer-wide emergency rotation. What does each cost and leak?
3. **Gas for architecture B.** Pseudonym deployment, ENS registration, `setTrustBatch` per epoch,
   and path validation through an issuer. Not measured.
4. **Computational security** of the nested ML-KEM/AEAD layering in a cascade against tagging. Is
   there a published proof for a Sphinx- or Outfox-like PQ format that applies? Those papers were
   not reviewed in full.
5. **Larger bounds.** More principals, more epochs, and long-term intersection across epochs. The
   last needs probabilistic tools, not TLC.
6. **Operational cost** of one stateful LMS key store per pseudonym per epoch, against a stateless
   signature, under PQAA's AP1 witness model.

## 9. Architecture comparison and recommendation

Detail is in `privacy-architecture-assessment.md` §2.

| | A: private transport | B: roster pseudonyms over ERC-8107 | C: ZK authority proofs |
|---|---|---|---|
| Feasible now | Yes, off chain | Yes, with no standard change (not deployed) | Not established |
| Privacy | Network endpoint only | Pseudonymity within a batch | Potentially per use, but the acting address is still public |
| Soundness trust | None in mixes | Issuer plus explicit public path | Proof-system soundness (new trusted computing base) |
| Revocation | Unchanged | One-epoch latency | Bounded by state freshness |
| Gas | None added | Not measured | Not measured |
| Main blocker | H1 | PA-FEE; one key store per pseudonym | No measured PQ verifier; not expressible through `validateParticipantAddress` |

### Go / no-go

| Question | Decision |
|---|---|
| Production implementation, contract or signer change, or ERC/EIP proposal | **No-go.** Nothing here justifies one |
| Changing ERC-8001 or ERC-8107 | **No-go.** Not needed: architecture B uses existing fields (`expiry`, `enforceExpiry`, `requiredAnchors`, `setTrustBatch`) |
| Next research phase | **Conditional go**, if the owner wants to continue. A bounded study of architecture B: (a) measure its gas on a local chain; (b) analyse PA-FEE precisely; (c) extend `PrivacyCascade.tla` to a third principal and a second epoch. Stop if PA-FEE has no answer that does not reintroduce a trusted linker |
| Architecture C | **No-go for now**, until a post-quantum proof system with a measured EVM verifier exists |

## 10. Reproducing the results

From the repository root, at `5f7e3c0` or later on this branch:

```sh
# Rust (Phase 4)
cd rust/chaum-privacy-research
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# TLA+ (Phase 5)
cd ../../tla/privacy
./gen.sh
export JAVA=/opt/homebrew/opt/openjdk@17/bin/java     # any Java 17
for c in PA_Safe PA_Can_Accept PA_Can_RevokedWithinEpoch PA_Bug_NoRosterCheck PA_Bug_MixAlters \
         PA_Bug_RevokeByPrincipal PA_Bug_SelfRotate PA_Bug_NoConsumed; do
  ./run.sh PrivateAuthority $c
done
for c in PCU_Safe_NoneCorrupt PCU_Safe_FirstCorrupt PCU_Safe_LastCorrupt PCU_Safe3_MiddleHonest \
         PCU_Can_Deliver PCU_Bug_AllCorrupt PCU_Bug_FIFO PCU_Bug_NMinusOne PCU_Bug_NoReplayCache \
         PCU_Bug_TargetedRevoke PCU_Bug_FeeLink; do
  ./run.sh PrivacyCascade $c
done
```

The mutant procedure is in `results/2026-12-15-5f7e3c0/chaum-privacy/COMMANDS.md`.

## 11. What was not changed

The following are byte-identical to `R0`:

- ERC-8001 and ERC-8107, vendored and errata;
- `contracts/`;
- the production `rust/` crate;
- `tla/*.tla`, `tla/*.cfg` and `tla/results/`;
- `bench/` and `frame/`;
- the assurance ledger, protocol spec, threat model and authority properties.

Nothing was pushed, deployed or posted.
