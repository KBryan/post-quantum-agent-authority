# Research track: Chaumian privacy for PQAA

This directory holds a separate research investigation. The question is whether David Chaum's 1979
mix-network and digital-pseudonym constructions can inform a privacy-preserving extension of
Post-Quantum Agent Authority (PQAA).

**Status: research only.** Nothing here changes, weakens or reinterprets:

- ERC-8001 or ERC-8107;
- the PQAA account, signer or key store;
- the properties `P1`–`P9` (`docs/protocol-spec.md` §8) and `AP1`–`AP8` (`docs/authority-properties.md`);
- the assurance ledger (`docs/assurance-ledger.md`).

New evidence produced here stays in this directory. It is not added to the ledger, because none of
it supports an existing ledger claim (§4).

## Documents

| File | Phase | Content |
|---|---|---|
| [chaum-1979-analysis.md](chaum-1979-analysis.md) | 1 | Reading of the primary source, equations (1)–(8), and which of its assumptions are obsolete |
| [private-agent-authority.md](private-agent-authority.md) | 2 | Mapping Chaum's constructions onto PQAA, ERC-8001 and ERC-8107 |
| [privacy-threat-model.md](privacy-threat-model.md) | 3 | Adversaries, leakage functions, games and failure conditions for the candidate properties CP1–CP7 |
| `rust/chaum-privacy-research/` | 4 | Standalone experimental crate: mix cascade, return addresses, rosters, attack tests |
| `tla/privacy/` | 5 | TLA+ models: authority safety and a bounded self-composition of observations |
| [privacy-architecture-assessment.md](privacy-architecture-assessment.md) | 6 | Architectures A, B and C against the current contracts |
| [chaum-pqaa-research-brief.md](chaum-pqaa-research-brief.md) | 7 | Final brief and go/no-go recommendation |
| [arch-b-gas-study.md](arch-b-gas-study.md) | Follow-up (a) | Gas cost of architecture B, measured with an ENS stand-in (`contracts/test/ArchBGasStudy.t.sol`) |
| [fee-path-study.md](fee-path-study.md) | Follow-up (b) | How a pseudonym's gas can be paid without linking it to its principal (PA-FEE); model `tla/privacy/PrivacyFee.tla` |
| [privacy-epochs-study.md](privacy-epochs-study.md) | Follow-up (c) | Three principals and two epochs: single-batch rule, cross-epoch replay; model `tla/privacy/PrivacyEpochs.tla` |
| [intersection-study.md](intersection-study.md) | Follow-up to (c) | Many-epoch intersection and behavioural linkage, by exact Bayesian Monte Carlo (`scripts/research/intersection.py`) |
| [cover-cost-study.md](cover-cost-study.md) | Follow-up to the intersection study | Dummy-letter cover: no extra on-chain cost; every cover sender must check inclusion (PA-COVER-CHECK) |
| [cover-check-study.md](cover-check-study.md) | Follow-up to the cover study | PA-COVER-CHECK, PA-REG-CHECK and PA-WINDOW; TLA+ `PrivacyRoster.tla`. A corrupt mix can plant a Sybil through any registration letter unless every sender checks before the roster is installed |
| [check-window-study.md](check-window-study.md) | Follow-up to the cover-check study | The check window in the Rust prototype (`src/window.rs`): per-hop sender checks, receipts, evidence chain, `install_checked` |
| [window-deadline-study.md](window-deadline-study.md) | Follow-up to the check-window study | Deadline policies: fail closed keeps CP3 but lets any applicant block an epoch; fail open lets the last mix plant Sybils through absent cover senders (PA-DEADLINE, S24) |
| [non-checker-exclusion-study.md](non-checker-exclusion-study.md) | Follow-up to the deadline study | Excluding non-checkers from an expired epoch's re-run (P1) bounds the runs per epoch, but brings back the participation signal cover removed: forced exclusion identifies a target in about 10 epochs (PA-EXCLUDE, S25) |
| [unequal-cover-rates-study.md](unequal-cover-rates-study.md) | Follow-up to the exclusion study | With unequal cover rates, a principal's own registration rate sets its exposure; exclusion's status leak reveals every principal's rate within about 200 epochs (S26) |
| [deadline-length-study.md](deadline-length-study.md) | Follow-up to the unequal cover rates study | Deadline length against assumed availability models: light-tailed outages allow rare exclusions at a few mean offline periods; heavy-tailed ones do not, and a long deadline makes corrupt holdouts costly |
| [correlated-outages-study.md](correlated-outages-study.md) | Follow-up to the deadline length study | Provider-correlated outages make the P1 cascade less likely, but exclude whole groups at once, and shift the exclusion leak from the individual to its provider group (S27) |
| [heavy-correlated-outages-study.md](heavy-correlated-outages-study.md) | Follow-up to the correlated outages study | Heavy tails in shared provider outages, with light-tailed individual ones, keep both liveness and individual privacy at short deadlines; what leaks is the provider group |
| [rerun-identification-study.md](rerun-identification-study.md) | Follow-up to the heavy correlated outages study | Counting re-run exclusions speeds identification in proportion to the extra exclusions (up to 2 times here); the provider-heavy case is still never identified |
| [n1000-identification-study.md](n1000-identification-study.md) | Follow-up to the re-run identification study | At `N = 1,000`, re-runs speed identification 2.4 to 5.5 times, in proportion to the extra exclusions; persistent heavy-tailed outages slow it, because most exclusions repeat |
| [fresh-exclusions-study.md](fresh-exclusions-study.md) | Follow-up to the N = 1,000 study | At fixed excluded share, persistence slows identification 7.6 times at 99% repeats, between the two accounts tested; post hoc, the wait for the target's own first exclusion is the bottleneck |
| [target-episode-rate-study.md](target-episode-rate-study.md) | Follow-up to the fresh exclusions study | Identification takes as long as the faster of rival elimination and the target's own absences; a target that is never excluded is still identified through its rivals' exclusions |
| [exclusion-alternatives-study.md](exclusion-alternatives-study.md) | Follow-up to the exclusion line | Fail open up to `b` unchecked, exclude above it: at `b` 3 to 6 times the mean absences, no identification in 20,000 epochs, passively or under single-target denial; costs about `N·a(D)` unchecked Sybil slots per roster; denial of `b + 1` or `b + 1` corrupt non-checkers restores the leak |
| [sybil-swap-denial-study.md](sybil-swap-denial-study.md) | Follow-up to the exclusion alternatives study | A corrupt last mix with denial of service: under H-b the bound caps a swap's success at 1.4–1.7% per attempt (`b = 20`), against 50% under fail open with half the senders denied; the deterrent needs a rule that removes a mix proven by a receipt (S29) |
| [mix-removal-study.md](mix-removal-study.md) | Follow-up to the Sybil swap study | A registry that removes a mix proven by a receipt: framing attempts refused, key rotation does not escape, and damage falls from a Sybil in about half of all epochs to about 0.015 per corrupt mix identity; a mix that withholds its lists is not covered (S30, PA-REMOVE) |
| [withheld-lists-study.md](withheld-lists-study.md) | Follow-up to the mix removal study | A mix that refuses a valid input is now provable and removable; a silent mix is blamed by a board deadline, but removing on a deadline lets mix denial capture the cascade (mean 24.5 forced removals at 10 of 100 corrupt); no rule for silence avoids both stall and capture (S31, PA-BOARD) |
| [silent-mix-policy-study.md](silent-mix-policy-study.md) | Follow-up to the withheld lists study | Rules for a mix blamed for silence: every rule that removes it (T-remove, a cap, repeated blames) is eventually captured, T-remove even by honest outages alone; vetted replacements halt instead; suspending the mix for the epoch under a fixed priority order keeps liveness and needs the adversary to deny `H3` mixes at once (leak 1.3% at 3, 57% at 25) (S32, PA-SUSPEND) |
| [suspension-correlated-outages-study.md](suspension-correlated-outages-study.md) | Follow-up to the silent mix policy study | Suspension when mixes share hosting providers: passive provider outages barely raise the leak (at most 0.109% of epochs against 0.071%); a capturer that takes down 3 providers leaks in 1.9–3.2% of deployments and 5 providers in 6.5–15.1%, worse with concentrated hosting; choosing the cascade from distinct providers removes the leak against one adversary provider identity and cuts it to a third to under half against three (S33, PA-DIVERSE) |

## Relation to the research mandate

`docs/PQAA-Research-Mandate-v2.5-Final.md` §2.6 freezes the mandate's scope. This track was started
by a separate owner instruction (2026-12-15). It is **not** part of the mandate's A → C → D scope or
of the deferred Workstreams B and E–G. It follows the mandate's evidence discipline (§2.2, §13):

- labels;
- no claims from memory about specifications;
- budgets;
- results under `results/`.

## Phase 0: baseline record

### Revisions

| Item | Value | Source |
|---|---|---|
| Research-track base commit, `R0` | `ac3a0f47a62114504cce7e5de120961cdce6ca54` (`main` = `origin/main`, committed 2026-12-14 07:57 −0500) | `git rev-parse HEAD` after `git fetch origin`, 2026-12-15 |
| Mandate baseline `B` | `314953d` | `docs/assurance-ledger.md`, `docs/threat-model.md` |
| Latest head named by the AP evidence | H = `336241e` (Phase 6), plus Phase 8 changes on `main` at `b16c05d` | `docs/assurance-ledger.md` §6 |
| ERC-8001, ERC-8107 | Vendored unmodified from ethereum/ERCs `d4ede02a59da8fcfda7017d8705c54a869729896` | `contracts/external/SOURCE.md` |
| EIP-8141 | Repository pin `dc5d5fa6`; master recorded as `2a8d5a46` on 2026-12-13 | `docs/research-baseline.md` §7. **Not re-fetched for this track** |
| Primary source | D. L. Chaum, *Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms*, UCB/ERL M79/9, 22 February 1979, 8 PDF pages | Provenance in [chaum-1979-analysis.md](chaum-1979-analysis.md) §1 |

The workspace was clean apart from one untracked file belonging to other work,
`specs/algorand-native-pq-baseline.md`. This track does not touch it.

This track ran no upstream ERC or EIP text. Every statement here about ERC-8001 and ERC-8107 comes
from the vendored contracts at `d4ede02` [INSP]. Normative text that moved after that commit is
`NOT REVIEWED`.

### Evidence labels

The labels are the mandate's (§13), with one clarification:

- **[PAPER]** means a written argument made *in this repository* that has not been machine-checked.
  It never means "Chaum's paper says". What the 1979 memorandum says is cited as `(M79/9 p. N)`.
  Reading it is [INSP] of the source.
- **[MC]** results under `tla/privacy/` are bounded, use idealised (symbolic) cryptography, and are
  never anonymity proofs.
- **[TEST]** results under `rust/chaum-privacy-research/` demonstrate message transformations and
  specific attacks. They are not evidence of anonymity in general.
- No claim in this track is **[PROOF]**.

Other works were located by web search on 2026-12-15 and read at abstract level only. They are
marked `[NOT REVIEWED in full]` wherever they are cited.

### Where privacy stands at `R0`

| Area | Privacy at `R0` | Evidence |
|---|---|---|
| Threat model scope | **Explicitly out of scope:** "Privacy of coordination data" | `docs/threat-model.md` §7 [INSP] |
| Message confidentiality | **Absent.** All operations are public calldata. `Auth` carries the public key and the signature | `docs/protocol-spec.md` §6 [INSP] |
| Account events | **Absent.** The events expose: `Authorised(keyId, nonce, grantId, opType)`; `GrantCreated(grantId, parent, keyId, scopeRoot)`; `Executed(grantId, target, value, success)`; `TypedApproval(digest, grantId, expiry)`; `GrantRevoked`; `MasterRotated`; `LeafInvalidated` | `contracts/src/PQAuthorityAccount.sol` lines 123–129 [INSP] |
| Delegation structure | **Public.** `parent`, `depth`, `keyId`, `scopeRoot`, budgets and windows of every grant are in storage and events. Scope items are hidden behind `scopeRoot` until used, but each use reveals one item through its Merkle proof | spec §4–§6 [INSP] |
| Key identity | **Linkable by design.** `keyId = keccak(u8(alg) ‖ publicKeyBytes)`. Every LMS signature carries `I` and the leaf index `q`, so all signatures of one tree are linkable and `q` reveals how many leaves were used before | spec §3.1–§3.2 [INSP]; RFC 8554 encoding as implemented in `rust/src/lms.rs` [INSP] |
| ERC-8001 | **Absent.** `participants` (sorted addresses) is stored and returned by `getCoordinationStatus`. `CoordinationProposed` names the proposer. `CoordinationAccepted` names each participant | `contracts/external/erc8001/contracts/IAgentCoordination.sol` [INSP] |
| ERC-8107 | **Absent.** Every trust edge is an event (`TrustSet`, `TrustRevoked`, `DenialSet`) keyed by ENS namehash. `verifyPath` takes the whole path as calldata. Gate parameters are public (`IdentityGateSet`) | `contracts/external/erc8107/contracts/ITrustRegistry.sol` [INSP] |
| Transport | Not specified. Relayers see every signed request (ADV-R, `threat-model.md` §2) | [INSP] |
| Fee payment | The transaction sender (relayer) pays gas and is public (`docs/quantum-dependencies.md` §4). An EIP-8141 sponsor is visible as the target of a `VERIFY` frame in the public transaction (`frame/ROTATION.md:92`). *Corrected 2026-12-15: this row first cited §4 for both claims* | [INSP] |

**Conclusion of Phase 0** [INSP]:

- PQAA provides no privacy property today, and claims none.
- Every authority relationship it enforces is publicly reconstructable from storage and logs.
- That publicity is part of how `P5` (revocation) and `P9` (trust liveness) can be checked by
  anyone. The tension is the subject of [privacy-threat-model.md](privacy-threat-model.md) §6.

### Existing claims this track relies on, unchanged

Read from `docs/assurance-ledger.md` at `R0`. Restated here only to name the dependency; the ledger
is authoritative.

| Claim | Status at `R0` | Why it matters here |
|---|---|---|
| `P2` on-chain single use | [PAPER] [MC] [TEST] | Replay resistance for anything a pseudonym signs through a PQAA account |
| `P3` replay resistance | [PAPER] [MC] [TEST] | Cross-account and cross-chain separation of pseudonym accounts |
| `P5` revocation correctness | [PAPER] [MC] [TEST]; rests on A-REORG | Revocation across pseudonyms (CP4) |
| `P6` delegation monotonicity | [PAPER] [MC] [TEST] | Any pseudonymous grant must still narrow authority |
| `P9` trust liveness | [MC] [TEST] under fairness | Privacy layers add new withholding points |
| `AP2` one-time signing safety | Not met in full | One-time pseudonym keys inherit it |
| `AP4` namespace isolation | Not met in full | A pseudonym key is a new signing purpose |
| Quantum dependencies | [INSP] | ENS and participant EOAs bound what any PQ privacy layer can achieve |

### Open findings that touch this track

From `docs/assurance-ledger.md` §7 and §9 at `R0`:

- R4 (EIP-7702 delegation) is out of scope.
- R9–R11 are documented, not fixed.
- AP1–AP4, AP6 and AP7 are "not met in full".
- Several positive TLC runs are INCOMPLETE.

None of these is changed here. Each pseudonym key added by any design inherits the AP1/AP2 residuals
(A-MONO, A-ONESTORE, A-PRF, A-NOFAULT).

### Toolchain used by this track

| Tool | Version |
|---|---|
| Hardware | 15 cores, 24 GiB RAM, macOS 26.6.2 |
| Rust | `rustc 1.98.0 (88d9e12ae 2026-08-18)`, `cargo 1.98.0` |
| JDK | OpenJDK 17.0.21.1 (`/opt/homebrew/opt/openjdk@17/bin`) |
| TLC | `tla/tla2tools.jar`, sha256 `2889a657…c77c`, the 5073dc5 source build documented in `tla/README.md` |

## Other studies in this directory

| Directory | Content |
|---|---|
| [pq-authority-continuity/](pq-authority-continuity/README.md) | Post-quantum authority continuity: what an account's address, assets, ENS identity, ERC-8001 consent and ERC-8107 trust keep across migration, rotation and recovery (separate from the Chaum track) |
