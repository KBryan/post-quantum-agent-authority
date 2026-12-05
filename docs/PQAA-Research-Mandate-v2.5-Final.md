# Research Mandate: Post-Quantum Autonomous Authority (v2.5 — Final)

**Changes from v2.4:** re-pins `feat/the-final-stage` to `73464dc` and branches from `origin/main` (§2.0). Adds a rule for when a recorded TLC result carries over to `B` (§2.0). Makes Phase 0 repair `KeyStoreFrame` against the merged `KeyStore.tla` and re-check the KSF configurations (§11). Runs TLC in a disposable worktree so that reference outputs are never overwritten (§2.5). Says where this mandate is committed (§2.0). Research scope is unchanged.

**Changes from v2.3:** immutable cryptographic context for AP2 regeneration; explicit witness failure-domain independence; separate baseline, implementation and model provenance; security-aware baseline integration; and a research-scope freeze. All existing approval gates remain in force.

**Changes from v2.2:** a regeneration rule makes byte-identical re-signing under deterministic `C` equivalent to retransmission (AP2), and the §5 lifecycle maps onto the repository's existing leaf state machine; a fast path (§5.1, Phase 0b) fixes the zero-witness default without a full specify–model cycle.

**Changes from v2.1 (in v2.2):** pins a single baseline commit (§2.0, Phase 0); renames this mandate's properties to `AP1`–`AP8` so they no longer collide with the repository's `P1`–`P9` (§4.0); reconciles the evidence labels with the existing ledger (§13); sets execution budgets for every existing run (§2.5).

## 1. Mission

**Repository:** https://github.com/KBryan/post-quantum-agent-authority

Advance the existing research into a rigorous, reproducible and potentially publishable architecture for post-quantum autonomous authority.

The central research question:

> How can autonomous digital entities maintain secure, recoverable and verifiable authority across crashes, concurrent execution, adversarial conditions, cryptographic transitions and blockchain reorganisations, without requiring consensus-level management of signing state?

Prefer mathematical simplicity, minimal trusted components, established cryptographic primitives and independently verifiable results. Added complexity is not progress. If the existing protocol already provides the needed primitives, say so and stop.

An impossibility result supported by rigorous reasoning is more valuable than a working demonstration that conceals an invalid assumption.

## 2. Operating Rules

These rules override anything later in this document that appears to conflict with them.

### 2.0 Baseline commit

All work, inventories and results refer to one immutable research baseline commit, **`B`**, once established. Every progress report states `B` in its header, or `PENDING` during Phase 0 until integration is approved and landed. Record **`H`**, the exact implementation commit exercised, and **`M`**, the exact formal model commit exercised, for each relevant experiment (use `N/A` where not applicable). Record configuration and tool versions as well. Evidence does not automatically transfer between commits: establish continued applicability through regression testing, inspection or an explicit equivalence argument. Never silently move `B` to a later implementation head.

As of 2026-12-05, no single commit qualifies. The repository has two branches that have diverged:

| Ref | Commit | Contains | Missing |
|---|---|---|---|
| `main` (`origin/main`) | `5a9d809699c66fe4999cef0f06c54d4aa91fa8f5` | `Invalidate` (account and `KeyStore.tla`), key-store replica-set recording and dropped-replica refusal, exhaustion reserve in `KeyStore.tla`, `KS_ROT*`/`KS_INV*` configurations | Everything EIP-8141 below |
| `feat/the-final-stage` | `73464dcba9f41b84f313990488480d44ce1df42e` | `tla/FrameSigner.tla`, `tla/KeyStoreFrame.tla`, `rust/src/frame.rs`, `frame/` (incl. `STRATEGY_B.md`, `ROTATION.md`, `yul/`, EELS and Nethermind harnesses), `docs/stateful-signer-security.md`; EOA-sponsored rotation and contract sponsors on Nethermind (below) | 18 commits on `main` |

v2.4 pinned `feat/the-final-stage` at `d0e4fe5`. These four later commits are now in scope:

| Commit | Subject |
|---|---|
| `31efe31` | frame: EOA-sponsored rotation and the paymaster cap on Nethermind |
| `9601a27` | frame, rust: EOA-sponsored rotation end to end with the Rust signer |
| `0cf40ba` | frame: contract sponsors that read state are refused by Nethermind's pool |
| `73464dc` | frame: signature-checking contract sponsor on Nethermind |

They change `frame/`, `frame/results/`, `rust/tests/data/` and `rust/README.md`. They do not change `rust/src/keystore.rs`, `rust/src/lms.rs`, `rust/src/main.rs` or `tla/`, so inspection claims below made at `d0e4fe5` about those files also hold at `73464dc`.

Merge base: `8f7f013`. A trial merge of `5a9d809` with `73464dc` conflicts in `rust/src/keystore.rs`, `rust/src/main.rs` and `tla/results/SUMMARY.md`. A clean textual merge is not a working merge: `tla/KeyStoreFrame.tla` (`EXTENDS KeyStore`) and its `KSF_*.cfg` files do not match the merged `KeyStore.tla` (Phase 0, §11).

Phase 0 starts from the pinned `origin/main` commit, through the mandate commit on top of it (§11). It never starts from a local `main`, which may lag behind. If either branch moves past its pinned commit before Phase 0 starts, stop and report. Do not merge the newer head without approval.

`B` is therefore fixed by **Phase 0** (§11): `B` is the commit on the default branch that merges both pinned commits, once that merge is approved and landed. If the owner declines Phase 0, `B = 73464dc`. In that case the 18 `main`-only commits are listed in the baseline as `NOT IN BASELINE`, and nothing in them may be cited as evidence.

**Carry-over of recorded TLC results.** A recorded result under `tla/results/` is evidence at `B` only if every module the configuration loads (its root module and everything it `EXTENDS` or `INSTANCE`s, standard modules aside) and the `.cfg` itself are byte-identical at `B` to the commit whose side of the merge recorded it. Otherwise, the record was made under a different model `M`, and it is not evidence at `B` until it is rerun.

**This mandate.** Do not commit this mandate to either pinned branch, because that would move a pinned head. The Phase 0 PR carries it as one separate doc-only commit on `5a9d809` (§11). The mandate is direction, not evidence.

Paths named in this mandate refer to `B`. If a named path does not exist at `B`, report it. Do not recreate it.

### 2.1 Checkpoints

Work proceeds in phases (§11). **At the end of every phase, stop, deliver the progress report (§12) and wait for explicit approval before starting the next phase.** Do not chain phases.

If an observed baseline result contradicts its documented expectation, stop and report. Do not repair it as part of Phase 1. An expected negative-control violation is successful reproduction, not a baseline failure. Budget-limited or unavailable runs must remain explicitly unresolved; do not advance without approval.

### 2.2 Sources and tooling

- Every external specification reviewed must be cited by URL plus commit hash, revision or retrieval date.
- If a specification, client or tool cannot be reached or run in this environment, record it as `NOT REVIEWED` or `NOT RUN`. **Never summarise a specification's contents from memory.** EIP-8141, ERC-8001 and ERC-8107 in particular are recent or moving drafts.
- Every run has a stated budget (§2.5). Runs that hit the budget are reported as `INCOMPLETE`. TLC runs also report distinct states explored and depth reached.
- Never report a test, model check or cross-client comparison that was not executed.

### 2.3 Repository hygiene

- Work on a branch; propose changes through pull requests. No direct pushes to the default branch.
- Never commit real key material, seeds or secrets. Use generated test vectors only.
- Raw experimental output goes under `results/<YYYY-MM-DD>-<short-commit>/` with the command that produced it. Existing result files (`tla/results/`, `frame/results/`, `bench/`) are reference outputs. Reruns must not overwrite them; compare against them instead. This applies in every phase. Where a documented command writes into a reference directory, run it in a disposable worktree (§2.5) and copy its output out. A PR that adds a new configuration, or that legitimately changes a model, commits the resulting new reference output under the existing directory and names it in the PR.
- Adapt suggested document paths to existing repository conventions; do not create duplicates.

### 2.4 Approval gates

Do not, without explicit approval: publish external posts, deploy to any public network, migrate or generate production keys, open issues or PRs on upstream standards repositories, or propose normative changes to any EIP/ERC.

### 2.5 Execution budgets

Budgets are wall-clock limits. A run that reaches its budget is stopped and reported as `INCOMPLETE`, with what it reached. Reaching a budget is not a `FAIL`. Exceeding any budget below needs approval.

**Reference figures** are the recorded results at `B`: `tla/results/SUMMARY.md` and `tla/results/*.out`, `frame/results/`, and `bench/`. The TLC figures were recorded on a 15-core / 24 GB machine running four configurations at once. Record the actual hardware (cores, RAM, OS, JDK, TLC jar version) in every report. Slower hardware is a reason for `INCOMPLETE`, never for raising a budget silently.

#### TLC

- Run exactly as documented: `tla/run.sh <Module> <Config>` (2 workers, `-Xmx3g`, deadlock check off), with the `tla2tools.jar` version and JDK stated in `tla/README.md` (TLA+ v1.8.0 release jar, OpenJDK 17). If no matching JDK is available, every TLC item is `NOT RUN (no JDK)`.
- `tla/run.sh` always writes to `tla/results/<Config>.out`, relative to its own directory. It cannot be redirected without editing it, and it must not be edited. Run it in a disposable worktree at the commit under test (`git worktree add --detach <scratch-dir> <commit>`), then copy each `.out` into the §2.3 results directory. Do not run `tla/summarize.py` in the main working tree outside Phase 0. Remove the worktree afterwards; nothing in it is committed. Before and after each phase, `git status --porcelain tla/results/` in the main working tree is empty, except for the files Phase 0 itself regenerates.
- Concurrency: at most `floor((RAM_GB − 2) / 4)` simultaneous TLC runs, minimum 1, maximum 4.
- Order: first every configuration whose expected outcome is a violation (negative controls and `Can_*` reachability checks; these are cheap), then the configurations expected to hold, shortest recorded time first.

| Configuration | Per-run budget | Expected outcome |
|---|---|---|
| Recorded result, expected violation | 10 min | The recorded violated property. A different property, or none, is a `FAIL` |
| Recorded result, expected to hold, recorded time *t* | `max(10 min, 2t)`, capped at 90 min | Holds |
| `KSF_AMONO` (recorded: did not finish, exit 143 after 5,540 s, about 393M distinct states) | 30 min | `INCOMPLETE`. That matches the record, so it counts as reproduced. A complete run needs separate approval |
| Configuration at `B` with no recorded result | 30 min | Read from the `.cfg`/README. If no expectation is documented, record `NO DOCUMENTED EXPECTATION` and do not classify it `PASS` |
| Recorded result that does not carry over to `B` (§2.0) | As for its recorded outcome, using the recorded time *t* | The documented expectation. Report the old record and the rerun side by side, including distinct states. A different count is expected after a model change and is not by itself a `FAIL` |

The cap on total TLC time for Phase 1 is **8 hours**. Configurations that have not started when the cap is reached are `NOT RUN (budget)`. Configurations expected to hold that were recorded at about 45 min (`MC_Safety`, `FS_Safe_B`) will hit the 90-min cap on slower hardware. In that case report `INCOMPLETE` with distinct states, compared against the recorded count.

TLC has no native distinct-state cap. Do not add one by editing constants. Changing a configuration is a model change and is forbidden in Phase 1.

#### Other harnesses (Phase 1)

| Harness | Command source | Budget | Precondition, else `NOT RUN` |
|---|---|---|---|
| Rust fmt, clippy | root `README.md` | 15 min | Rust toolchain per `rust/Cargo.toml` |
| Rust build and full `cargo test --release` (incl. crash injection) | root `README.md`, `rust/README.md` | 60 min | as above |
| Foundry `forge fmt --check`, `forge test` | root `README.md` | 30 min | Foundry, submodules initialised |
| Foundry FFI end-to-end (`PQAA_FFI=true`) | root `README.md` | 15 min | release CLI built |
| Foundry mainnet-fork test (`Erc8107Fork.t.sol`) | root `README.md` | 20 min | `MAINNET_RPC_URL` provided by the owner (read-only use) |
| `scripts/tests/*.sh` | the scripts | 10 min | — |
| EELS harnesses (`frame/eels_*.py`, `frame/rust_signer_e2e.py`) | `frame/README.md` | 60 min total, incl. checkout at the pinned commit | Network access to `ethereum/execution-specs` |
| Nethermind harness (`frame/nethermind_run.py`) | `frame/README.md` | 90 min total, incl. image pull | Docker and the pinned image `nethermindeth/nethermind:master-71667a0`, local chain only |

The cap on total compute for Phase 1 is **12 hours** wall-clock, including the TLC cap. Specification retrieval has no time budget. Each source is either retrieved and pinned or marked `NOT REVIEWED`.

### 2.6 Research freeze

This is the frozen research mandate. Do not expand its scope during Phase 0 or any later approved phase. Record newly discovered research opportunities in a deferred backlog unless they prevent safe completion of the approved scope; in that case stop and report the blocker. Changes to research scope require explicit owner approval.

## 3. Architectural Separation

| Layer | Responsibility |
|---|---|
| ERC-8107 | Trust and participation |
| ERC-8001 | Coordination and agreed intentions |
| ERC-1271 | Contract signature authority |
| EIP-8141 | Transaction authentication |
| PQAA | Post-quantum cryptographic authority |
| Signer | Durable one-time key consumption |
| Ethereum consensus | Transaction ordering, validity and finality |

Do not confuse:

- Cryptographic state with blockchain state.
- Authentication with authorisation.
- Trust with permission.
- Transaction inclusion with finality.
- Signature validity with signing-key safety.
- Bounded model checking with mathematical proof.
- Cryptographic identity continuity with persistence of permissions.

Do not propose `SSTORE` inside `VERIFY` to accommodate stateful signing.

## 4. Security Properties

### 4.0 Identifiers and relation to existing properties

This mandate's properties are **`AP1`–`AP8`** (authority properties). The repository already uses `P1`–`P9` (`docs/protocol-spec.md` §8, `docs/assurance-ledger.md`, `tla/Account.tla`, `tla/KeyStore.tla`) with different meanings. Those keep their names. Never write a bare `Pn` for an `APn`, and never merge evidence across the two schemes without stating the relation.

The relations below are provisional, from inspection only. Phase 1 must confirm or correct each one against `B`. "Related" means overlapping evidence, not equivalence.

| Mandate | Closest existing property or invariant | Relation (provisional) |
|---|---|---|
| AP1 monotonic key consumption | ledger P1 (single-use key safety, signer); `KeyStore.tla` `P1`, `MonoNext`; `KeyStoreFrame.tla`; `FrameSigner.tla` `ConsumedMonotone` | Related. AP1 adds the explicit non-rollbackable-state condition and boundary |
| AP2 one-time signing safety | ledger P1 (signer side), ledger P2 (on-chain single use); `FrameSigner.tla` `NoDoubleSign` | Related. AP2 is about generation events and observable values, not acceptance |
| AP3 nonce confinement | `FrameSigner.tla` range-check configurations (`FS_ReuseOld_*`) | No ledger equivalent. **Not** ledger P3 (replay resistance) |
| AP4 namespace isolation | ledger P3 (cross-account and cross-chain replay); `FS_TwoChains_*` | Partial. Ledger P3 is message-domain separation, which AP4 calls insufficient |
| AP5 retired authority exclusion | ledger P5 (revocation); `FS_Bug_RotKeepsOld`, `FS_Bug_LeakBeforeFinal` | Partial |
| AP6 recoverable authority | `FS_Live_Rot`, `FS_Live_NoRot` | No ledger equivalent |
| AP7 bounded authorisation | ledger P4 (bounded execution, ERC-1271 path); frame signature-hash coverage; `FS_Bug_B_NoCap`, `FS_Bug_B_NoFrames` | Partial |
| AP8 verification purity | none | No ledger equivalent. **Not** ledger P8 (atomic authority consumption) |

Each property must be stated formally in TLA+ (§7), with an explicit list of the assumptions under which it is claimed, and a negative control showing the model detects its violation.

### AP1 — Monotonic key consumption (conditional)

Let `U(t)` be the set of consumed one-time keys as recorded by the signer's durability mechanism. Then `U(t) ⊆ U(t+1)` across crashes, process restarts, replication failures and chain reorganisations,

**provided** the allocation protocol retains sufficient non-rollbackable trusted state to enforce globally unique, atomic reservations across all permitted failures. A hardware counter, independent witness or quorum may provide this guarantee, but merely consulting an unrolled-back component is insufficient. State the exact trust, quorum-intersection, persistence and availability assumptions; a surviving quorum member alone is not necessarily sufficient.

If every relevant trusted state component can be rolled back simultaneously, AP1 cannot be guaranteed while permitting continued signing from indistinguishable restored states. Characterise this boundary precisely (§5) rather than weakening the threat model to avoid it.

### AP2 — One-time signing safety

For every one-time key (leaf) `k`, **the signer binds `k` to at most one digest, and at most one distinct signature value for `k` may ever become observable.** For LM-OTS, separately track the randomiser `C` and digest `Q = H(I ‖ q ‖ D_MESG ‖ C ‖ message)`. Do not treat digest equality, signature equality and generation-event uniqueness as equivalent without proof.

Defining AP2 over messages (`Signed(k, m1) ∧ Signed(k, m2) ⇒ m1 = m2`) is **insufficient**: re-signing the *same* message with a fresh randomizer `C` reveals different hash-chain positions and can enable forgery.

- Retransmitting previously released signature bytes is permitted.
- Generating signature bytes again for an already-used leaf is permitted **only** under the regeneration rule below. Any other generation with an already-used leaf is forbidden, even for an identical message.
- Determine, by inspection and test, what happens on retry after a crash at each point between binding, generation and release.

**Regeneration rule.** Producing signature bytes for leaf `k` again counts as retransmission only if **all** of these hold:

1. `k` was durably recorded as bound to digest `D` before any signature bytes for `k` left the process (`Bound(D)`, `docs/protocol-spec.md` §7.1).
2. The request is for the same `D`.
3. `C` and every hash-chain input are deterministic functions of `(SEED, I, q)` (`docs/protocol-spec.md` §3.3). The output is therefore a function of `(SEED, I, q, D)` alone.
4. Executed tests show byte-identical output across a process restart and after a crash at every boundary, not only within one process.
5. The durable binding identifies, directly or through immutable authenticated metadata, the complete cryptographic context needed for regeneration: algorithm, parameter set, key/tree identity, seed identity (without exposing the seed), tree identifier `I`, leaf index `q`, digest `D`, randomiser derivation and signature encoding. Establish that any software upgrade, configuration change or alternative implementation preserves byte-identical output before allowing regeneration under that context. A version change alone is not proof of incompatibility, nor is digest equality proof of compatibility. Fail closed on ambiguity; burn the leaf rather than regenerate. Preserve the existing state machine where it already provides these guarantees.

If any condition fails, regenerating is forbidden: burn `k` and use a fresh leaf. Examples are a random `C`, no durable binding, a different `D`, or byte identity not shown. Where the rule holds, no durable cache of signature bytes is required.

Status at `d0e4fe5`, to be confirmed at `B` in Phase 1 (`rust/src/lms.rs` and `docs/protocol-spec.md` are unchanged at `73464dc`):
- Conditions 1–3 are specified (`docs/protocol-spec.md` §3.3, §7.1) and implemented (`rust/src/lms.rs`, `randomiser`) [INSP].
- Phase 1 identifies the tests that cover condition 4. Any part of condition 4 that no test covers is a gap for Phase 2. Phase 1 also inventories evidence for condition 5; missing context or upgrade-compatibility evidence is a gap, not a passing result.

The rule replaces generation-event uniqueness with value uniqueness. That step needs its own argument [PAPER at least], resting on conditions 1–5.

Conformance: `docs/protocol-spec.md` §3.3 says RFC 8554 lets the signer choose `C` at random. In Phase 1, check the cited text of RFC 8554 and NIST SP 800-208 (§2.2) for three things:
- whether a deterministic `C` is permitted, required to be random, or not addressed;
- any conditions either document places on it;
- whether this derivation meets those conditions.

Distinguish normative permission from cryptographic justification. Label only the claim actually supported by a cited source SPEC. If deterministic derivation is not explicitly supported, record the required cryptographic assumption separately as ASSUMED; do not treat an assumption as evidence of standards conformance. If a normative requirement conflicts with the derivation, report the conflict rather than classifying it as conformance.

Negative controls (Phase 3):
- A model variant in which regeneration draws a fresh `C` must violate AP2 (two distinct values for one leaf).
- A variant that regenerates for a different `D` without the binding check must also violate AP2.

The adversary's view includes every released signature, including from dropped transactions, orphaned blocks and crashed signers. Explicitly model whether generated but unreleased signatures can become observable through logs, crash dumps, temporary storage or compromised processes; state the observation and compromise boundaries. A compromised signer with unrestricted access to secret key material is outside any guarantee that relies on its correct behaviour.

### AP3 — Nonce confinement (EIP-8141 transaction authentication only)

Within the same key tree and epoch, distinct transaction nonces have disjoint admissible leaf windows: `n1 ≠ n2 ⇒ W(n1) ∩ W(n2) = ∅`.

Investigate arithmetic boundaries, tree capacity, nonce offsets, window size versus fee-replacement depth, rotation epochs and EVM integer representation. ERC-1271 signatures carry no protocol nonce; their leaf allocation is governed by AP4.

### AP4 — Namespace isolation

Independent signing purposes never share one-time keys. Cover: chains, accounts, operational trees, recovery trees, epochs, ERC-1271 signatures, EIP-8141 transaction authentication, agent coordination and sponsored transactions.

Message-domain separation alone is not sufficient protection against leaf reuse; isolation must hold at the leaf-allocation level.

### AP5 — Retired authority exclusion

A finally retired authority never becomes active again, under stated consensus and governance assumptions.

Model separately: proposed, included, unfinalised and finalised rotation, and compromised retired authority. State which finality notion is assumed (e.g. Casper FFG finality versus N confirmations) and what holds under each. Distinguish ordinary reorganisations from consensus finality violations; N confirmations are not equivalent to protocol finality. Do not claim unconditional retirement safety under arbitrary finality violations.

### AP6 — Recoverable authority

Exhaustion or compromise of an operational tree does not permanently prevent recovery, provided an independent recovery authority remains available and uncompromised. Recovery after loss of every trusted recovery mechanism, or compromise of sufficient authority to defeat the recovery policy, cannot be guaranteed; state this explicitly. Distinguish the existence of a valid recovery transaction from eventual execution. State assumptions about inclusion fairness, censorship, sponsorship, fees, network availability and recovery authority availability.

### AP7 — Bounded authorisation

No party may modify execution-relevant transaction fields beyond those the signer committed to. Define the committed field set explicitly for Strategy A and, if pursued, Strategy B: frames, fees, targets, values, gas limits, sponsorship and execution conditions.

### AP8 — Verification purity

Preserve EIP-8141 `VERIFY` semantics with no application signing-state mutation. Distinguish application writes from protocol-defined approval effects.

## 5. Workstream A — Durable, Rollback-Resistant Signing

**Priority 1.** This addresses a known defect: the gap between the protocol's independent-witness requirement and the software key store's default configuration.

Determine whether safe signing holds across: process termination, power failure, filesystem failure, partial writes, snapshot restoration, VM cloning, container replication, concurrent signing, stale replicas, network partitions, witness unavailability, and simultaneous restoration of multiple replicas.

Prefer the minimal mechanism: hardware-backed monotonic counters or a single independent witness before any quorum. Introduce quorum-backed state only with evidence that simpler mechanisms are insufficient.

### 5.1 Fast path: require a witness (Phase 0b)

**Defect** [INSP at `5a9d809` and `d0e4fe5`; `rust/src/keystore.rs` is unchanged at `73464dc`]: `KeygenOptions::witnesses` defaults to an empty list (`rust/src/keystore.rs`), and `pqaa keygen` without `--witness` succeeds, creating a single-replica store. `docs/protocol-spec.md` §7.2 requires "a primary and at least one witness on an independent medium".

**Why this skips Phases 2–3.** A single-replica store is AP1's boundary case: every trusted replica can be rolled back at once. `KS_ALL` already exhibits that violation with two replicas. The fix adds no mechanism; it removes a configuration known to be unsafe. One cheap configuration (item 6) turns the argument from INSP into MC.

**Scope.** One PR on top of `B`, containing only this:

1. **Keygen.** Keygen refuses zero witnesses with a dedicated error. The opt-in is `KeygenOptions::insecure_no_witness` and CLI `--insecure-no-witness`. The exact name may differ but must contain `insecure`.
2. **Open.** Opening a store refuses when the effective replica set (recorded replicas plus that call's `--witness` arguments) contains no witness. The same opt-in overrides this for that call only. It is never persisted, so every use states it. This covers every library entry point and every CLI subcommand that opens a store.
3. **Visibility.** Under the opt-in, `status` JSON reports `"insecure_no_witness": true`, and the CLI warns on stderr on every use.
4. **Migration.** Use whatever `B` provides for adding a witness to an existing key; check how `B` records the replica set, since `main`'s `aa058a1` changed it. If `B` cannot durably add a witness to an existing single-replica key, report that as a gap. Do not build a new mechanism in this PR.
5. **Tests.** [TEST]:
   - keygen without a witness is refused (library and CLI);
   - every store-opening path refuses a witness-less store;
   - the opt-in works and is reported.
   Existing tests that create stores without a witness are changed to add a temporary witness directory. They use the opt-in only where single-replica behaviour is the subject of the test. The PR lists each changed test with its reason. No test may be weakened to make it pass.
6. **Model.** [MC]: add `tla/KS_SINGLE.cfg`, equal to `KS_ALL.cfg` except `Replicas = {"p"}` and `Witness = "p"`. Only constants change, not the spec; `KeyStore.tla` assumes `Witness \in Replicas`, so this is valid. Expected: ledger `P1` violated. Budget: 10 min. If it does not violate `P1`, stop and report.
7. **Docs.** Update the CLI examples in `README.md` and `rust/README.md`. `docs/protocol-spec.md` already requires the witness and is unchanged.

**Out of scope.** The scoped fix does not establish that a witness is on an independent medium, so a witness on the same disk may still pass. Distinguish replica count, storage redundancy and failure-domain independence. Two directories on one disk are not independent storage failure domains. Independence stays ASSUMED until supported by evidence for the stated rollback and failure model, and remains Workstream A work, together with hardware counters and quorums. This fix establishes neither AP1, atomic allocation nor rollback resistance. It removes one configuration known to violate the safety requirement. Do not describe the presence of a witness as proof of production safety.

### Atomic allocation and signature lifecycle

Require linearizable reservation or an equivalent atomic allocation guarantee across all signers.

The repository already defines the leaf state machine `Free → Reserved → Bound(D)`, plus burnt (`docs/protocol-spec.md` §7.1). Map the lifecycle onto it rather than adding states:

| Lifecycle (v2.1) | Repository |
|---|---|
| Available | `Free` |
| Reserved | `Reserved` |
| Consumed | `Bound(D)`: durable, irreversible, and also fixes the digest |
| Generated, Released | Signing and returning bytes for a `Bound(D)` leaf. No durable state |
| Persisted (durable copy of the signature bytes) | Not required where the AP2 regeneration rule holds. If a condition fails, forbid regeneration; evaluate an exact-byte cache only if needed and separately approved |

Rules:
- The durable binding must precede generation.
- A `Reserved` leaf whose binding is ambiguous is burnt, never reassigned.
- To resend, regenerate under the AP2 rule. If the rule does not apply, allocate a fresh leaf.
- Model crashes at every boundary: before the binding write, after it but before fsync, after fsync but before generation, between generation and release, and after release.

### Acceptance criteria

- Key consumption is durably recorded before signature generation and release.
- Concurrent signers cannot acquire authority over the same leaf; allocation is atomic across the stated failure model.
- Production signing fails closed when required durability cannot be established; the insecure default is removed or gated behind an explicit, loudly named opt-in (§5.1).
- Witness requirements are explicit and enforced in code, not only documented.
- Conflicting leaf bindings and distinct observable signature values under concurrency are prevented; identical-byte regeneration is permitted only under AP2.
- Restored state cannot silently resume signing with consumed keys.
- Crash tests cover every persistence boundary (before write, after write before fsync, after fsync before release, after release).
- After a crash at any boundary, regeneration for a `Bound(D)` leaf is allowed only when every AP2 condition holds, including byte-identical output across process restart and the immutable cryptographic context; otherwise fail closed and burn the leaf.
- Remaining trust and rollback assumptions, and the AP1 impossibility boundary, are documented.

## 6. Workstream B — Renewable Post-Quantum Authority

**Priority 4. Analysis and modelling only; no implementation without approval.** Begin only after the approved scope of A, C and D has reported results and explicit approval is granted. Use separate specification and modelling checkpoints for B before any implementation decision.

The existing recovery tree is finite and cannot itself be rotated.

Define **Authority Continuity**: the preservation of legitimate authorisation across cryptographic key transitions without reviving retired authority or permitting unauthorised privilege escalation.

Compare at least:

1. Renewable independent LMS trees.
2. Hierarchical HSS authority.
3. Stateful operational authority with stateless SLH-DSA recovery.
4. Threshold recovery across independent post-quantum authorities.
5. Any simpler approach supported by established research.

For each, assess: security assumptions, trusted components, exhaustion behaviour, gas cost, signature size, recovery complexity, failure modes, operational overhead and verification complexity. Cover operational and recovery rotation, compromise of each, delayed governance transitions, epoch separation, algorithm migration, and sponsored recovery when the account cannot pay fees.

Do not presume any candidate wins. If one dominates on the stated criteria, justify the conclusion. Measure SLH-DSA EVM verification gas and calldata cost for relevant parameter sets; verify signature sizes against FIPS 205. Use existing implementations or separately approved experimental harnesses; do not build a recovery implementation under an analysis-only approval.

Do not invent new cryptographic primitives.

## 7. Workstream C — Formal Verification

**Priority 2.** Model Workstream A's fix first, then extend.

Use TLA+. Extend existing specifications (`tla/FrameSigner.tla`, `tla/KeyStoreFrame.tla`, `tla/KeyStore.tla`) rather than creating disconnected replacements. Model signer, chain, verifier, recovery authority and adversary as separate state machines. The adversary retains every released signature.

Scope, in order: signer rollback and witness failure; concurrent signers; multiple namespaces; fee replacement; tree exhaustion; reorganisations; compromised retired trees; then recovery exhaustion, recovery rotation and repeated authority transitions.

### Requirements

- Preserve and re-run existing passing configurations; reproduce existing negative controls.
- Add a negative control for every new property.
- State all cryptographic assumptions explicitly.
- Separate safety from liveness; document fairness assumptions.
- Do not hide vulnerabilities behind restrictive constants or assumptions; justify every bound.
- Report completed and incomplete TLC runs separately (§2.2).
- Investigate inductive invariants and TLAPS proofs where feasible.

TLC exploration, however large, is bounded evidence (`MC`), never an unbounded proof.

## 8. Workstream D — Cross-Client Consensus Testing

**Priority 3.**

Extend the existing EELS and Nethermind harnesses. Exercise negative cases through **direct block validation**, independently of mempool policy.

Cover: transactions rejected by the mempool but potentially consensus-valid; multi-block reorganisations; nonce restoration; signatures retained from orphaned blocks; rotation before and after finality; sponsored recovery; operational and recovery exhaustion; same-nonce fee replacement; Rust signer integration with Nethermind. Evaluate other frame-transaction client implementations for differential testing if available.

### Acceptance criteria

- Consensus guarantees are distinguished from mempool policy.
- Clients are compared on identical transaction vectors and pre-state.
- Gas, storage, events and resulting authority state are recorded.
- Differences are investigated, not normalised away.
- Every result records pinned client commits and reproducible commands.

## 9. Deferred Workstreams

Do not start these until Workstreams A, C and D have reported results and approval is given.

**E — Fee replacement and digest safety.** Strategy A (canonical protocol signature hash) remains the default. Evaluate Strategy B only for fee flexibility, verifying complete execution-field coverage, canonical serialisation, fee caps, frame ordering, gas-limit and sponsor commitment, signature-entry handling, blob fields, implicit vs explicit targets, empty vs zero representations, and cross-language consistency, via differential tests across Rust, Python, Yul and clients. Every mutation test includes a valid re-signed control.

**F — Long-lived operation.** Define workload classes with explicit signing rates before measuring, e.g.:

| Class | Assumed rate |
|---|---|
| Governance agent | ~10 signatures/day |
| Treasury agent | ~100/day |
| Multi-agent coordination | ~1,000/day |
| High-frequency execution | ~10,000/day |

(Adjust rates with justification.) Measure key generation, signing and verification latency, storage, gas and signature size by benchmark. Treat 1-, 10- and 50-year horizons as **capacity calculations**, labelled as such, not benchmarks. Distinguish theoretical tree capacity from practical operating capacity. Assume no algorithm stays secure indefinitely.

**G — Standards integration.** Demonstrate ERC-8107 participation, ERC-8001 coordination with ERC-1271 PQ attestations, EIP-8141 execution, operational rotation, and that retired or revoked authority cannot grant new permissions. Distinguish preserving previously authorised agreements from permitting new authorisation after rotation.

## 10. Adversarial Review

Each phase that changes code or models receives independent review.

- Reviewers receive the repository at a named commit and the property list (§4). They do **not** receive the implementer's reasoning, summaries or conclusions.
- Use at most three reviewers per cycle, chosen from: cryptographic correctness, Ethereum consensus semantics, formal verification, Rust persistence and concurrency, smart contract security, recovery and governance, reproducibility.
- Each finding records: severity, affected property, file and commit, reproduction steps, counterexample or evidence, assumptions, recommended remediation, and required regression test.
- A finding is not dismissed solely because an existing test passes. Contradictory findings are resolved by evidence.

## 11. Execution Phases

- **Phase 0 — Integrate baseline.** Fix `B` (§2.0). Start from the tip of `docs/research-mandate`: one doc-only commit on `5a9d809` (`origin/main`) that adds this mandate. A commit cannot name its own hash, so first check `git rev-parse <tip>^` = `5a9d809` and that `git diff --name-only 5a9d809 <tip>` lists only this file. If either check fails, stop and report. Record the tip hash in the Phase 0 report. Create a branch from it that merges `73464dc`. Make only these changes:
  1. **Conflicts.** Resolve the textual conflicts in `rust/src/keystore.rs`, `rust/src/main.rs` and `tla/results/SUMMARY.md`, keeping the behaviour of both sides.
  2. **`KeyStoreFrame` integration repair.** The merge takes `main`'s `KeyStore.tla` unchanged, because the feature branch never touched it, and `tla/KeyStoreFrame.tla` extends it. Make exactly these two model edits, and no other:
     - Set the six constants `main` added (`Invalidator = NoOp`, `InvTargets = {}`, `InvPolicy = "ISSUED"`, `R = 0`, `Rotator = NoOp`, `BugNoTail = FALSE`) in each of `KSF_AMONO`, `KSF_AMONO_Small`, `KSF_Bug_LowerNext` and `KSF_Bug_LowerNext_Reuse`. These are the values `main`'s `KS_ALL.cfg` uses.
     - Add `main`'s new variable `withdrawn` to the `UNCHANGED` tuples of `FrameReserve` and `FrameSync`, which otherwise leave it unconstrained.

     These edits are model changes. The repaired module is the model `M` for every KSF result. Record an inspection argument that the values disable the new behaviour under these configurations, with each step checked against `KeyStore.tla` at `B`:
     - `Targets(o) = {}` for every `o ∈ Ops`, because `NoOp ∉ Ops`;
     - `InvOk` is `TRUE`;
     - `Limit(o) = N` and `Tail` is empty, because `R = 0`;
     - no action ever adds to `withdrawn`.

     If any step fails, stop and report. Do not use other values. `FrameReserve` bounds windows by `N` and not by `Limit(o)`, so the frame allocator ignores the exhaustion reserve. That is inert at `R = 0`. Record it in the §2.6 deferred backlog; do not fix it here.
  3. **KSF re-check.** Run all four KSF configurations at the integration head, per §2.5 (worktree, budgets, documented expectations):
     - `KSF_Bug_LowerNext`: `MonoNext` violated, 10 min;
     - `KSF_Bug_LowerNext_Reuse`: `HandedOnce` violated, 10 min;
     - `KSF_AMONO_Small`: holds, recorded at 508 s, so 17 min;
     - `KSF_AMONO`: `INCOMPLETE` expected, 30 min.

     Copy the four new `.out` files into `tla/results/` in place of the old ones, which stay in history at `73464dc`. Report old and new distinct-state counts side by side. A wrong property, a missing violation or a TLC error is a stop. `tla/README.md` §9 and `docs/stateful-signer-security.md` (row H1) then cite KSF figures from the earlier model. List both as stale in the PR, and do not edit them in Phase 0.
  4. **Summary.** Regenerate `tla/results/SUMMARY.md` with `tla/summarize.py` from the `.out` files. Do not rerun any other TLC configuration. For every other recorded result, state whether it carries over to `B` under the §2.0 rule. List those that do not as `NOT EVIDENCE AT B (model changed)` for Phase 1.

  Build, then run the Rust tests within the §2.5 Rust budget. Open one PR. It contains the mandate commit, then the merge and its repairs (§2.0). Make no other change. Record each conflict-resolution decision, the security-relevant behaviour on both sides, affected invariants, and the evidence that the integrated behaviour preserves them. A successful merge, compilation or passing test suite alone does not establish semantic equivalence. Inspect the combined diff for unintended security regressions; identify any behaviour whose preservation cannot be established. If a conflict cannot be resolved without choosing one side's behaviour, a test fails, or a material security-preservation question remains unresolved, stop and report; do not fix it or merge the PR. When the owner merges the PR, `B` is the merge commit on the default branch. **Stop.**
- **Phase 0b — Fast path (§5.1).** Starts only after `B` is fixed and with separate approval. Deliver one PR, exactly as scoped in §5.1, with its Rust tests and `KS_SINGLE` run within the §2.5 budgets. **Stop.**
- **Phase 1 — Understand.** Record `B` (§2.0). Inspect the full repository at `B`, including `docs/assurance-ledger.md`, `tla/`, `rust/src/keystore.rs`, `rust/src/frame.rs`, `frame/STRATEGY_B.md`, `frame/ROTATION.md`, `frame/yul/`, Solidity accounts and harnesses. Inventory every existing TLC configuration, Rust test and client harness, record its expected outcome and attempt execution exactly as documented within the §2.5 budgets. Classify each as `PASS`, `EXPECTED VIOLATION`, `FAIL`, `INCOMPLETE`, `NOT RUN` or `NO DOCUMENTED EXPECTATION`, with raw output where available. Confirm or correct the §4.0 property relations. Read existing ledger labels through the §13 mapping without editing the ledger. Phase 1 inventories `B`. If the Phase 0b PR has merged, also run the Rust suite and `KS_SINGLE` at its merge commit, and report both commits. Record the status of AP2 regeneration-rule conditions 1–5 and the conformance check. An expected violation reproduces the intended negative control; an unexpected counterexample or missing expected violation is a failure. Never omit an inventory item because it could not be executed. Review EIP-8141, RFC 8554, RFC 8708 (HSS/LMS in CMS), NIST SP 800-208, FIPS 205, ERC-1271, ERC-8001, ERC-8107 and relevant historical Lamport/hash-based Ethereum research, comparing upstream against repository-pinned versions (§2.2). Produce `docs/research-baseline.md` with a gap analysis: exists / demonstrated / formally established / assumed / incomplete / unnecessary. Produce a sequenced plan for A → C → D. **No code or model changes in this phase. Stop.**
- **Phase 2 — Specify.** Formal statements of AP1–AP8, failure assumptions, acceptance criteria and negative controls for the approved scope. **Stop.**
- **Phase 3 — Model.** TLA+ evaluation of the proposed fix before substantial implementation. **Stop.**
- **Phase 4 — Implement.** The smallest implementation satisfying the established properties. **Stop.**
- **Phase 5 — Attack.** Adversarial review (§10), crash, concurrency and consensus-level negative testing. **Stop.**
- **Phase 6 — Measure.** Costs, gas, storage, capacity and recovery overhead. **Stop.**
- **Phase 7 — Write up.** Update the assurance ledger, reproducibility instructions, threat model and, if approved, the standards and paper drafts. **Stop.**

Phases 2–6 apply initially to the approved A → C → D scope. For B, and subsequently deferred E–G, obtain separate approval to repeat the relevant specification, modelling, implementation (if permitted), attack and measurement phases. Do not infer approval from completion of an earlier phase. Phase 7 deliverables include only approved and completed research; mark outstanding work explicitly.

## 12. Progress Report Template

Each phase ends with a report in exactly this structure:

```
## Phase N report — <date> — baseline B <hash or PENDING> — head H <hash or N/A> — model M <hash or N/A>
### Investigated
### Already implemented (with file refs)
### Changed (with PR/commit refs)
### Demonstrated (each claim labelled SPEC/MC/TEST/INSP/ASSUMED/PAPER/PROOF)
### Property results
| Property (APn) | Result (PASS/EXPECTED VIOLATION/FAIL/INCOMPLETE/NOT RUN) | Evidence | Assumptions |
### Counterexamples found
### Not reviewed / not run (and why)
### Complexity removed
### Unresolved
### Proposed next action (awaiting approval)
```

Do not report a workstream complete because its documentation or code exists.

## 13. Evidence Taxonomy

Maintain `docs/assurance-ledger.md`. Label every material claim:

| Label | Meaning |
|---|---|
| SPEC | Supported by normative specification (cited by revision) |
| MC | Supported by completed bounded model checking |
| TEST | Supported by executed tests |
| INSP | Supported by implementation or specification inspection |
| ASSUMED | Explicitly assumed |
| PAPER | Supported by a written mathematical argument that has not been machine-checked |
| PROOF | Supported by a completed, machine-checked, appropriately scoped proof |

Define `PROOF`'s validation requirements in the ledger before first using it.

**Existing labels.** At `B`, the ledger, `README.md` and `docs/proofs.md` use four classes. Map them as follows:

| Existing label | Label in this mandate | Note |
|---|---|---|
| `[PROOF]` (paper proof, "rigorous but not machine-checked") | **PAPER** | Never PROOF. No existing claim qualifies as PROOF |
| `[MC]` | MC | Unchanged. Bounded, never a proof |
| `[TEST]` | TEST | Unchanged |
| `[ASSUMPTION]` | ASSUMED | Unchanged in meaning. Assumption IDs (`A-MONO`, `A-HASH`, …) keep their names |

`docs/stateful-signer-security.md` (at `d0e4fe5`; its labels are unchanged at `73464dc`) already uses SPEC/MC/TEST/INSP/ASSUMED and needs no mapping.

Until the ledger is relabelled, read it through this mapping and do not edit it. Relabelling the ledger, `README.md` "Conventions" and `docs/proofs.md` is the first change of Phase 2, as a doc-only PR that changes labels and nothing else.

Every experiment records: baseline B, implementation H and model M (as applicable), dependency and client versions, model configuration and budget, hardware where relevant, command, expected and observed results, limitations, counterexamples, and raw output location. Publish negative results alongside positive ones.

## 14. Engineering Discipline

- Less code is more; prefer established algorithms and minimal dependencies.
- Minimise mutable state and trusted components; make invalid states unrepresentable where practical.
- Fail closed. Use deterministic serialisation and checked arithmetic.
- Treat concurrency as a security boundary.
- Make authority transitions explicit.
- Never trade cryptographic correctness for gas.
- For every proposed security mechanism, state why it is necessary, which assumptions it introduces or removes, whether a simpler equivalent exists, and what counterexample becomes possible without it.
- Document impossibility boundaries instead of silently strengthening assumptions. Where a requirement already holds, preserve the working mechanism rather than adding another.
- Prefer Rust for the signer, TLA+ for modelling, minimal Solidity/Yul for on-chain verification.

## 15. Deliverables (by phase, subject to approval)

| Phase | Deliverables |
|---|---|
| 0 | Baseline integration PR (including the `KeyStoreFrame` repair); conflict-resolution and invariant-preservation record; the inert-constant argument; the four KSF rerun results, compared with the records; the carry-over list; `B` once owner-approved and landed |
| 0b | Witness-required PR (§5.1), regression tests, `KS_SINGLE` result |
| 1 | `docs/research-baseline.md`, sequenced plan |
| 2 | `docs/threat-model.md`, formal property statements |
| 3 | Updated TLA+ specs, configurations, negative controls, counterexample notes |
| 4 | Signer durability fix, crash and concurrency regression tests |
| 5 | Review findings, block-level negative tests, cross-client results |
| 6 | Benchmark and capacity results |
| 7 | Updated assurance ledger; `docs/authority-continuity.md` and `docs/renewable-recovery-analysis.md` (from B); standards impact assessment; draft EIP-8141 Security Considerations text (not submitted); paper draft |

### Paper (Phase 7 only)

Working title: **Post-Quantum Autonomous Authority: Stateful Hash-Based Authentication and Ethereum Frame Transactions**. Revise the title once results are known; do not assert conclusions in it before the evidence supports them.

Sections: abstract, research question, historical context, related work, threat model, architectural separation, definitions, formal verification, counterexamples, methodology, cross-client results, recovery and authority continuity, standards implications, limitations, reproducibility appendix, future work. Do not claim novelty until prior art has been investigated and cited.

## 16. Definition of Success

A minimal architecture with clearly established security boundaries, reproducible evidence and explicitly understood limitations, demonstrating, under stated assumptions, that:

- Signing state is protected independently of chain history.
- One-time keys are not reused.
- Signer failures have bounded consequences.
- Authority can rotate without reviving retired keys.
- Recovery remains possible under explicit compromise and availability assumptions.
- Ethereum consensus need not manage application signing state.
- Coordination standards remain independent of the underlying cryptographic scheme.

Where a requirement cannot be met under the assumptions, demonstrate why.

**Ethereum manages transaction state. Signers manage cryptographic state. Autonomous authority must safely bridge the two.**

---

**Begin with Phase 0 only (§11). Then stop and report using §12. Do not begin Phase 0b or any subsequent phase without explicit owner approval.**