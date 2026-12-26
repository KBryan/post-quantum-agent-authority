# Feature: Claim policy for DNSSEC-imported agent names

Source: [PQ Guidance for v2-native DNSSEC implementation](https://discuss.ens.domains/t/pq-guidance-for-v2-native-dnssec-implementation/22570)
(steg, 2026-12-04; follow-up by estmcmxci, 2026-12-05). Planned with the `axiom` skill. Facts below were read on 2026-12-26;
on-chain facts at mainnet block 26,715,661 unless another block is named.

## Feature Description
A tested reference for two requirements of that thread: "make claims stricter than lookups" and "emit events for how claims are
proven". It also covers a third, a replaceable oracle, because the same mechanism provides it.

It has three parts:
1. **`ClaimPolicyOracle`**, a contract that sits between the ENS DNS registrar and the ENS DNSSEC oracle. It passes a proof on only if
   every link meets the current policy. Lookups keep using the unrestricted oracle.
2. **A copy of the registrar with one added event** that records how each claim was proven.
3. **An end-to-end test with a PQAA account as the name's owner.** It shows what post-quantum account keys do and do not protect when the
   agent's name comes from DNS.

Value to this project: ERC-8107 identity is an ENS name, and `docs/quantum-dependencies.md` §1 says the remedy is to make the PQAA
account the owner. For a DNS-imported name that is not enough. Whoever can forge a DNSSEC proof can claim the name again, and the
account's keys are never consulted. The document does not list this dependency.

## User Story
As an agent operator whose ERC-8107 identity is a DNS-imported ENS name
I want claims on that name refused when any link of the proof uses an algorithm, key size or digest that is no longer trusted
So that a post-quantum account is not undone by a quantum-vulnerable DNS proof

## Problem Statement
Read from source, `ens-contracts` @ `e2287fc` and the draft v2 registrar (`ensdomains/contracts-v2` #419 @ `3690d949`, open draft):

| # | Fact | Consequence |
|---|---|---|
| F1 | `DNSSECImpl` accepts any single valid path, with any algorithm it has a contract for. | Adding algorithm 18 gives no quantum resistance. The sketch's author says so too. |
| F2 | `verifyRRSetNow` returns a `SignedSet` per link, including `algorithm`, `keytag` and `data`. | A policy can be enforced **without changing the oracle**. |
| F3 | It does not return which key or which DS matched. Key tags are 16-bit checksums and can collide. | RSA size and DS digest rules must hold for **every** key that could have matched, or they can be bypassed. |
| F4 | The v1 registrar calls `verifyRRSetNow`. The draft v2 registrar calls `verifyRRSet`, which returns only the last record set and its inception. | As drafted, the v2 registrar cannot see algorithms, so it can neither apply a policy nor emit the event. |
| F5 | `oracle` is `immutable` in both registrars. | Each new oracle needs a new registrar. The v1 proof history (`_inceptions`) is then lost, apart from a fallback for the leaf. |
| F6 | `proveAndClaim` calls `setSubnodeOwner` whoever the current owner is. | A forged proof takes a name from a PQAA account. |

**What is live on mainnet.** The upgrade that the thread calls "the proposal" has been executed. Step 1 vendors the code that is running:

| Contract | Address | State |
|---|---|---|
| `DNSRegistrar` | `0x084462610A20eFbDB686b30fe587ecA0E234D2EF` | Root controller. Owns the `com` and `xyz` nodes, the two checked. ENS's deployment record lists the same source as `e2287fc`, and its bytecode matches the chain outside the immutables. |
| `DNSSECImpl` | `0x668ad4467129d49ECbe6274d95197797C0E262AA` | Owned by the DAO timelock (`0xFe89cc7a…44b7`). Algorithms 5, 7, 8 and 13; digests 1 and 2; anchors KSK-2017 and KSK-2024. Verified source equals `e2287fc`. |
| Previous `DNSRegistrar` | `0xB32cB5677a7C971689228EC835800432B339bA2B` | No longer a root controller. |

DNS names can still be claimed in ENSv1 after the ENSv2 launch, so F1 to F3, F5 and F6 describe the current system. Only F4's second half
is about unreleased code; #419 was still an open draft at the same head.

**F6 has been shown on a mainnet fork.** `DnsImport.fork.t.sol` in [ERCs#2099](https://github.com/ethereum/ERCs/pull/2099) (`520104c4`)
runs the live registrar at block 26,682,985: a newer proof replaces an EOA, a contract that is never called, and a NameWrapper holder. It
mocks the oracle's answer. Still to show here: the same with real signatures, a PQAA account as holder, and the policy refusing it.

Impact of candidate policies, computed from the thread's census (`steg-eth/ens-pq-dnssec-census` @ `d0ffddd`, DNS of 2026-12-04).
"Eligible" means validating, signing with an allowed algorithm, smallest signing RSA key at or over the floor, and not SHA-1-DS-only:

| Policy | TLDs eligible (of 1,294) | Imported names eligible with their TLD (of 2,021) |
|---|---:|---:|
| Today's oracle (algorithms 5, 7, 8, 13) | 1,180 | 1,142 |
| Hygiene: 8 and 13, RSA >= 1,024, SHA-256 DS | 1,176 | 1,140 |
| Same, RSA >= 2,048 | 370 | 459 |
| ML-DSA-44 only | 0 | 0 |

So the thread's 1,024-bit floor costs almost nothing, 2,048 would strand most TLDs, and a PQ-only rule stops all claims until the root,
the TLD and the zone all sign with algorithm 18. These are planning figures from a scratch script; step 7 must reproduce them.

## Solution Statement
`ClaimPolicyOracle` extends ENS's abstract `DNSSEC`. Its `verifyRRSetAt` calls the real oracle, then checks every returned link, then
returns the same result. The registrar is deployed with this contract as its `oracle`; no registrar code changes for enforcement. Its
owner (in production, the DAO timelock) can replace the policy or the inner oracle, so the registrar and its proof history stay in place.

**Cost of adoption.** The live registrar's `oracle` is immutable and points at `DNSSECImpl` directly. Using the facade in ENSv1 therefore takes
one more registrar replacement by DAO vote, with the loss of history described in F5. Later changes need only a call by the owner.
The v2 registrar is not deployed, so it could take the facade from the start; that is the better place for it.

The policy is one small struct, read when the claim executes:

| Field | Meaning |
|---|---|
| `allowedAlgorithms` (`uint256` bitmap) | Every link's algorithm must be set. Zero refuses everything. |
| `minRsaBits` (`uint16`) | Applies to every candidate key of an RSA link, counted in significant bits of the modulus. |
| `requireSha256Ds` (`bool`) | Every candidate key under a DS must match a SHA-256 DS. |
| `requireAdvertisedPq` (`bool`) | If a DS set contains algorithm 18, the DNSKEY link below it must use 18 (draft-westerbaan-dnssec-mldsa-04 §7.2). |

"Candidate key" means every DNSKEY that matches the link's algorithm and key tag, in the set that verified it: the link's own set when the
previous link is a DS (or the root anchors), otherwise the previous set.

An event cannot come from the facade, because verification is `view`. It needs a small registrar change: call
`verifyWithEvidence(input)` and emit `ClaimProven(node, algorithms, minRsaBits, policyVersion)`.

## Relevant Files
Use these files to implement the feature:

- `docs/quantum-dependencies.md`: §1 lacks the DNS-imported case (F6).
- `docs/threat-model.md`: "ENS name controlled by `A`" (line 31) and the residual dependencies outside `A` (line 163).
- `docs/assurance-ledger.md`: where each new claim and its evidence class goes.
- `contracts/src/PQAuthorityAccount.sol`: the owner account in the end-to-end test. Not changed.
- `contracts/test/utils/PQAABase.sol`, `contracts/test/utils/LmsTestSigner.sol`: account and LMS signing helpers for tests.
- `contracts/test/Erc8001RelayedAcceptance.t.sol`, `contracts/extensions/erc8001-relayed/`: the pattern for an extension and its test.
- `contracts/external/SOURCE.md`: provenance record for vendored code.
- `contracts/foundry.toml`: remappings.
- `.github/workflows/ci.yml`: already runs `forge fmt --check` and `forge test`; no change needed.
- `README.md`: the path table and the licence note on vendored code.

### New Files
- `contracts/external/ens/`: 34 files of `ens-contracts` @ `e2287fc` (MIT), unmodified, plus `@ensdomains/buffer` 0.1.3 and OpenZeppelin
  4.9.3 `Ownable` and `Context`.
- `contracts/external/fireblocks-mldsa/`: verifier init code, Keccak helper and three key blobs from the census repo (Fireblocks `cca262b`, MIT).
- `contracts/extensions/dnssec-claim-policy/ClaimPolicyOracle.sol`: the policy facade.
- `contracts/extensions/dnssec-claim-policy/DNSRegistrarWithEvidence.sol`: upstream registrar plus the event.
- `contracts/extensions/dnssec-claim-policy/README.md`: contract, limits, how to reproduce.
- `contracts/test/DnssecClaimPolicy.t.sol`: policy and adversarial tests.
- `contracts/test/DnssecClaimPolicyE2E.t.sol`: registrar, ENS registry and PQAA account together.
- `contracts/test/utils/DnssecChain.sol`: loads vectors, deploys the oracle and the test-only algorithm 18 adapter.
- `contracts/test/vectors/dnssec/*.json`: signed chains.
- `scripts/research/dnssec_chains.py`, `scripts/research/dnssec_policy_impact.py`, `scripts/research/test_dnssec.py`: vector generator, census
  impact table, their tests.
- `docs/research/dnssec-claim-policy.md`: findings, impact table, limits.
- `docs/research/dnssec-claim-policy-reply.md`: draft forum reply, marked **not posted**.

## Contract
**Risk**: R3. The subject is authorisation and cryptography: a wrong rule lets a forged proof take an agent's name, and a wrong claim could
mislead a DAO decision. The repository has no risk map to set a floor. Nothing here is deployed.

**Threat model**: the attacker can submit any proof, front-run, and replay public proofs. "Quantum attacker" is modelled by giving the
attacker the private keys of every RSA and ECDSA zone in the test chain. "SHA-1 broken" is modelled by a digest-1 contract that accepts
anything (`DummyDigest`). The attacker does not hold ML-DSA keys, the policy owner's key, or the PQAA account's keys.

**Invariants**:
- I1. The facade never accepts a proof that the inner oracle rejects.
- I2. A claim never succeeds if any link, from the root down, uses an algorithm outside `allowedAlgorithms`. One classical link among
  ML-DSA links is enough to refuse.
- I3. Two keys with the same tag and algorithm never let a weak key pass because the other is strong.
- I4. A 512-bit RSA modulus padded with leading zero bytes to 128 bytes never passes a 1,024-bit floor.
- I5. A proof built under an old policy never succeeds after the policy is tightened, even if it was already in the mempool.
- I6. Replacing the inner oracle never resets the registrar's stored inceptions: a stale proof refused before the change is refused after it.
- I7. The policy never affects lookups: a proof the policy refuses still verifies on the inner oracle.
- I8. A refused claim changes no ENS record, inception or owner, and emits no event.
- I9. Every successful claim through `DNSRegistrarWithEvidence` emits exactly one `ClaimProven`, whose algorithm bitmap equals the set of
  algorithms in the proof.

**Refusals** (each is a revert with a named error, before the registrar writes anything):

| Input or actor | Error |
|---|---|
| Algorithm not allowed at link `i` | `AlgorithmRefused(i, algorithm)` |
| RSA candidate key under the floor, or an unreadable RSA key | `RsaKeyTooSmall(i, bits)` |
| Candidate key without a matching SHA-256 DS | `WeakDelegation(i)` |
| DS set advertises 18, link uses another algorithm | `PqDowngrade(i)` |
| No candidate key found (the oracle and the policy disagree) | `NoCandidateKey(i)` |
| Empty input | `EmptyProof()`; upstream returns the anchors here, which is not a proof |
| `setPolicy` or `setInner` by anyone but the owner | `OwnableUnauthorizedAccount` |
| `setInner` to an address without code | `InvalidInner()` |

**Failure behaviour**: no policy set means every claim is refused. If the inner oracle reverts, its error passes through unchanged. If the
registered ML-DSA key is missing, verification returns false and the claim reverts. All state changes happen in one transaction, so there is
no half-finished state. Progress is conditional: claims under a PQ-only policy resume only when root, TLD and zone all sign with 18.

**Residuals the tests must demonstrate, not hide**:
- R-a. `requireAdvertisedPq` does not stop an attacker who holds the *parent's* classical key: they sign a DS set without 18. It helps only
  below parents that are themselves post-quantum.
- R-b. While the policy allows classical algorithms, a name first proven with ML-DSA can be claimed again with a forged classical proof. A
  per-name "never weaker than before" rule would stop that, but it can lock out a zone that goes back to a classical algorithm. Not built;
  presented as an open question.
- R-c. A policy change does not repair names already taken. The event only identifies them.
- R-d. The policy owner has full authority over which proofs count. The ENS DAO votes with ECDSA keys.

**Simpler alternative rejected**:
- *Remove classical algorithms from the live oracle* (`setAlgorithm(8, 0)`): available to the DAO today, with no new code or registrar. But lookups
  fail too, and there is no RSA floor. It remains the emergency measure for ENSv1 until a registrar with a policy is in place.
- *A stricter RSA algorithm contract* (enforces the floor inside `verify`): smallest way to get the 1,024-bit floor alone, and correct for
  that. It can be set on the live oracle today. It also applies to lookups and cannot express the chain rules (I2, SHA-256 DS, advertised PQ). To be mentioned in the reply as the better
  choice if the floor is all ENS wants.
- *Checks inside the registrar*: same strength, but the oracle stays immutable (F5) and v1 and v2 each need their own copy.

## Implementation Plan
### Phase 1: Foundation
Vendor the pinned ENS code and the ML-DSA test material. Build signed chains with known keys, including forged ones.
### Phase 2: Core Implementation
The policy facade with its adversarial tests, then the registrar event.
### Phase 3: Integration
End-to-end test with a PQAA account, census impact, documents, draft reply.

## Step by Step Tasks
IMPORTANT: Execute every step in order, top to bottom. Work on a branch from `main` (`research/dnssec-claim-policy`).

### 1. Vendor the pinned sources
- Copy `DNSRegistrar`, `SimplePublicSuffixList`, `DNSSECImpl`, `RSASHA256Algorithm`, `P256SHA256Algorithm`, `SHA256Digest`, `DummyDigest`
  and their transitive imports (34 files) from `e2287fc`, keeping their paths. Record commit and licences in `contracts/external/SOURCE.md`.
- Add remappings for `@ensdomains/buffer/contracts/`, `@openzeppelin/contracts-v5/` (to the existing 5.4.0 submodule) and one scoped to
  the vendored `root/` folder for `@openzeppelin/contracts/access/` (to 4.9.3 `Ownable`). Without the scoped one, `Root` does not compile.
  Checked in a scratch project: all 34 files build with this repository's settings (solc 0.8.30, osaka, via-IR).
- Copy the Fireblocks verifier bytecode, helper, and the root, `test` and `example.test` single-key blobs from the census repo's `pq-sizes/vectors/fb/`.
- Confirm that all existing tests still pass and existing bytecode is unchanged.

### 2. Generate the signed chains
- `dnssec_chains.py`, standard library plus the OpenSSL command line (>= 3.5 for ML-DSA). Reuse the census seeds for ML-DSA keys, so the
  existing key blobs fit and no key expansion is needed.
- Chains, each root, `test`, `example.test`, `_ens.example.test` TXT, with a parameter for the owner address and inception:
  all RSA-2048; all P-256; all ML-DSA; ML-DSA with one classical link at each position in turn; dual-signed zones with both DS records;
  RSA at 512, 1,023, 1,024 bits; 512 bits padded with zeros; SHA-1-only DS; SHA-1 and SHA-256 DS together.
- Tag-collision chains: one strong and one weak RSA key with the same tag. Vary the weak key's public exponent until the tag matches.
- Forged chains, signed with the "stolen" classical keys: new owner address, later inception.
- Commit vectors, not private keys. `--verify` re-checks every committed signature, tag and DS digest with OpenSSL. RSA and ECDSA keys are
  random, so regeneration is not byte-identical, and the script says so.

### 3. Write the policy tests first
- `DnssecClaimPolicy.t.sol`: one test per invariant I1 to I8 and per refusal. Run them against a facade that only forwards, and record that
  the policy tests fail there.

### 4. Implement `ClaimPolicyOracle`
- `verifyRRSetAt` (used by the registrar), `verifyWithEvidence`, `setPolicy`, `setInner`, events for both setters, a policy version counter.
- Reuse `RRUtils` for all parsing. No new cryptography: SHA-256 is the EVM precompile through Solidity's `sha256`.
- Count RSA bits from the first non-zero byte. Bound every loop by the proof's own length.
- State in the README that `anchors()` on the facade returns nothing, because the upstream getter cannot be overridden. Clients read the inner oracle.

### 5. Add the event to the registrar
- `DNSRegistrarWithEvidence.sol`: the vendored registrar with the changed call and the event only.
- A test in `test_dnssec.py` diffs it against the vendored file and fails if anything outside the listed hunks differs.

### 6. End-to-end test with a PQAA account
- Take the scenarios from `DnsImport.fork.t.sol` (ERCs#2099), but sign every link instead of mocking the oracle.
- Real `ENSRegistry`, `Root`, `SimplePublicSuffixList`, `DNSSECImpl`, registrar, and a `PQAuthorityAccount` at the address in the TXT record.
- Honest path: a relayer with no authority submits the ML-DSA proof; the account becomes owner; it sets its resolver by an LMS-signed `execute`.
- Attack without the policy: a forged classical proof takes the name from the account (F6). With the PQ-only policy: refused, owner unchanged.
- Rotate the account's LMS key between proof and attack, to show rotation makes no difference to F6.
- Demonstrate R-a and R-b as passing tests named `test_residual_*`.
- Measure gas: policy overhead for each chain, and the whole ML-DSA claim including calldata against the EIP-7825 cap (16,777,216).

### 7. Census impact
- `dnssec_policy_impact.py` takes a checkout of the census repo at `d0ffddd`, refuses any other commit, and prints the policy table above.
- Tests on a small committed sample, covering a zone with a strong key under a weak TLD. The full census data is not committed.
- Say what the census cannot show: it lists a zone's signing algorithms, not which path a gateway would return.

### 8. Check the draft v2 registrar by inspection
- Record F4 with line references at `3690d949`.
- Review the rest of `claim` against the v1 registrar's checks. Report anything found to the owner first, and keep it out of this public
  repository until the owner decides how to raise it.
- Re-read the PR head first; if it has changed, redo the review.

### 9. Write the documents
- `docs/research/dnssec-claim-policy.md`: findings with evidence classes, impact, residuals, open questions.
- `docs/quantum-dependencies.md` §1: a row for DNS-imported names, severity **High** (one step takes over identity), with the mitigation and its limit.
- Link that row to ERC-8107's "Names Imported from DNS" section, once ERCs#2099 is merged; until then, cite the commit.
- `docs/threat-model.md` and `docs/assurance-ledger.md`: matching entries. `README.md`: path table and licences.
- Draft reply for the thread: F2 to F4, the cost of adoption in v1 and v2, the impact table, the tag-collision rule, R-a and R-b as questions. No tool or AI credit. **Do not post.**

### 10. Challenge and validate
- Break the facade on purpose, one change at a time: skip link 0; check only the first candidate key; count padded modulus bytes; accept when
  no candidate is found; cache the policy at construction. Each must fail at least one test.
- Ask a reviewer who did not write the code to look for a bypass. If none is available, record that as outstanding.
- Run every command in `Validation Commands`.

## Testing Strategy
### Unit Tests
Policy decisions per link, RSA bit counting (fuzzed over modulus length and leading zeros), candidate-key selection, setters.
### Integration Tests
Step 6, with real signatures at every link. A differential fuzz test: for random corruptions of valid chains, facade acceptance implies inner
oracle acceptance (I1).
### Negative Cases

| Contract item | Input or sequence | Observable result |
|---|---|---|
| I1 | flip one signature byte in each link | inner oracle's error, unchanged |
| I2 | ML-DSA chain with one classical link, at each of the six positions | `AlgorithmRefused` with that position |
| I3 | same-tag strong and weak keys, set signed by the weak key | `RsaKeyTooSmall`; for the DS version, `WeakDelegation` |
| I4 | 512-bit modulus padded to 128 bytes | `RsaKeyTooSmall(_, 512)` |
| I5 | proof valid at block n, `setPolicy` first in block n+1, then the proof | refused |
| I6 | claim, `setInner`, then an older proof with a different record | `StaleProof` |
| I7 | each refused, honestly signed proof sent to the inner oracle | verifies |
| I8 | storage snapshot before and after every refusal | identical, no logs |
| I9 | claims over each accepted chain | one event, matching bitmap |
| Refusals | no policy, empty proof, wrong caller, inner without code | the named error |

### Edge Cases
- Root anchors holding both an RSA and an ML-DSA DS; a DNSKEY set with three keys, as in a rollover.
- A DNSKEY link verified by a known key instead of a DS.
- A zone key with the revoked bit, sharing a tag with a live key: the policy may be stricter than the oracle here. Record it as an availability cost.
- RSA key with the three-byte exponent length form; RSA RDATA too short to parse.
- A name one zone deeper (eight links), measured against the gas cap.

## Acceptance Criteria
1. The vendored ENS files are byte-identical to `e2287fc`. Not met if any hash differs.
2. Every row of the negative-case table has a passing test, and the policy tests fail against the forwarding-only facade.
3. Each of the five deliberate breaks in step 10 makes at least one test fail.
4. The forged classical proof takes the name from a PQAA account without the policy and fails with it, in one test file, with real signatures.
5. `DNSRegistrarWithEvidence.sol` differs from upstream only in the listed hunks, and I9 holds for every accepted chain.
6. A complete six-link ML-DSA claim with the policy fits under 16,777,216 gas including calldata, or the report states that it does not and by how much.
7. The impact script reproduces the table above from the pinned census commit, or the table is corrected.
8. R-a and R-b each have a passing `test_residual_*` test, and the documents state them next to the claims they limit.
9. `docs/quantum-dependencies.md` covers DNS-imported names, and every new claim in the ledger has an evidence class.
10. Existing tests pass unchanged, and `contracts/src/` has no diff.
11. Nothing is posted, deployed or opened upstream. Anything found in the v2 draft goes to the owner first.

## Validation Commands
Execute every command to validate the feature works correctly with zero regressions.

- `cd contracts && forge fmt --check`
- `cd contracts && forge test --match-contract DnssecClaimPolicy -vv`
- `cd contracts && forge test --no-match-contract GasBench`
- `cd contracts && forge test --match-contract GasBench --gas-limit 9223372036854775807`
- `python3 scripts/research/dnssec_chains.py --verify contracts/test/vectors/dnssec` (needs OpenSSL >= 3.5)
- `python3 -m pytest scripts/research`
- `python3 scripts/research/dnssec_policy_impact.py <census checkout at d0ffddd>`
- `git diff --exit-code origin/main -- contracts/src rust`
- `git diff --check origin/main`

## Work Breakdown
**Complexity**: L. Ten steps, about 15 new files besides vendored code, two subsystems (contracts, research scripts), and an external
integration (ENS contracts and the Fireblocks verifier). It uses the low end of the L range because each ticket is small.
**Recommended tickets**: 6
**Project**: DNSSEC claim policy

| # | Title | Type | Scope | Domain | Priority | Depends On | AC |
|---|---|---|---|---|---|---|---|
| 1 | Vendor ENS DNSSEC contracts and add signed test chains | chore | Steps 1-2: pinned sources, remappings, vectors, generator | solidity | 2 | — | 1, 10 |
| 2 | Add the DNSSEC claim policy oracle with adversarial tests | feature | Steps 3-4 and the breaks of step 10: facade and its tests | solidity | 2 | 1 | 2, 3 |
| 3 | Record how each DNS claim was proven | feature | Step 5: registrar copy, event, diff check | solidity | 3 | 2 | 5 |
| 4 | Test DNS-imported names owned by a PQAA account | feature | Step 6: end-to-end attack, residuals, gas | solidity | 2 | 2 | 4, 6, 8 |
| 5 | Compute policy impact from the DNSSEC census | feature | Step 7: script, sample, tests | python | 3 | — | 7 |
| 6 | Document the DNSSEC dependency and draft the ENS reply | chore | Steps 8-9 and final validation: documents, v2 draft check, unposted reply | docs | 2 | 3, 4, 5 | 8, 9, 11 |

## Notes
- **Interpretation.** The request named the thread and the skill, not a feature. This plan takes the part of the thread that bears on agent
  authority. The PQ verifier itself is already built by the thread's authors and is not repeated here.
- **Evidence so far.** F1 to F5 are by inspection, F6 also by the fork test above. The build check and the impact table were run in a scratch directory. No policy code exists yet.
- **Not independent of the thread.** The census and the ML-DSA test material come from its authors. The Fireblocks verifier is unaudited
  research code, used only in tests.
- **The published sketch's contracts are excerpts**, so its key registry is not vendored. The test adapter maps a key hash to a blob, as the census repo does.
  Registering a key costs about 12.4M gas in their measurement (about 40M in their Sepolia transaction); the reply must not mix up the two.
- **Re-check before starting**: the registrar and oracle addresses, the head of #419, and the state of ERCs#2099. All three can change.
- **Out of scope**: an ML-DSA verifier or key registry, NSEC, root rollover procedure, deployment, changes to ENS repositories, and the per-name
  rule of R-b.
- **No new package dependency.** Vendored code only; OpenSSL >= 3.5 is needed to regenerate or re-verify vectors, not for `forge test`.
- **Owner decisions**: whether to post the reply, and whether to start implementation.
